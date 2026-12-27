# -*- coding: utf-8 -*-
"""RA7 MUSIC account, device, session, email verification and credits store."""
import os, re, time, ipaddress, hmac, hashlib, secrets, sqlite3, smtplib, json, urllib.request, logging
from contextlib import contextmanager
from email.message import EmailMessage
from pathlib import Path

BASE = Path(__file__).resolve().parent
DB_PATH = os.environ.get('RA7_DB_PATH', str(BASE / 'ra7_music.sqlite3'))
def _load_secret():
    configured=os.environ.get('RA7_APP_SECRET')
    if configured:
        if len(configured) < 32:
            raise RuntimeError('RA7_APP_SECRET must be at least 32 characters')
        return configured.encode()
    path=BASE / '.ra7_app_secret'
    try:
        if path.exists(): return path.read_bytes()
        value=secrets.token_bytes(48)
        fd=os.open(str(path),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'wb') as f: f.write(value)
        return value
    except FileExistsError:
        return path.read_bytes()

SECRET = _load_secret()
SESSION_HOURS = int(os.environ.get('RA7_SESSION_HOURS', '168'))
COOKIE_SECURE = os.environ.get('RA7_COOKIE_SECURE', 'true').lower() in ('1','true','yes')
BAN_IP = False  # Automatic IP bans are disabled; IP is audit-only.
ADMIN_PASSWORD = os.environ.get('RA7_ADMIN_PASSWORD', 'RA7CSC')
CREATE_COST = max(0, int(os.environ.get('RA7_CREATE_COST', '1')))
JOIN_COST = max(0, int(os.environ.get('RA7_JOIN_COST', '1')))
PLAY_COST = 0
WELCOME_POINTS = 6
OTP_MINUTES = int(os.environ.get('RA7_EMAIL_OTP_MINUTES', '10'))


@contextmanager
def db():
    c=sqlite3.connect(DB_PATH, timeout=20)
    c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

def _hash(v): return hashlib.sha256(str(v).encode()).hexdigest()
def _pw_hash(pw, salt=None):
    salt=salt or secrets.token_bytes(16)
    return salt.hex()+':'+hashlib.pbkdf2_hmac('sha256',pw.encode(),salt,310000).hex()
def _pw_ok(pw, stored):
    try:
        s,h=stored.split(':',1); return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',pw.encode(),bytes.fromhex(s),310000).hex(),h)
    except Exception: return False

def init_db():
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,device_hash TEXT UNIQUE NOT NULL,fingerprint_hash TEXT UNIQUE,created REAL NOT NULL,verified INTEGER NOT NULL DEFAULT 0,points INTEGER NOT NULL DEFAULT 0,disabled INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER,role TEXT NOT NULL,expires REAL NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS email_codes(email TEXT PRIMARY KEY,code_hash TEXT NOT NULL,expires REAL NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,last_sent REAL NOT NULL,purpose TEXT NOT NULL DEFAULT 'register');
        CREATE TABLE IF NOT EXISTS bans(subject_hash TEXT PRIMARY KEY,until REAL NOT NULL,reason TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS transactions(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,delta INTEGER NOT NULL,reason TEXT NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS admin_credentials(id INTEGER PRIMARY KEY CHECK(id=1),password_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS login_attempts(ip_hash TEXT PRIMARY KEY,window_start REAL NOT NULL,attempts INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS coupons(code TEXT PRIMARY KEY,points INTEGER NOT NULL,max_uses INTEGER NOT NULL,uses INTEGER NOT NULL DEFAULT 0,expires REAL,created REAL NOT NULL,active INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS coupon_redemptions(id INTEGER PRIMARY KEY AUTOINCREMENT,code TEXT NOT NULL,user_id INTEGER NOT NULL,created REAL NOT NULL,UNIQUE(code,user_id));
        CREATE TABLE IF NOT EXISTS access_events(id INTEGER PRIMARY KEY AUTOINCREMENT,ip TEXT NOT NULL,path TEXT NOT NULL,method TEXT NOT NULL,event TEXT NOT NULL,created REAL NOT NULL,user_id INTEGER,details TEXT DEFAULT '');
        CREATE INDEX IF NOT EXISTS idx_access_events_created ON access_events(created DESC);
        CREATE INDEX IF NOT EXISTS idx_access_events_ip ON access_events(ip,created DESC);
        CREATE INDEX IF NOT EXISTS idx_transactions_user ON transactions(user_id,created DESC);
        ''')
        c.executescript('''
        CREATE TABLE IF NOT EXISTS pro_users(user_id INTEGER PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS pro_devices(device_hash TEXT NOT NULL,user_id INTEGER NOT NULL,UNIQUE(device_hash,user_id));
        CREATE TABLE IF NOT EXISTS extra_accounts(user_id INTEGER PRIMARY KEY,owner_id INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS ip_bans(ip TEXT PRIMARY KEY,created REAL NOT NULL,reason TEXT NOT NULL);
        ''')
        code_cols={r['name'] for r in c.execute('PRAGMA table_info(email_codes)')}
        if 'purpose' not in code_cols: c.execute("ALTER TABLE email_codes ADD COLUMN purpose TEXT NOT NULL DEFAULT 'register'")
        cols={r['name'] for r in c.execute('PRAGMA table_info(users)')}
        if 'fingerprint_hash' not in cols: c.execute('ALTER TABLE users ADD COLUMN fingerprint_hash TEXT')
        c.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_fingerprint ON users(fingerprint_hash) WHERE fingerprint_hash IS NOT NULL')
        if not c.execute('SELECT 1 FROM admin_credentials WHERE id=1').fetchone():
            c.execute('INSERT INTO admin_credentials(id,password_hash) VALUES(1,?)',(_pw_hash(ADMIN_PASSWORD),))

def _device_signature(raw): return hmac.new(SECRET,raw.encode(),hashlib.sha256).hexdigest()
def make_device_cookie():
    raw=secrets.token_urlsafe(32)
    return raw+'.'+_device_signature(raw)
def parse_device_cookie(value):
    try:
        raw,sig=value.rsplit('.',1)
        if hmac.compare_digest(sig,_device_signature(raw)): return raw,False
        return None,True
    except Exception: return None, bool(value)
def device_hash(raw): return _hash('device:'+raw)
def ip_hash(ip): return _hash('ip:'+str(ip or 'unknown'))
def fingerprint_hash(value): return _hash('fingerprint:'+str(value or ''))
def cookie_kwargs(max_age):
    return dict(max_age=max_age,httponly=True,secure=COOKIE_SECURE,samesite='Lax',path='/')
def set_device_cookie(resp, raw): resp.set_cookie('ra7_device',raw+'.'+_device_signature(raw),**cookie_kwargs(31536000))
def set_session_cookie(resp, token): resp.set_cookie('ra7_session',token,**cookie_kwargs(SESSION_HOURS*3600))
def clear_session_cookie(resp): resp.del_cookie('ra7_session',path='/')

def current_user(request):
    tok=request.cookies.get('ra7_session','')
    if not tok: return None
    with db() as c:
        row=c.execute('SELECT s.role,s.expires,u.id,u.email,u.points,u.disabled,u.verified FROM sessions s LEFT JOIN users u ON u.id=s.user_id WHERE s.token_hash=?',( _hash(tok),)).fetchone()
    if not row or row['expires']<time.time() or (row['role']=='user' and (row['disabled'] or not row['verified'])): return None
    return {'id':row['id'],'email':row['email'],'points':row['points'],'role':row['role']}

def new_session(user_id=None,role='user'):
    token=secrets.token_urlsafe(40); now=time.time()
    with db() as c: c.execute('INSERT INTO sessions VALUES(?,?,?,?,?)',(_hash(token),user_id,role,now+SESSION_HOURS*3600,now))
    return token

def request_email_code(email, purpose='register'):
    email=email.strip().lower()
    if purpose not in ('register','login'): return False,'bad_request'
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email): return False,'bad_email'
    resend_key=os.environ.get('RA7_RESEND_API_KEY','').strip()
    resend_sender=os.environ.get('RA7_RESEND_FROM','').strip()
    host=os.environ.get('RA7_SMTP_HOST','').strip(); user=os.environ.get('RA7_SMTP_USER','').strip(); password=''.join(os.environ.get('RA7_SMTP_PASSWORD','').split()); sender=os.environ.get('RA7_SMTP_FROM',user or '').strip()
    use_resend=bool(resend_key and resend_sender)
    if not use_resend and not all((host,user,password,sender)): return False,'email_service_not_configured'
    now=time.time()
    with db() as c:
        exists=bool(c.execute('SELECT 1 FROM users WHERE email=?',(email,)).fetchone())
        if purpose=='register' and exists: return False,'email_exists'
        if purpose=='login' and not exists: return False,'invalid_login'
        row=c.execute('SELECT last_sent FROM email_codes WHERE email=?',(email,)).fetchone()
        if row and now-row['last_sent']<60: return False,'wait_before_retry'
        code=f'{secrets.randbelow(1000000):06d}'
        c.execute('INSERT OR REPLACE INTO email_codes(email,code_hash,expires,attempts,last_sent,purpose) VALUES(?,?,?,?,?,?)',(email,_hash(code),now+OTP_MINUTES*60,0,now,purpose))
    msg=EmailMessage(); msg['Subject']='RA7 MUSIC verification code'; msg['From']=sender; msg['To']=email
    msg.set_content(f'Your RA7 MUSIC verification code is: {code}\nIt expires in {OTP_MINUTES} minutes. If you did not request this, ignore this email.')
    try:
        if use_resend:
            payload=json.dumps({'from':resend_sender,'to':[email],'subject':msg['Subject'],'text':msg.get_content()}).encode()
            req=urllib.request.Request('https://api.resend.com/emails',data=payload,headers={'Authorization':'Bearer '+resend_key,'Content-Type':'application/json'},method='POST')
            with urllib.request.urlopen(req,timeout=15) as response:
                if response.status not in (200,201,202): raise RuntimeError('resend_rejected')
        else:
            port=int(os.environ.get('RA7_SMTP_PORT','587'))
            if port==465:
                with smtplib.SMTP_SSL(host,port,timeout=15) as smtp: smtp.login(user,password); smtp.send_message(msg)
            else:
                with smtplib.SMTP(host,port,timeout=15) as smtp: smtp.starttls(); smtp.login(user,password); smtp.send_message(msg)
    except smtplib.SMTPAuthenticationError as exc:
        logging.exception('RA7 Gmail SMTP authentication failed (SMTP code %s)', getattr(exc, 'smtp_code', 'unknown'))
        with db() as c: c.execute('DELETE FROM email_codes WHERE email=?',(email,))
        return False,'email_auth_failed'
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        logging.exception('RA7 email transport failed (%s)', type(exc).__name__)
        with db() as c: c.execute('DELETE FROM email_codes WHERE email=?',(email,))
        return False,'email_connection_failed'
    except Exception as exc:
        logging.exception('RA7 unexpected email delivery failure (%s)', type(exc).__name__)
        with db() as c: c.execute('DELETE FROM email_codes WHERE email=?',(email,))
        return False,'email_send_failed'
    return True,'sent'

def request_login_code(email):
    """Send a login OTP without requiring the account password.

    Unknown, disabled, and unverified accounts receive the same outward response
    as a valid request to avoid exposing which email addresses are registered.
    """
    email=email.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email): return False,'bad_email'
    with db() as c:
        row=c.execute('SELECT disabled,verified FROM users WHERE email=?',(email,)).fetchone()
    if not row or row['disabled'] or not row['verified']:
        return True,'sent'
    return request_email_code(email,'login')

def _consume_email_code(c,email,code,purpose):
    row=c.execute('SELECT code_hash,expires,attempts,purpose FROM email_codes WHERE email=?',(email,)).fetchone()
    if not row or row['purpose']!=purpose: return False
    if row['expires']<time.time() or row['attempts']>=5:
        c.execute('DELETE FROM email_codes WHERE email=?',(email,)); return False
    if not hmac.compare_digest(row['code_hash'],_hash(str(code or '').strip())):
        c.execute('UPDATE email_codes SET attempts=attempts+1 WHERE email=?',(email,)); return False
    c.execute('DELETE FROM email_codes WHERE email=?',(email,))
    return True

def register(email,password,otp,raw_device,ip,fingerprint):
    email=email.strip().lower(); now=time.time(); dh=device_hash(raw_device)
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email): return None,'bad_email'
    if len(password)<10: return None,'weak_password'
    with db() as c:
        if not _consume_email_code(c,email,otp,'register'): return None,'invalid_or_expired_code'
        # No IP/device/fingerprint bans. Preserve owner-approved extra-account support.
        pro=c.execute('SELECT user_id FROM pro_devices WHERE device_hash=?',(dh,)).fetchone()
        stored_dh=('extra:'+secrets.token_hex(16)) if pro or c.execute('SELECT 1 FROM users WHERE device_hash=?',(dh,)).fetchone() else dh
        points=0 if pro else WELCOME_POINTS
        try:
            cur=c.execute('INSERT INTO users(email,password_hash,device_hash,fingerprint_hash,created,verified,points) VALUES(?,?,?,?,?,1,?)',(email,_pw_hash(password),stored_dh,None,now,points))
            uid=cur.lastrowid
            if pro:
                c.execute('INSERT INTO extra_accounts VALUES(?,?)',(uid,pro['user_id']))
            else:
                c.execute('INSERT INTO transactions(user_id,delta,reason,created) VALUES(?,?,?,?)',(uid,WELCOME_POINTS,'welcome_bonus_first_signup',now))
        except sqlite3.IntegrityError:
            return None,'email_exists'
    return {'id':uid,'email':email,'points':points},'ok'

def login(email,raw_device,ip,fingerprint,otp=None):
    email=email.strip().lower(); now=time.time(); dh=device_hash(raw_device)
    rate_key=_hash('login:'+str(ip or 'unknown')+':'+email)
    with db() as c:
        rate=c.execute('SELECT window_start,attempts FROM login_attempts WHERE ip_hash=?',(rate_key,)).fetchone()
        if rate and now-rate['window_start']<900 and rate['attempts']>=20:
            return None,'rate_limited'
        u=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
        if not u or u['disabled'] or not u['verified']:
            return None,'invalid_or_expired_code'
        if not str(otp or '').strip():
            return None,'verification_code_required'
        if not _consume_email_code(c,email,otp,'login'):
            row=c.execute('SELECT window_start,attempts FROM login_attempts WHERE ip_hash=?',(rate_key,)).fetchone()
            start=row['window_start'] if row and now-row['window_start']<900 else now
            attempts=(row['attempts'] if row and now-row['window_start']<900 else 0)+1
            c.execute('INSERT OR REPLACE INTO login_attempts VALUES(?,?,?)',(rate_key,start,attempts))
            return None,'invalid_or_expired_code'
        is_pro=bool(c.execute('SELECT 1 FROM pro_users WHERE user_id=?',(u['id'],)).fetchone())
        extra_owner=c.execute('SELECT owner_id FROM extra_accounts WHERE user_id=?',(u['id'],)).fetchone()
        exempt=is_pro or bool(c.execute('SELECT 1 FROM pro_devices WHERE device_hash=?',(dh,)).fetchone()) or bool(extra_owner and c.execute('SELECT 1 FROM pro_users WHERE user_id=?',(extra_owner['owner_id'],)).fetchone())
        if exempt:
            c.execute('INSERT OR IGNORE INTO pro_devices VALUES(?,?)',(dh,u['id']))
        elif not hmac.compare_digest(u['device_hash'],dh):
            c.execute('UPDATE users SET device_hash=?,fingerprint_hash=NULL WHERE id=?',(dh,u['id']))
        c.execute('DELETE FROM login_attempts WHERE ip_hash=?',(rate_key,))
        return {'id':u['id'],'email':u['email'],'points':u['points']},'ok'

def logout(token):
    if token:
        with db() as c: c.execute('DELETE FROM sessions WHERE token_hash=?',(_hash(token),))

def debit(user_id,amount,reason):
    if amount<=0: return True
    with db() as c:
        cur=c.execute('UPDATE users SET points=points-? WHERE id=? AND points>=? AND disabled=0',(amount,user_id,amount))
        if cur.rowcount!=1: return False
        c.execute('INSERT INTO transactions(user_id,delta,reason,created) VALUES(?,?,?,?)',(user_id,-amount,reason,time.time()))
    return True

def credit(user_id,amount,reason='admin_credit'):
    if amount<=0 or amount>1000000: return False
    with db() as c:
        cur=c.execute('UPDATE users SET points=points+? WHERE id=?',(amount,user_id))
        if cur.rowcount!=1: return False
        c.execute('INSERT INTO transactions(user_id,delta,reason,created) VALUES(?,?,?,?)',(user_id,amount,reason,time.time()))
    return True

def refund(user_id,amount,reason='bot_creation_refund'):
    if amount<=0:return
    with db() as c:
        c.execute('UPDATE users SET points=points+? WHERE id=?',(amount,user_id))
        c.execute('INSERT INTO transactions(user_id,delta,reason,created) VALUES(?,?,?,?)',(user_id,amount,reason,time.time()))

def admin_login(password):
    with db() as c: row=c.execute('SELECT password_hash FROM admin_credentials WHERE id=1').fetchone()
    return bool(row and _pw_ok(password,row['password_hash']))
def admin_users():
    with db() as c: return [dict(x) for x in c.execute('SELECT id,email,created,verified,points,disabled,EXISTS(SELECT 1 FROM pro_users p WHERE p.user_id=users.id) AS pro FROM users ORDER BY id DESC LIMIT 500')]
def user_points(uid):
    with db() as c:
        r=c.execute('SELECT points FROM users WHERE id=?',(uid,)).fetchone(); return int(r['points']) if r else 0

def transactions(uid,limit=30):
    with db() as c: return [dict(x) for x in c.execute('SELECT delta,reason,created FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT ?',(uid,limit))]

init_db()


def create_coupon(points, max_uses=1, expires_hours=0, code=None):
    points=int(points); max_uses=int(max_uses); expires_hours=float(expires_hours or 0)
    if not (1 <= points <= 1000000 and 1 <= max_uses <= 100000 and 0 <= expires_hours <= 87600):
        return None
    code=(re.sub(r'[^A-Z0-9_-]','',str(code or '').upper()) or secrets.token_hex(5).upper())
    if not (4 <= len(code) <= 32):
        return None
    expires=time.time()+expires_hours*3600 if expires_hours else None
    try:
        with db() as c:
            c.execute('INSERT INTO coupons(code,points,max_uses,uses,expires,created,active) VALUES(?,?,?,0,?,?,1)',
                      (code,points,max_uses,expires,time.time()))
    except sqlite3.IntegrityError:
        return None
    return {'code':code,'points':points,'max_uses':max_uses,'uses':0,'expires':expires,'active':1}

def list_coupons():
    with db() as c:
        return [dict(x) for x in c.execute('SELECT code,points,max_uses,uses,expires,created,active FROM coupons ORDER BY created DESC LIMIT 200')]

def redeem_coupon(user_id, code):
    code=re.sub(r'[^A-Z0-9_-]','',str(code or '').upper())
    if not (4 <= len(code) <= 32):
        return False,'invalid_coupon',0
    now=time.time()
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        cp=c.execute('SELECT * FROM coupons WHERE code=? AND active=1',(code,)).fetchone()
        if not cp: return False,'invalid_coupon',0
        if cp['expires'] is not None and cp['expires'] < now: return False,'coupon_expired',0
        if cp['uses'] >= cp['max_uses']: return False,'coupon_exhausted',0
        if c.execute('SELECT 1 FROM coupon_redemptions WHERE code=? AND user_id=?',(code,user_id)).fetchone():
            return False,'coupon_already_redeemed',0
        user=c.execute('SELECT id FROM users WHERE id=? AND disabled=0',(user_id,)).fetchone()
        if not user: return False,'account_unavailable',0
        c.execute('INSERT INTO coupon_redemptions(code,user_id,created) VALUES(?,?,?)',(code,user_id,now))
        c.execute('UPDATE coupons SET uses=uses+1 WHERE code=? AND uses<max_uses',(code,))
        c.execute('UPDATE users SET points=points+? WHERE id=?',(cp['points'],user_id))
        c.execute('INSERT INTO transactions(user_id,delta,reason,created) VALUES(?,?,?,?)',(user_id,cp['points'],'coupon:'+code,now))
        return True,'ok',int(cp['points'])


def log_access(ip, path, method, event='visit', user_id=None, details=''):
    ip=str(ip or 'unknown')[:64]
    path=str(path or '/')[:300]
    method=str(method or 'GET')[:12]
    event=str(event or 'visit')[:40]
    details=str(details or '')[:500]
    with db() as c:
        c.execute('INSERT INTO access_events(ip,path,method,event,created,user_id,details) VALUES(?,?,?,?,?,?,?)',
                  (ip,path,method,event,time.time(),user_id,details))

def admin_access_events(limit=500):
    with db() as c:
        rows=c.execute('''SELECT id,ip,path,method,event,created,user_id,details
                          FROM access_events ORDER BY id DESC LIMIT ?''',(max(1,min(int(limit),1000)),)).fetchall()
    return [dict(x) for x in rows]

def admin_ip_summary():
    with db() as c:
        rows=c.execute('''SELECT ip,COUNT(*) AS visits,
                          SUM(CASE WHEN event IN ('login_failed','register_blocked','rate_limited') THEN 1 ELSE 0 END) AS alerts,
                          MAX(created) AS last_seen
                          FROM access_events WHERE created>? GROUP BY ip
                          ORDER BY alerts DESC,visits DESC LIMIT 200''',(time.time()-30*86400,)).fetchall()
    return [dict(x) for x in rows]

def _norm_ip(ip):
    try: return str(ipaddress.ip_address(str(ip or '').strip()))
    except ValueError: return None

def admin_ban_ip(ip, reason='admin_review'):
    ip=_norm_ip(ip)
    if not ip: return False
    with db() as c: c.execute('INSERT OR REPLACE INTO ip_bans VALUES(?,?,?)',(ip,time.time(),str(reason)[:100]))
    return True

def admin_unban_ip(ip):
    ip=_norm_ip(ip)
    if not ip: return False
    with db() as c:
        c.execute('DELETE FROM ip_bans WHERE ip=?',(ip,))
        c.execute('DELETE FROM bans WHERE subject_hash=?',(ip_hash(ip),))
    return True

def ip_banned(ip):
    # IP records are retained for admin audit only; never deny site access by IP.
    return False

def admin_banned_ips():
    with db() as c: return [dict(x) for x in c.execute('SELECT ip,created FROM ip_bans ORDER BY created DESC')]

def is_pro(user_id):
    with db() as c: return bool(c.execute('SELECT 1 FROM pro_users WHERE user_id=?',(user_id,)).fetchone())

def set_pro(user_id, enabled):
    with db() as c:
        u=c.execute('SELECT device_hash,fingerprint_hash FROM users WHERE id=?',(user_id,)).fetchone()
        if not u: return False
        if enabled:
            c.execute('INSERT OR IGNORE INTO pro_users VALUES(?)',(user_id,))
            if not u['device_hash'].startswith('extra:'):
                c.execute('INSERT OR IGNORE INTO pro_devices VALUES(?,?)',(u['device_hash'],user_id))
            c.execute('DELETE FROM bans WHERE subject_hash IN (?,?)',(u['device_hash'],u['fingerprint_hash']))
        else:
            c.execute('DELETE FROM pro_users WHERE user_id=?',(user_id,))
            c.execute('DELETE FROM pro_devices WHERE user_id=?',(user_id,))
    return True

def admin_set_password(user_id, new):
    if len(new)<10: return False,'weak_password'
    with db() as c:
        if c.execute('UPDATE users SET password_hash=? WHERE id=?',(_pw_hash(new),user_id)).rowcount!=1: return False,'user_not_found'
        c.execute('DELETE FROM sessions WHERE user_id=?',(user_id,))
    return True,'ok'

def change_password(user_id, current, new):
    with db() as c: u=c.execute('SELECT password_hash FROM users WHERE id=?',(user_id,)).fetchone()
    if not u or not _pw_ok(current,u['password_hash']): return False,'wrong_current_password'
    return admin_set_password(user_id,new)

def change_admin_password(current, new):
    if not admin_login(current): return False,'wrong_current_password'
    if len(new)<10: return False,'weak_password'
    with db() as c:
        c.execute('UPDATE admin_credentials SET password_hash=? WHERE id=1',(_pw_hash(new),))
        c.execute("DELETE FROM sessions WHERE role='admin'")
    return True,'ok'

def admin_throttled(ip):
    key='admin:'+ip_hash(ip); now=time.time()
    with db() as c:
        r=c.execute('SELECT window_start,attempts FROM login_attempts WHERE ip_hash=?',(key,)).fetchone()
        if not r or now-r['window_start']>=900: r={'window_start':now,'attempts':0}
        c.execute('INSERT OR REPLACE INTO login_attempts VALUES(?,?,?)',(key,r['window_start'],r['attempts']+1))
        return r['attempts']>=10
