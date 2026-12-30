"""Password and session management. All methods are called under the Store lock."""
import hashlib, hmac, re, secrets, time
from access import OWNER, ROOT_ZONE, Denied, digest, now

USER_RE=re.compile(r"[a-z0-9._-]{3,48}\Z")
ACCOUNT_EXPIRES=253402300799
SESSION_SECONDS=8*3600
IDLE_SECONDS=30*60
TEMP_SECONDS=24*3600
class LoginLimited(Exception):pass

def username(value):
    if not isinstance(value,str) or not USER_RE.fullmatch(value.strip().lower()):
        raise ValueError("Anmeldename: 3–48 Zeichen (a-z, 0-9, Punkt, Unterstrich, Bindestrich)")
    return value.strip().lower()

def password(value):
    if not isinstance(value,str) or not 15<=len(value)<=128 or not value.strip() or len(value.encode("utf-8"))>512:
        raise ValueError("Kennwort muss 15–128 Zeichen enthalten")
    return value

def derive(value,salt):
    return hashlib.scrypt(value.encode("utf-8"),salt=bytes.fromhex(salt),n=2**15,r=8,p=3,maxmem=64*1024*1024,dklen=32).hex()

class Accounts:
    def migrate_accounts(self):
        cols={r["name"] for r in self.db.execute("PRAGMA table_info(users)")}
        for key,sql in (("username","TEXT"),("password_salt","TEXT"),("password_hash","TEXT"),("must_change","INTEGER NOT NULL DEFAULT 0"),("temp_until","INTEGER NOT NULL DEFAULT 0"),("theme","TEXT NOT NULL DEFAULT 'default'")):
            if key not in cols:self.db.execute(f"ALTER TABLE users ADD COLUMN {key} {sql}")
        self.db.execute("UPDATE users SET username=lower('legacy-'||id) WHERE username IS NULL")
        self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS unique_username ON users(username COLLATE NOCASE)")
        self.db.execute("CREATE TABLE IF NOT EXISTS sessions(digest TEXT PRIMARY KEY, user_id TEXT NOT NULL, csrf TEXT NOT NULL, expires INTEGER NOT NULL, seen INTEGER NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS appearance(id INTEGER PRIMARY KEY CHECK(id=1), theme TEXT NOT NULL DEFAULT 'dark', forced INTEGER NOT NULL DEFAULT 0, dark_default_v8 INTEGER NOT NULL DEFAULT 1)")
        if "dark_default_v8" not in {r["name"] for r in self.db.execute("PRAGMA table_info(appearance)")}:
            self.db.execute("ALTER TABLE appearance ADD COLUMN dark_default_v8 INTEGER NOT NULL DEFAULT 0")
        self.db.execute("INSERT OR IGNORE INTO appearance(id,theme,forced,dark_default_v8) VALUES(1,'dark',0,1)")
        self.db.execute("UPDATE appearance SET theme='dark',forced=0,dark_default_v8=1 WHERE dark_default_v8=0")
        self.login_attempts={}
        self.dummy_salt=secrets.token_hex(16)
    def appearance(self,p=None):
        row=self.db.execute("SELECT theme,forced FROM appearance WHERE id=1").fetchone()
        personal="default"
        if p:
            u=self.db.execute("SELECT theme FROM users WHERE id=?",(p["id"],)).fetchone()
            if u:personal=u["theme"]
        return {"global_theme":row["theme"],"forced":bool(row["forced"]),"personal_theme":personal}
    def set_personal_theme(self,p,theme):
        if theme not in ("light","dark","system","default"):raise ValueError("Ungültiges Design")
        if not self.db.execute("UPDATE users SET theme=? WHERE id=?",(theme,p["id"])).rowcount:raise Denied("Persönliches Konto erforderlich")
        return self.appearance(p)
    def set_global_theme(self,p,theme,forced):
        if not p.get("owner"):raise Denied("Nur Hauptadministrator")
        if theme not in ("light","dark","system") or type(forced) is not bool:raise ValueError("Ungültiges Design")
        self.db.execute("UPDATE appearance SET theme=?,forced=? WHERE id=1",(theme,int(forced)))
        self.audit(p["id"],"","appearance_changed",theme+(" forced" if forced else ""),zone=ROOT_ZONE)
        return self.appearance(p)
    def account_setup_required(self):
        return not self.db.execute("SELECT 1 FROM users WHERE id='owner' AND password_hash IS NOT NULL").fetchone()
    def throttle(self,kind,ip,login):
        t=time.monotonic()
        # Bounded by source and username separately, not by arbitrary username/IP pairs.
        self.login_attempts={k:v for k,v in self.login_attempts.items() if v[1]>t}
        keys=[(kind,"ip",ip),(kind,"name",login)]
        if len(self.login_attempts)>4096:raise LoginLimited("Zu viele Anfragen; bitte später erneut versuchen")
        for k in keys:
            count,until=self.login_attempts.get(k,(0,t+300))
            if count>=8:raise LoginLimited("Zu viele Versuche; bitte in einigen Minuten erneut versuchen")
        for k in keys:
            count,until=self.login_attempts.get(k,(0,t+300))
            self.login_attempts[k]=(count+1,until)
    def clear_attempts(self,kind,ip,login):
        self.login_attempts.pop((kind,"name",login),None)
        key=(kind,"ip",ip)
        if key in self.login_attempts:
            count,until=self.login_attempts[key]
            if count<=1:self.login_attempts.pop(key,None)
            else:self.login_attempts[key]=(count-1,until)
    def set_password(self,uid,value,temporary=False):
        salt=secrets.token_hex(16);hashed=derive(password(value),salt)
        self.db.execute("UPDATE users SET password_salt=?,password_hash=?,must_change=?,temp_until=?,expires=?,digest=? WHERE id=?",
                        (salt,hashed,int(temporary),now()+TEMP_SECONDS if temporary else 0,ACCOUNT_EXPIRES,digest(secrets.token_urlsafe(48)),uid))
        self.db.execute("DELETE FROM sessions WHERE user_id=?",(uid,))
    def new_account(self,uid,name,login,value,temporary):
        login=username(login)
        if self.db.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE",(login,)).fetchone():raise ValueError("Anmeldename bereits vergeben")
        self.db.execute("INSERT INTO users(id,name,digest,expires,created,username) VALUES(?,?,?,?,?,?)",(uid,name,digest(secrets.token_urlsafe(48)),ACCOUNT_EXPIRES,now(),login))
        self.set_password(uid,value,temporary)
        return login
    def setup_owner(self,login,value):
        if not self.account_setup_required():raise Denied("Ersteinrichtung bereits abgeschlossen")
        login=self.new_account("owner",OWNER["name"],login,value,False)
        self.audit("owner","","owner_password_setup",login,zone=ROOT_ZONE)
        return self.issue_session("owner")
    def create_account(self,p,name,login,zone,perms,inherit):
        if not isinstance(name,str) or not name.strip() or len(name.strip())>80 or type(inherit) is not bool:raise ValueError("Ungültige Benutzerkonfiguration")
        perms=self.normalize_perms(perms);self.delegation(p,zone,perms,inherit)
        login=username(login)
        if self.db.execute("SELECT count(*) FROM users").fetchone()[0]>=500:raise ValueError("Benutzerlimit erreicht")
        uid="U-"+secrets.token_hex(8);temp=secrets.token_urlsafe(23)
        self.new_account(uid,name.strip(),login,temp,True)
        self._grant(p,uid,zone,perms,inherit)
        return {"user_id":uid,"username":login,"temporary_password":temp,"expires":now()+TEMP_SECONDS}
    def reset_account(self,p,uid,login=None):
        # Zone admins may delegate grants, but not take over a multi-zone identity.
        if not p.get("owner") or uid=="owner":raise Denied("Nur der globale Administrator kann fremde Kennwörter zurücksetzen")
        row=self.db.execute("SELECT * FROM users WHERE id=? AND active=1",(uid,)).fetchone()
        if not row:raise ValueError("Benutzer nicht aktiv oder unbekannt")
        new=username(login) if login is not None else row["username"]
        if self.db.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE AND id!=?",(new,uid)).fetchone():raise ValueError("Anmeldename bereits vergeben")
        self.db.execute("UPDATE users SET username=? WHERE id=?",(new,uid))
        temp=secrets.token_urlsafe(23);self.set_password(uid,temp,True)
        self.audit("owner","","password_reset",uid,zone=ROOT_ZONE)
        return {"user_id":uid,"username":new,"temporary_password":temp,"expires":now()+TEMP_SECONDS}
    def verify_password(self,row,value):
        valid=isinstance(value,str) and 0<len(value)<=128 and len(value.encode("utf-8"))<=512
        value=value if valid else ""
        real=bool(row and row["password_hash"] and row["password_salt"])
        candidate=derive(value,row["password_salt"] if real else self.dummy_salt)
        return bool(valid and real and hmac.compare_digest(candidate,row["password_hash"]))
    def login_account(self,login,value,ip):
        canonical=login.strip().lower() if isinstance(login,str) and len(login)<=48 else ""
        self.throttle("login",ip,canonical)
        row=self.db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE",(canonical,)).fetchone()
        verified=self.verify_password(row,value)
        if not (verified and row["active"] and (not row["must_change"] or row["temp_until"]>now())):
            raise PermissionError("Anmeldename oder Kennwort ungültig")
        self.clear_attempts("login",ip,canonical)
        self.audit(row["id"],"","login","",zone=ROOT_ZONE)
        return self.issue_session(row["id"])
    def issue_session(self,uid):
        token="mp_sess_"+secrets.token_urlsafe(36);csrf=secrets.token_urlsafe(32);t=now()
        self.db.execute("DELETE FROM sessions WHERE expires<=? OR seen<=?",(t,t-IDLE_SECONDS))
        self.db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)",(digest(token),uid,csrf,t+SESSION_SECONDS,t))
        return token,self.session_info(self.session_principal(token))
    def session_principal(self,token):
        if not isinstance(token,str) or not token.startswith("mp_sess_") or len(token)>100:return None
        row=self.db.execute("SELECT u.id,u.name,u.username,u.must_change,u.temp_until,s.csrf,s.expires FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.digest=? AND u.active=1 AND u.password_hash IS NOT NULL AND s.expires>? AND s.seen>?",(digest(token),now(),now()-IDLE_SECONDS)).fetchone()
        if not row or (row["must_change"] and row["temp_until"]<=now()):return None
        self.db.execute("UPDATE sessions SET seen=? WHERE digest=?",(now(),digest(token)))
        return dict(row,owner=row["id"]=="owner")
    def session_info(self,p):
        return {"id":p["id"],"name":p["name"],"username":p["username"],"owner":p["owner"],"must_change":bool(p["must_change"]),"csrf":p["csrf"],"expires":p["expires"]}
    def logout_account(self,token):
        if isinstance(token,str) and len(token)<=100:self.db.execute("DELETE FROM sessions WHERE digest=?",(digest(token),))
    def change_password(self,p,current,new,ip):
        self.throttle("password",ip,p["id"])
        row=self.db.execute("SELECT * FROM users WHERE id=? AND active=1",(p["id"],)).fetchone()
        if not self.verify_password(row,current):raise PermissionError("Aktuelles Kennwort ungültig")
        password(new)
        if hmac.compare_digest(current.encode(),new.encode()):raise ValueError("Neues Kennwort muss sich vom bisherigen unterscheiden")
        self.set_password(p["id"],new)
        self.clear_attempts("password",ip,p["id"])
        self.audit(p["id"],"","password_changed","",zone=ROOT_ZONE)
        return self.issue_session(p["id"])
