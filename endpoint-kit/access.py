"""Hierarchical, fail-closed authorization and zone provisioning for ManPoll."""
import hashlib, hmac, json, secrets, time
ROOT_ZONE="root"
RIGHTS=frozenset(("view","enroll","respond","manage","wipe","update"))
OWNER={"id":"owner","name":"Systemadministrator","owner":True}
def now():return int(time.time())
def digest(v):return hashlib.sha256(v.encode("utf-8")).hexdigest()
class Denied(PermissionError):pass

class ZoneAccess:
    def migrate_access(self):
        self.db.executescript("""
CREATE TABLE IF NOT EXISTS zones(id TEXT PRIMARY KEY, parent TEXT, name TEXT NOT NULL, created INTEGER NOT NULL, token_digest TEXT UNIQUE, token_expires INTEGER DEFAULT 0, token_uses INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, name TEXT NOT NULL, digest TEXT UNIQUE NOT NULL, expires INTEGER NOT NULL, active INTEGER DEFAULT 1, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, zone_id TEXT NOT NULL, perms TEXT NOT NULL, inherit INTEGER NOT NULL, created INTEGER NOT NULL, UNIQUE(user_id,zone_id));
""")
        self.db.execute("INSERT OR IGNORE INTO zones(id,parent,name,created) VALUES('root',NULL,'Organisation',?)",(now(),))
        # Non-destructive v0.3 migration. Historic records belong to the root, never to a newly-created child.
        for table in ("agents","enrollment","commands","events","audit"):
            cols={r["name"] for r in self.db.execute(f"PRAGMA table_info({table})")}
            if "zone_id" not in cols:self.db.execute(f"ALTER TABLE {table} ADD COLUMN zone_id TEXT NOT NULL DEFAULT 'root'")
        self.db.execute("CREATE INDEX IF NOT EXISTS events_zone ON events(zone_id,seq)")
        self.db.execute("CREATE INDEX IF NOT EXISTS grants_user ON grants(user_id)")
    def authenticate_user(self,token):
        # v0.4 personal tokens are retired. Accounts and grants are retained for password reset.
        return None
    def zones_map(self):return {r["id"]:dict(r) for r in self.db.execute("SELECT id,parent,name,created,token_expires,token_uses FROM zones")}
    def agent_zone(self,aid):
        row=self.db.execute("SELECT zone_id FROM agents WHERE id=?",(aid,)).fetchone()
        if not row or aid not in self.agents:raise ValueError("Unbekannter Agent")
        return row["zone_id"]
    def ancestors(self,zone,zones=None):
        zones=zones if zones is not None else self.zones_map()
        seen=set();cur=zone
        while cur is not None and cur in zones and cur not in seen:
            seen.add(cur);yield cur;cur=zones[cur]["parent"]
    def grants_for(self,p):
        if p.get("owner"):return []
        if not self.db.execute("SELECT 1 FROM users WHERE id=? AND active=1 AND expires>?",(p["id"],now())).fetchone():return []
        return [dict(r,perms=json.loads(r["perms"]),inherit=bool(r["inherit"])) for r in self.db.execute("SELECT * FROM grants WHERE user_id=?",(p["id"],))]
    def rights(self,p,zone,zones=None,grants=None,inherited=False):
        zones=zones if zones is not None else self.zones_map()
        if zone not in zones:return set()
        if p.get("owner"):return set(RIGHTS)
        g=self.grants_for(p) if grants is None else grants
        lineage=set(self.ancestors(zone,zones))
        out=set()
        for row in g:
            if row["zone_id"] in lineage and (row["inherit"] or (row["zone_id"]==zone and not inherited)):
                out.update(row["perms"])
        return out
    def require(self,p,zone,right,inherit=False):
        if right not in self.rights(p,zone,inherited=inherit):raise Denied("Keine Berechtigung für diese Zone oder Aktion")
    def delegation(self,p,zone,perms,inherit):
        self.require(p,zone,"manage",inherit)
        if not set(perms).issubset(self.rights(p,zone,inherited=inherit)):raise Denied("Keine Rechte über den eigenen Geltungsbereich hinaus delegieren")
    def normalize_perms(self,perms):
        if not isinstance(perms,list) or not perms or any(not isinstance(x,str) or x not in RIGHTS for x in perms):raise ValueError("Ungültige Berechtigungen")
        return sorted(set(perms)|{"view"})
    def zone_tree(self,p):
        zs=self.zones_map();gr=self.grants_for(p);out=[]
        for z in zs.values():
            rights=self.rights(p,z["id"],zs,gr)
            if "view" not in rights:continue
            zone={k:z[k] for k in ("id","parent","name","created")}
            zone["perms"]=sorted(rights);zone["inherited_perms"]=sorted(self.rights(p,z["id"],zs,gr,inherited=True))
            zone["device_count"]=self.db.execute("SELECT count(*) FROM agents WHERE zone_id=?",(z["id"],)).fetchone()[0]
            if "manage" in rights and "enroll" in rights:zone.update(token_expires=z["token_expires"],token_uses=z["token_uses"])
            out.append(zone)
        visible={z["id"] for z in out}
        for z in out:
            if z["parent"] not in visible:z["parent"]=None
        return out
    def _rotate_zone(self,zone):
        token="mp_zone_"+secrets.token_urlsafe(36);expires=now()+86400
        self.db.execute("UPDATE zones SET token_digest=?, token_expires=?, token_uses=0 WHERE id=?",(digest(token),expires,zone))
        return {"zone_token":token,"expires":expires,"max_uses":20}
    def zone_create(self,p,parent,name):
        if not isinstance(parent,str) or not isinstance(name,str) or not name.strip() or len(name.strip())>80:raise ValueError("Zonenname und übergeordnete Zone erforderlich")
        self.require(p,parent,"manage",True)
        if self.db.execute("SELECT count(*) FROM zones").fetchone()[0]>=250:raise ValueError("Zonenlimit erreicht")
        if len(list(self.ancestors(parent)))>=12:raise ValueError("Maximal 12 Hierarchieebenen")
        if self.db.execute("SELECT 1 FROM zones WHERE parent=? AND name=? COLLATE NOCASE",(parent,name.strip())).fetchone():raise ValueError("Zone mit diesem Namen existiert bereits")
        zid="Z-"+secrets.token_hex(8)
        self.db.execute("INSERT INTO zones(id,parent,name,created) VALUES(?,?,?,?)",(zid,parent,name.strip(),now()))
        token=self._rotate_zone(zid)
        self.audit(p["id"],"","zone_create",name.strip(),zone=zid)
        return {"zone_id":zid,**(token if "enroll" in self.rights(p,zid) else {})}
    def zone_rename(self,p,zone,name):
        self.require(p,zone,"manage")
        if not isinstance(name,str) or not name.strip() or len(name.strip())>80:raise ValueError("Ungültiger Name")
        z=self.zones_map()[zone]
        if z["parent"] and self.db.execute("SELECT 1 FROM zones WHERE parent=? AND name=? COLLATE NOCASE AND id!=?",(z["parent"],name.strip(),zone)).fetchone():raise ValueError("Zonenname ist bereits belegt")
        self.db.execute("UPDATE zones SET name=? WHERE id=?",(name.strip(),zone));self.audit(p["id"],"","zone_rename",name.strip(),zone=zone)
    def zone_rotate(self,p,zone):
        self.require(p,zone,"manage");self.require(p,zone,"enroll")
        result=self._rotate_zone(zone);self.audit(p["id"],"","zone_token_rotated","",zone=zone);return result
    def zone_disable(self,p,zone):
        self.require(p,zone,"manage");self.require(p,zone,"enroll")
        self.db.execute("UPDATE zones SET token_digest=NULL,token_expires=0,token_uses=0 WHERE id=?",(zone,))
        self.audit(p["id"],"","zone_token_revoked","",zone=zone)
    def zone_token_enrollment(self,token,body):
        if not isinstance(token,str) or not token.startswith("mp_zone_") or len(token)>100:raise Denied("Zonentoken ungültig")
        row=self.db.execute("SELECT id,token_uses FROM zones WHERE token_digest=? AND token_expires>?",(digest(token),now())).fetchone()
        if not row or row["token_uses"]>=20:raise Denied("Zonentoken abgelaufen, widerrufen oder ausgeschöpft")
        # No client-selected zone accepted. This capability may mint only bounded one-use enrollment tokens.
        result=self.enrollment_create(body.get("label",""),body.get("platform"),body.get("ttl"),zone=row["id"],actor="zone_token")
        self.db.execute("UPDATE zones SET token_uses=token_uses+1 WHERE id=?",(row["id"],))
        return {**result,"zone_id":row["id"]}
    def _grant(self,p,uid,zone,perms,inherit):
        gid="G-"+secrets.token_hex(8)
        self.db.execute("INSERT INTO grants(id,user_id,zone_id,perms,inherit,created) VALUES(?,?,?,?,?,?)",(gid,uid,zone,json.dumps(perms),int(inherit),now()))
        self.audit(p["id"],"","grant_created",uid+" "+",".join(perms),zone=zone)
        return gid
    def user_grant(self,p,uid,zone,perms,inherit,replace_id=None):
        if type(inherit) is not bool or not isinstance(uid,str) or uid=="owner":raise ValueError("Benutzer und Geltungsbereich erforderlich")
        perms=self.normalize_perms(perms);self.delegation(p,zone,perms,inherit)
        if not p.get("owner") and uid not in {u["id"] for u in self.users_visible(p)["users"]}:raise Denied("Benutzer nicht in deinem Verwaltungsbereich")
        if not self.db.execute("SELECT 1 FROM users WHERE id=? AND active=1",(uid,)).fetchone():raise ValueError("Benutzer nicht aktiv oder unbekannt")
        source=None
        if replace_id is not None:
            if not isinstance(replace_id,str):raise ValueError("Ungültige Freigabe")
            source=self.db.execute("SELECT * FROM grants WHERE id=? AND user_id=?",(replace_id,uid)).fetchone()
            if not source:raise Denied("Freigabe nicht verfügbar")
            self.delegation(p,source["zone_id"],json.loads(source["perms"]),bool(source["inherit"]))
        old=self.db.execute("SELECT * FROM grants WHERE user_id=? AND zone_id=?",(uid,zone)).fetchone()
        if source and old and source["id"]!=old["id"]:raise ValueError("Für die Zielzone besteht bereits eine Freigabe")
        if old:
            # Cannot overwrite or diminish a grant outside the caller's own delegatable scope.
            self.delegation(p,zone,json.loads(old["perms"]),bool(old["inherit"]))
            self.db.execute("DELETE FROM grants WHERE id=?",(old["id"],))
        gid=self._grant(p,uid,zone,perms,inherit)
        if source and source["zone_id"]!=zone:
            self.db.execute("DELETE FROM grants WHERE id=?",(source["id"],))
            self.audit(p["id"],"","grant_moved_out",uid,zone=source["zone_id"])
        return gid
    def grant_revoke(self,p,gid):
        if not isinstance(gid,str):raise ValueError("Ungültige Berechtigung")
        r=self.db.execute("SELECT * FROM grants WHERE id=?",(gid,)).fetchone()
        if not r:raise Denied("Berechtigung nicht verfügbar")
        self.delegation(p,r["zone_id"],json.loads(r["perms"]),bool(r["inherit"]))
        self.db.execute("DELETE FROM grants WHERE id=?",(gid,))
        self.audit(p["id"],"","grant_revoked",r["user_id"],zone=r["zone_id"])
    def users_visible(self,p):
        managed={z["id"] for z in self.zone_tree(p) if "manage" in z["perms"]}
        rows=[]
        for r in self.db.execute("SELECT g.id,g.user_id,g.zone_id,g.perms,g.inherit,u.name,u.active,u.expires FROM grants g JOIN users u ON g.user_id=u.id ORDER BY u.name,g.zone_id"):
            if r["zone_id"] not in managed:continue
            q=dict(r);q["perms"]=json.loads(q["perms"]);q["inherit"]=bool(q["inherit"]);q["editable"]=False
            try:self.delegation(p,q["zone_id"],q["perms"],q["inherit"]);q["editable"]=True
            except Denied:pass
            rows.append(q)
        users=[]
        if p.get("owner"):
            users=[dict(r) for r in self.db.execute("SELECT id,name,username,active,must_change,temp_until,(password_hash IS NOT NULL) AS password_set FROM users WHERE id!='owner' ORDER BY name")]
        else:
            ids={r["user_id"] for r in rows}
            users=[dict(r) for r in self.db.execute("SELECT id,name,username,active,must_change,temp_until,(password_hash IS NOT NULL) AS password_set FROM users WHERE id!='owner' ORDER BY name") if r["id"] in ids]
        return {"grants":rows,"users":users}
    def deactivate_user(self,p,uid):
        if not p.get("owner"):raise Denied("Nur Systemadministrator kann globale Konten deaktivieren")
        if not isinstance(uid,str) or uid=="owner" or not self.db.execute("UPDATE users SET active=0 WHERE id=? AND active=1",(uid,)).rowcount:raise ValueError("Benutzer nicht aktiv")
        self.db.execute("DELETE FROM sessions WHERE user_id=?",(uid,))
        self.audit(p["id"],"","user_disabled",uid,zone=ROOT_ZONE)
    def move_agent(self,p,aid,dest):
        src=self.agent_zone(aid);self.require(p,src,"manage");self.require(p,dest,"manage")
        row=self.db.execute("SELECT isolation,last_seen FROM agents WHERE id=?",(aid,)).fetchone()
        self.expire();self.expire_updates()
        if (row["isolation"]!="normal" and not (row["isolation"]=="unknown" and row["last_seen"]==0)) or self.db.execute("SELECT 1 FROM commands WHERE agent=? AND status IN ('queued','dispatched','running')",(aid,)).fetchone():raise ValueError("Gerät muss vor Verschiebung freigegeben sein und darf keine offenen Aktionen haben")
        if self.db.execute("SELECT 1 FROM agent_rollouts WHERE agent=? AND status IN ('downloaded','staged')",(aid,)).fetchone():raise ValueError("Pending agent update must finish before moving device")
        self.db.execute("UPDATE agent_rollouts SET status='cancelled',updated=? WHERE agent=? AND status='queued'",(now(),aid))
        self.db.execute("DELETE FROM agent_update_reports WHERE agent=?",(aid,))
        self.db.execute("DELETE FROM sensor_reports WHERE agent=?",(aid,));self.db.execute("DELETE FROM sensor_samples WHERE agent=?",(aid,))
        self.db.execute("DELETE FROM behavior_samples WHERE agent=?",(aid,));self.db.execute("DELETE FROM behavior_models WHERE agent=?",(aid,))
        self.db.execute("UPDATE wipe_requests SET status='invalidated',updated=? WHERE agent=? AND status IN ('pending','approved')",(now(),aid));self.db.execute("UPDATE agents SET zone_id=?,auto=0,remediation_auto=0,last_remediation_scan=0,last_remediation_result='' WHERE id=?",(dest,aid));self.db.execute("DELETE FROM agent_diagnostics WHERE agent=?",(aid,))
        self.audit(p["id"],aid,"agent_moved_out","Interner Zonenwechsel",zone=src);self.audit(p["id"],aid,"agent_moved_in","Interner Zonenwechsel; Automatik deaktiviert",zone=dest)
