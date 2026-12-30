"""Authenticated, zone-scoped update catalog and explicitly selected Linux test groups."""
import json,pathlib,re,secrets,time
from access import Denied,ROOT_ZONE
from update_schedule import ScheduleManager,MAX_DELAY,earliest_allowed,window_deadline
from agent_update import MAX_BUNDLE,verify_bundle,release_id,version_tuple,valid_id,validate_public,canonical,decode
ACTIVE=("queued","downloaded","staged")
TERMINAL=("applied","rolled_back","failed","cancelled","expired")

class UpdateManager(ScheduleManager):
    def migrate_updates(self):
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS agent_releases(
          id TEXT PRIMARY KEY, version TEXT NOT NULL, platform TEXT NOT NULL, commit_sha TEXT NOT NULL,
          key_fingerprint TEXT NOT NULL, created INTEGER NOT NULL, bundle BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS agent_update_reports(
          agent TEXT PRIMARY KEY, mode TEXT NOT NULL, version TEXT NOT NULL, reported INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS agent_rollouts(
          id TEXT PRIMARY KEY, release_id TEXT NOT NULL, agent TEXT NOT NULL, zone_id TEXT NOT NULL,
          actor TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
          status TEXT NOT NULL, updated INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS rollout_agent ON agent_rollouts(agent,status);
        """)
        self.migrate_schedule()
    def update_personal(self,p):
        if not p.get("csrf") or p.get("must_change"):raise Denied("Personal account required")
    def update_key_status(self):
        try:return validate_public(self.update_key)
        except Exception:return None
    def release_rows(self):
        return [dict(x) for x in self.db.execute("SELECT id,version,platform,commit_sha,key_fingerprint,created FROM agent_releases ORDER BY created DESC,id")]
    def import_release(self,p,body,ip):
        self.settings_owner(p)
        if set(body)!={"bundle","password"} or not isinstance(body["bundle"],str):raise ValueError("Signed release required")
        self.wipe_stepup(p,body["password"],ip)
        raw=body["bundle"].encode("utf-8")
        if len(raw)>MAX_BUNDLE:raise ValueError("Release too large")
        try:
            m,_,fp=verify_bundle(raw,self.update_key);raw=canonical(decode(raw))
        except Exception:raise ValueError("Signature, trusted key or package verification failed") from None
        rid=release_id(m)
        if self.db.execute("SELECT 1 FROM agent_releases WHERE id=?",(rid,)).fetchone():return {"id":rid,"version":m["version"]}
        rows=self.release_rows()
        if len(rows)>=30:raise ValueError("Release catalog limit reached")
        if any(x["platform"]==m["platform"] and version_tuple(x["version"])>=version_tuple(m["version"]) for x in rows):raise ValueError("Release version must increase")
        self.db.execute("INSERT INTO agent_releases VALUES(?,?,?,?,?,?,?)",(rid,m["version"],m["platform"],m["commit"],fp,int(time.time()),raw))
        self.audit(p["id"],"","agent_release_imported",m["version"]+" "+rid,zone=ROOT_ZONE)
        return {"id":rid,"version":m["version"]}
    def expire_updates(self):
        now=int(time.time())
        self.db.execute("UPDATE agent_rollouts SET status='expired',updated=? WHERE status IN ('queued','downloaded','staged') AND expires<?",(now,now))
    def update_snapshot(self,p):
        self.update_personal(p);self.expire_updates()
        zones={z["id"]:z for z in self.zone_tree(p)}
        releases=self.release_rows();fp=self.update_key_status() if p.get("owner") else None
        items=[]
        for r in self.db.execute("SELECT a.id,a.label,a.platform,a.zone_id,a.last_seen,a.isolation,d.data,u.mode AS update_mode,u.version AS update_version,u.reported FROM agents a LEFT JOIN agent_diagnostics d ON d.agent=a.id LEFT JOIN agent_update_reports u ON u.agent=a.id"):
            if r["zone_id"] not in zones or r["id"] not in self.agents:continue
            d=json.loads(r["data"]) if r["data"] else {}
            recent=bool(r["reported"] and int(time.time())-r["reported"]<=90)
            mode=r["update_mode"] if recent else "unknown"
            installed=r["update_version"] if recent else d.get("version")
            candidates=[x for x in releases if x["platform"]==r["platform"]]
            latest=max(candidates,key=lambda x:version_tuple(x["version"])) if candidates else None
            try:newer=bool(latest and installed and version_tuple(latest["version"])>version_tuple(installed))
            except ValueError:newer=False
            can_update="update" in zones[r["zone_id"]]["perms"]
            items.append({"id":r["id"],"label":r["label"],"platform":r["platform"],"zone_id":r["zone_id"],
                          "version":installed,"online":0<int(time.time())-r["last_seen"]<=90 or r["last_seen"]==int(time.time()),
                          "mode":mode,"available_version":latest["version"] if newer else None,
                          "can_update":can_update,"eligible":can_update and newer and mode in ("manual","automatic") and recent and r["isolation"]=="normal"})
        zone_ids=list(zones);rolls=[]
        if zone_ids:
            ph=",".join("?" for _ in zone_ids)
            rolls=[dict(x) for x in self.db.execute("SELECT r.*,v.version FROM agent_rollouts r JOIN agent_releases v ON v.id=r.release_id WHERE r.zone_id IN ("+ph+") ORDER BY r.created DESC LIMIT 100",zone_ids)]
        return {"releases":releases,"agents":items,"rollouts":rolls,"key_fingerprint":fp,"owner":bool(p.get("owner")),"windows":self.schedule_snapshot(p,zones)}
    def create_rollout(self,p,body,ip):
        self.update_personal(p);self.expire_updates()
        if set(body) not in ({"release_id","agents","password"},{"release_id","agents","password","not_before"}) or not valid_id(body["release_id"],64):raise ValueError("Release required")
        ids=body["agents"]
        if not isinstance(ids,list) or not 1<=len(ids)<=20 or any(not isinstance(x,str) or len(x)>100 for x in ids) or len(set(ids))!=len(ids):raise ValueError("Select 1–20 different devices")
        rel=self.db.execute("SELECT * FROM agent_releases WHERE id=?",(body["release_id"],)).fetchone()
        if not rel or rel["key_fingerprint"]!=self.update_key_status():raise ValueError("Release is not signed by the active trusted key")
        self.wipe_stepup(p,body["password"],ip)
        now=int(time.time())
        not_before=body.get("not_before",0)
        if type(not_before) is not int or not_before<0 or (not_before and not now-60<=not_before<=now+MAX_DELAY):raise ValueError("Schedule must be within the next seven days")
        start=max(now,not_before);expires=start+86400
        plans=[];checked={}
        for aid in ids:
            zone=self.agent_zone(aid);self.require(p,zone,"update")
            row=self.db.execute("SELECT a.*,u.mode AS update_mode,u.version AS update_version,u.reported FROM agents a LEFT JOIN agent_update_reports u ON u.agent=a.id WHERE a.id=?",(aid,)).fetchone()
            if not row or row["platform"]!="Linux" or row["isolation"]!="normal" or not row["reported"] or not 0<=now-row["reported"]<=90 or row["update_mode"] not in ("manual","automatic"):
                raise ValueError("Selected device is not ready for a signed update")
            if version_tuple(row["update_version"])>=version_tuple(rel["version"]):raise ValueError("No downgrade or same-version reinstall")
            if self.db.execute("SELECT 1 FROM agent_rollouts WHERE agent=? AND status IN ('queued','downloaded','staged')",(aid,)).fetchone():raise ValueError("Device already has an active rollout")
            if self.db.execute("SELECT 1 FROM commands WHERE agent=? AND status IN ('queued','dispatched','running')",(aid,)).fetchone():raise ValueError("Response action in progress")
            if zone not in checked:checked[zone]=earliest_allowed(self.current_windows(zone),start,expires)
            if checked[zone] is None:raise ValueError("No matching maintenance window in the 24-hour rollout interval")
            plans.append((secrets.token_hex(16),aid,zone))
        for rid,aid,zone in plans:
            self.db.execute("INSERT INTO agent_rollouts(id,release_id,agent,zone_id,actor,created,expires,status,updated,not_before) VALUES(?,?,?,?,?,?,?,'queued',?,?)",(rid,rel["id"],aid,zone,p["id"],now,expires,now,start))
            self.audit(p["id"],aid,"agent_update_queued",rel["version"]+" "+rid+" start="+str(start),zone=zone)
        return {"queued":len(plans),"not_before":start,"expires":expires}
    def cancel_rollout(self,p,body):
        self.update_personal(p);self.expire_updates()
        if set(body)!={"id"} or not valid_id(body["id"]):raise ValueError("Invalid rollout")
        r=self.db.execute("SELECT * FROM agent_rollouts WHERE id=?",(body["id"],)).fetchone()
        if not r:raise Denied("Rollout unavailable")
        self.require(p,r["zone_id"],"update")
        if r["status"]!="queued":raise ValueError("Only updates not yet downloaded can be cancelled")
        self.db.execute("UPDATE agent_rollouts SET status='cancelled',updated=? WHERE id=?",(int(time.time()),r["id"]))
        self.audit(p["id"],r["agent"],"agent_update_cancelled",r["id"],zone=r["zone_id"])
        return {"ok":True}
    def update_report(self,aid,body,transport,platform):
        if transport!="pq-hybrid" or platform!="Linux" or not isinstance(body,dict):return
        mode=body.get("mode");version=body.get("version")
        if mode not in ("manual","automatic","disabled"):return
        try:version_tuple(version)
        except ValueError:return
        t=int(time.time())
        self.db.execute("INSERT INTO agent_update_reports VALUES(?,?,?,?) ON CONFLICT(agent) DO UPDATE SET mode=excluded.mode,version=excluded.version,reported=excluded.reported",(aid,mode,version,t))
        rid=body.get("assignment");status=body.get("status")
        if not valid_id(rid) or status not in ("staged","applied","rolled_back","failed"):return
        r=self.db.execute("SELECT r.*,v.version FROM agent_rollouts r JOIN agent_releases v ON v.id=r.release_id WHERE r.id=? AND r.agent=?",(rid,aid)).fetchone()
        if not r or r["zone_id"]!=self.agent_zone(aid) or r["status"] not in ("downloaded","staged","expired"):return
        if status=="staged" and r["status"]=="expired":return
        if status=="applied" and version_tuple(version)!=version_tuple(r["version"]):return
        if r["status"]!=status:
            self.db.execute("UPDATE agent_rollouts SET status=?,updated=? WHERE id=?",(status,t,rid))
            self.audit("agent",aid,"agent_update_"+status,rid,zone=r["zone_id"])
    def offer_update(self,aid,transport):
        if transport!="pq-hybrid":return None
        self.expire_updates()
        r=self.db.execute("""SELECT r.*,v.version,v.key_fingerprint,u.mode,u.version AS installed,u.reported,a.isolation FROM agent_rollouts r
          JOIN agent_releases v ON v.id=r.release_id JOIN agent_update_reports u ON u.agent=r.agent JOIN agents a ON a.id=r.agent
          WHERE r.agent=? AND r.status IN ('queued','downloaded','staged') AND r.zone_id=a.zone_id ORDER BY r.created LIMIT 1""",(aid,)).fetchone()
        if not r or not 0<=int(time.time())-r["reported"]<=90 or r["mode"] not in ("manual","automatic") or r["isolation"]!="normal" or version_tuple(r["installed"])>=version_tuple(r["version"]):return None
        at=int(time.time())
        actor={"id":r["actor"],"owner":r["actor"]=="owner"}
        if "update" not in self.rights(actor,r["zone_id"]):
            if r["status"]=="queued":
                self.db.execute("UPDATE agent_rollouts SET status='cancelled',updated=? WHERE id=?",(at,r["id"]))
                self.audit("system",aid,"agent_update_permission_revoked",r["id"],zone=r["zone_id"])
            return None
        if at<r["not_before"] or not window_deadline(self.current_windows(r["zone_id"]),at,r["expires"]):return None
        if self.db.execute("SELECT 1 FROM commands WHERE agent=? AND status IN ('queued','dispatched','running')",(aid,)).fetchone():return None
        if r["key_fingerprint"]!=self.update_key_status():return None
        return {"assignment":r["id"],"release_id":r["release_id"],"version":r["version"],"expires":r["expires"]}
    def download_update(self,aid,body,transport):
        if transport!="pq-hybrid" or set(body)!={"assignment"} or not valid_id(body["assignment"]):raise Denied("Strict PQ update required")
        offer=self.offer_update(aid,transport)
        if not offer or offer["assignment"]!=body["assignment"]:raise Denied("No active assignment")
        r=self.db.execute("SELECT * FROM agent_releases WHERE id=?",(offer["release_id"],)).fetchone()
        if r["key_fingerprint"]!=self.update_key_status():raise Denied("Signing key changed")
        if self.db.execute("UPDATE agent_rollouts SET status='downloaded',updated=? WHERE id=? AND status='queued'",(int(time.time()),offer["assignment"])).rowcount:
            self.audit("agent",aid,"agent_update_downloaded",offer["assignment"],zone=self.agent_zone(aid))
        return {"bundle":bytes(r["bundle"]).decode("ascii")}
