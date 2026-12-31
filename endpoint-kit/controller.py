#!/usr/bin/env python3
"""Vigil XDR prototype control plane. No arbitrary remote execution."""
import argparse, sys, math, hashlib, hmac, http.server, ipaddress, json, os, pathlib, secrets, sqlite3, ssl, threading, time, urllib.parse
from datetime import datetime, timezone
from access import ZoneAccess,OWNER,ROOT_ZONE,Denied
from accounts import Accounts,LoginLimited
from settings import Settings,active_network,endpoint_origin
from connection_diagnostics import ConnectionDiagnostics,agent_summary,unavailable
from health_monitor import HealthSettings,HealthMonitor
from updates import UpdateManager
from behavior import BehaviorAnalytics
from detection import DetectionEngine
from investigation import InvestigationAnalytics
from integrations import Integrations
from security_automation import SecurityAutomation,SecurityRunner
from dashboard import Dashboard
from agent_inventory import AgentInventory
from agent_readiness import readiness
from software_inventory import SoftwareInventory
from ai_telemetry import normalize as normalize_ai
from sensor_policy import SensorPolicies
from agent_update import version_tuple
from monitor import integrity_digest,VERSION as AGENT_VERSION
from http.cookies import SimpleCookie,CookieError
ROOT = pathlib.Path(__file__).resolve().parent
LIMIT=1_000_000
ACTIONS={"isolate","release","health","scan_quick","diagnostics","inventory","scan_cancel","quarantine"}
SOURCES={"endpoint","identity","network","cloud","ai"}
def now(): return int(time.time())
def canonical(v): return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def signature(token, cmd): return hmac.new(token.encode(),canonical(cmd),hashlib.sha256).hexdigest()
def same(x,y): return isinstance(x,str) and isinstance(y,str) and hmac.compare_digest(x,y)
def ts(): return datetime.now(timezone.utc).isoformat()
def load_json(p): return json.loads(pathlib.Path(p).read_text(encoding="utf-8"))
def valid_event(x):
    if isinstance(x,dict) and "schema" in x:return normalize_ai(x)
    if not isinstance(x,dict) or x.get("source") not in SOURCES: return None
    if not isinstance(x.get("action"),str): return None
    return {"timestamp": str(x.get("timestamp",ts()))[:60],"source":x["source"],"asset":str(x.get("asset",""))[:100],"actor":str(x.get("actor","local"))[:100],"action":x["action"][:150],"message":str(x.get("message",""))[:1000],"bytes":max(0,min(float(x.get("bytes",0)),1e12)) if isinstance(x.get("bytes"),(float,int)) else 0,"count":max(0,min(float(x.get("count",1)),1e12)) if isinstance(x.get("count"),(float,int)) else 1,"indicators":[s[:80].lower() for s in x.get("indicators",[])[:40] if isinstance(s,str)] if isinstance(x.get("indicators"),list) else [],"baseline":x.get("baseline") is True}
def bounded_number(x,maximum=100):
    return round(max(0,min(maximum,float(x))),1) if type(x) in (int,float) and math.isfinite(x) else None
def sanitize_diagnostics(value,transport):
    if not isinstance(value,dict):return None
    procs=[]
    for p in value.get("processes",[])[:80] if isinstance(value.get("processes"),list) else []:
        if not isinstance(p,dict) or type(p.get("pid")) is not int or not 0<=p["pid"]<2**32:continue
        name=p.get("name")
        if not isinstance(name,str):continue
        procs.append({"pid":p["pid"],"name":name[:100],"cpu_pct":bounded_number(p.get("cpu_pct")),"memory_pct":bounded_number(p.get("memory_pct")),"memory_mb":bounded_number(p.get("memory_mb"),1e9),"cpu_seconds":bounded_number(p.get("cpu_seconds"),1e12)})
    version=str(value.get("version",""))[:20];reported=value.get("integrity")
    try:expected=integrity_digest()
    except Exception:expected=None
    integrity="unknown"
    if version==AGENT_VERSION and isinstance(reported,str) and len(reported)==64 and all(x in "0123456789abcdef" for x in reported) and expected:integrity="match" if hmac.compare_digest(reported,expected) else "mismatch"
    result={"version":version,"cpu_pct":bounded_number(value.get("cpu_pct")),"memory_pct":bounded_number(value.get("memory_pct")),"disk_pct":bounded_number(value.get("disk_pct")),"process_count":int(bounded_number(value.get("process_count"),100000) or 0),"processes":procs,"scanner":value.get("scanner") if value.get("scanner") in ("Microsoft Defender","ClamAV") else None,"integrity":integrity,"service_mode":value.get("service_mode") is True,"transport":transport,"sampled_at":now()}
    # The receipt timestamp is server-owned; the separate agent measurement timestamp is only a freshness hint.
    sampled=value.get("sampled_at")
    if type(sampled) is int and -30<=result["sampled_at"]-sampled<=300:result["reported_sampled_at"]=sampled
    scan=value.get("last_scan")
    if isinstance(scan,dict) and scan.get("status") in ("scan_clean","scan_detected","scan_failed","scan_requested","scan_unavailable","scan_cancelled","quarantine_reported","quarantine_failed"):result["last_scan"]={"status":scan["status"],"detail":str(scan.get("detail",""))[:400]}
    result["remediation_ready"]=value.get("remediation_ready") is True
    result["remediation_auto_allowed"]=result["remediation_ready"] and value.get("remediation_auto_allowed") is True
    inv=value.get("inventory")
    if isinstance(inv,dict):
        services=[]
        for item in inv.get("services",[])[:80] if isinstance(inv.get("services"),list) else []:
            if isinstance(item,dict) and isinstance(item.get("name"),str):
                services.append({"name":item["name"][:100],"status":str(item.get("status",""))[:30]})
        result["inventory"]={k:str(inv.get(k,""))[:100] for k in ("os","architecture","hostname","python")}
        result["inventory"].update({"cores":int(bounded_number(inv.get("cores"),4096) or 0),"uptime_seconds":bounded_number(inv.get("uptime_seconds"),1e9),"services":services,"sampled_at":int(bounded_number(inv.get("sampled_at"),1e10) or 0)})
    return result
class Store(ZoneAccess,Accounts,Settings,HealthSettings,UpdateManager,BehaviorAnalytics,DetectionEngine,SensorPolicies,InvestigationAnalytics,Integrations,SecurityAutomation,Dashboard,SoftwareInventory,AgentInventory):
    def __init__(self,path,agents,update_key="/etc/vigil-xdr/agent-update-public.pem"):
        self.db=sqlite3.connect(path,check_same_thread=False)
        self.db.row_factory=sqlite3.Row; self.lock=threading.RLock(); self.agents=agents; self.update_key=pathlib.Path(update_key)
        with self.db:
            self.db.executescript("""CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, label TEXT, platform TEXT, last_seen INTEGER, mode TEXT, isolation TEXT, auto INTEGER DEFAULT 0, auto_local INTEGER DEFAULT 0, last_auto INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS enrollment(id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, label TEXT NOT NULL, platform TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, used INTEGER DEFAULT 0, revoked INTEGER DEFAULT 0, agent TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS registered_agents(id TEXT PRIMARY KEY, token TEXT NOT NULL, label TEXT NOT NULL, platform TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS commands(id TEXT PRIMARY KEY, agent TEXT, action TEXT, issued INTEGER, expires INTEGER, duration INTEGER, origin TEXT, status TEXT, detail TEXT DEFAULT '', result_time INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, agent TEXT, received INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, actor TEXT, agent TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS agent_diagnostics(agent TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS wipe_requests(id TEXT PRIMARY KEY, agent TEXT NOT NULL, zone_id TEXT NOT NULL, requester TEXT NOT NULL, reason TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, status TEXT NOT NULL, approver TEXT DEFAULT '', updated INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS wipe_zone ON wipe_requests(zone_id,created);
CREATE TABLE IF NOT EXISTS response_policy(id INTEGER PRIMARY KEY CHECK(id=1), wipe_mode TEXT NOT NULL DEFAULT 'dual');
INSERT OR IGNORE INTO response_policy(id) VALUES(1);""")
            self.migrate_access();self.migrate_accounts();self.migrate_settings();self.migrate_health();self.migrate_updates();self.migrate_behavior();self.migrate_detection();self.migrate_sensors();self.migrate_integrations();self.migrate_security_automation();self.migrate_dashboard();self.migrate_software_inventory();self.migrate_agent_inventory()
            cols={r["name"] for r in self.db.execute("PRAGMA table_info(agents)")}
            for col,decl in (("remediation_auto","INTEGER NOT NULL DEFAULT 0"),("last_remediation_scan","INTEGER NOT NULL DEFAULT 0"),("last_remediation_result","TEXT NOT NULL DEFAULT ''")):
                if col not in cols:self.db.execute(f"ALTER TABLE agents ADD COLUMN {col} {decl}")
            for row in self.db.execute("SELECT * FROM registered_agents"):
                if row["id"] in agents:raise ValueError("ID collision in dynamic registrations")
                agents[row["id"]]={"token":row["token"],"label":row["label"],"platform":row["platform"],"auto_allowed":False}
            for aid,cfg in agents.items():
                self.db.execute("INSERT OR IGNORE INTO agents(id,label,platform,last_seen,mode,isolation) VALUES(?,?,?,0,'unknown','unknown')",(aid,cfg.get("label",aid),cfg.get("platform","unknown")))
    def enrollment_create(self,label,platform,ttl,zone=ROOT_ZONE,actor="owner"):
        if not isinstance(label,str) or len(label)>80 or platform not in ("Windows","Linux","macOS","Android") or type(ttl) is not int or ttl not in (15,30,60,120):raise ValueError("Ungültige Enrollment-Konfiguration")
        with self.lock,self.db:
            if zone not in self.zones_map():raise ValueError("Zone nicht vorhanden")
            if len(self.agents)>=500 or self.db.execute("SELECT count(*) FROM enrollment WHERE used=0 AND revoked=0 AND expires>?",(now(),)).fetchone()[0]>=100:raise ValueError("Registrierungsgrenze erreicht")
            token="mp_enr_"+secrets.token_urlsafe(36); eid=secrets.token_hex(12);created=now();expires=created+ttl*60
            self.db.execute("INSERT INTO enrollment(id,digest,label,platform,created,expires,zone_id) VALUES(?,?,?,?,?,?,?)",(eid,hashlib.sha256(token.encode()).hexdigest(),label.strip(),platform,created,expires,zone))
            self.audit(actor,"","enrollment_create",eid+" "+platform,zone=zone)
            return {"id":eid,"token":token,"expires":expires,"zone_id":zone}
    def enrollment_list(self,p=OWNER):
        with self.lock,self.db:
            zones=[z["id"] for z in self.zone_tree(p) if "enroll" in z["perms"]]
            if not zones:return []
            ph=",".join("?" for _ in zones)
            rows=[dict(r) for r in self.db.execute(f"SELECT id,label,platform,created,expires,used,revoked,agent,zone_id FROM enrollment WHERE zone_id IN ({ph}) ORDER BY created DESC LIMIT 100",zones)]
            for r in rows:r["status"]="used" if r["used"] else "revoked" if r["revoked"] else "expired" if r["expires"]<=now() else "pending"
            return rows
    def enrollment_revoke(self,eid,p=OWNER):
        if not isinstance(eid,str) or len(eid)!=24:raise ValueError("Ungültige Enrollment-ID")
        with self.lock,self.db:
            row=self.db.execute("SELECT zone_id FROM enrollment WHERE id=?",(eid,)).fetchone()
            if not row:raise Denied("Enrollment nicht verfügbar")
            self.require(p,row["zone_id"],"enroll")
            changed=self.db.execute("UPDATE enrollment SET revoked=1 WHERE id=? AND used=0 AND revoked=0",(eid,)).rowcount
            if not changed:raise ValueError("Nur bisher ungenutzte Tokens können widerrufen werden")
            self.audit(p["id"],"","enrollment_revoke",eid,zone=row["zone_id"])
    def enroll(self,token,body):
        if not isinstance(token,str) or not token.startswith("mp_enr_") or len(token)>100:raise PermissionError("Enrollment nicht autorisiert")
        platform=body.get("platform"); host=body.get("hostname","")
        if platform not in ("Windows","Linux","macOS","Android") or not isinstance(host,str) or len(host)>100:raise ValueError("Ungültiger Client")
        digest=hashlib.sha256(token.encode()).hexdigest()
        with self.lock,self.db:
            row=self.db.execute("SELECT * FROM enrollment WHERE digest=?",(digest,)).fetchone()
            if not row or row["used"] or row["revoked"] or row["expires"]<=now() or row["platform"]!=platform:raise PermissionError("Enrollment abgelaufen, unzulässig oder bereits verwendet")
            if len(self.agents)>=500:raise ValueError("Registrierungsgrenze erreicht")
            aid="MP-"+secrets.token_hex(8).upper();key=secrets.token_urlsafe(48);label=row["label"] or host.strip() or aid
            self.db.execute("INSERT INTO registered_agents(id,token,label,platform) VALUES(?,?,?,?)",(aid,key,label,platform))
            self.db.execute("INSERT INTO agents(id,label,platform,last_seen,mode,isolation,zone_id) VALUES(?,?,?,0,'unknown','unknown',?)",(aid,label,platform,row["zone_id"]))
            self.db.execute("UPDATE enrollment SET used=?,agent=? WHERE id=?",(now(),aid,row["id"]))
            self.audit("agent",aid,"enrolled",platform,zone=row["zone_id"])
            self.agents[aid]={"token":key,"label":label,"platform":platform,"auto_allowed":False}
            return {"agent_id":aid,"token":key}
    def audit(self,actor,agent,action,detail="",zone=None):
        if zone is None:zone=self.agent_zone(agent) if agent else ROOT_ZONE
        self.db.execute("INSERT INTO audit(at,actor,agent,action,detail,zone_id) VALUES(?,?,?,?,?,?)",(now(),actor,agent,action,str(detail)[:500],zone))
    def expire(self):
        self.db.execute("UPDATE wipe_requests SET status='expired',updated=? WHERE status IN ('pending','approved') AND expires<=?",(now(),now()))
        self.db.execute("UPDATE commands SET status='expired',detail='Dispatch deadline passed' WHERE status IN ('queued','dispatched') AND expires<?",(now(),))
        self.db.execute("UPDATE commands SET status='failed',detail='Scan-Ergebnis nicht empfangen' WHERE status='running' AND issued<?",(now()-900,))
    def queue(self,aid,act,duration,origin,actor=None):
        if aid not in self.agents or act not in ACTIONS: raise ValueError("Unbekannter Agent oder Aktion")
        platform_name=self.agents[aid].get("platform")
        if platform_name=="Android":raise ValueError("Android unterstützt derzeit nur Registrierung und Kontakt")
        if platform_name=="macOS" and act in ("isolate","release"):raise ValueError("macOS-Netzwerkisolation ist noch nicht freigegeben")
        self.expire()
        if act in ("inventory","scan_cancel","quarantine"):
            row=self.db.execute("SELECT data FROM agent_diagnostics WHERE agent=?",(aid,)).fetchone()
            version=json.loads(row["data"]).get("version","") if row else ""
            try: compatible=version_tuple(version)>=(0,9,0)
            except ValueError: compatible=False
            if not compatible:raise ValueError("Für diese Aktion Agent aktualisieren")
        if act in ("scan_quick","quarantine","scan_cancel"):
            diag=self.db.execute("SELECT data FROM agent_diagnostics WHERE agent=?",(aid,)).fetchone()
            d=json.loads(diag["data"]) if diag else {}
            if not d.get("scanner"):raise ValueError("Kein Virenscanner am Gerät verfügbar")
            busy=self.db.execute("SELECT 1 FROM commands WHERE agent=? AND action IN ('scan_quick','quarantine') AND status IN ('queued','dispatched','running')",(aid,)).fetchone()
            if act=="scan_cancel":
                if d.get("scanner")!="ClamAV" or not busy:raise ValueError("Kein abbrechbarer ClamAV-Auftrag")
            elif busy:raise ValueError("Ein Virenscan läuft bereits")
            if act=="quarantine":
                if not d.get("remediation_ready") or d.get("scanner")!="ClamAV":raise ValueError("Lokale Quarantäne nicht freigegeben")
                last=self.db.execute("SELECT id,status,result_time FROM commands WHERE agent=? AND action='scan_quick' ORDER BY issued DESC,rowid DESC LIMIT 1",(aid,)).fetchone()
                if not last or last["status"]!="scan_detected" or now()-last["result_time"]>900:raise ValueError("Frischer bestätigter Scannerfund erforderlich")
        row=self.db.execute("SELECT * FROM agents WHERE id=?",(aid,)).fetchone()
        if not row or now()-row["last_seen"]>90: raise ValueError("Agent offline; keine Aktion eingereiht")
        if act=="release":
            self.db.execute("UPDATE commands SET status='cancelled',detail='Release requested' WHERE agent=? AND action='isolate' AND status IN ('queued','dispatched')",(aid,))
        elif self.db.execute("SELECT 1 FROM commands WHERE agent=? AND status IN ('queued','dispatched')",(aid,)).fetchone():
            raise ValueError("Agent hat bereits eine offene Aktion")
        cid=secrets.token_hex(16); t=now()
        self.db.execute("INSERT INTO commands(id,agent,action,issued,expires,duration,origin,status,zone_id) VALUES(?,?,?,?,?,?,?,'queued',?)",(cid,aid,act,t,t+90,duration,origin,row["zone_id"]))
        self.audit(actor or origin,aid,act,"queued "+cid,zone=row["zone_id"])
        if act=="quarantine":self.db.execute("UPDATE agents SET last_remediation_result=?,last_remediation_scan=? WHERE id=?",(last["id"],t,aid))
        return cid
    def wipe_stepup(self,p,password,ip):
        # A session-bound personal password is mandatory, including for owner.
        if not p.get("csrf"):raise Denied("Persönliche Anmeldung erforderlich; kein API-Token")
        row=self.db.execute("SELECT * FROM users WHERE id=? AND active=1",(p["id"],)).fetchone()
        self.throttle("wipe",ip,p["id"])
        if not row or row["must_change"] or not self.verify_password(row,password):raise Denied("Kennwortbestätigung fehlgeschlagen")
        self.clear_attempts("wipe",ip,p["id"])
    def wipe_mode(self):
        return self.db.execute("SELECT wipe_mode FROM response_policy WHERE id=1").fetchone()[0]
    def set_wipe_mode(self,p,body,ip):
        if not p.get("owner"):raise Denied("Nur Hauptadministrator")
        mode=body.get("mode")
        if mode not in ("dual","single"):raise ValueError("Ungültige Richtlinie")
        self.wipe_stepup(p,body.get("password"),ip)
        self.db.execute("UPDATE response_policy SET wipe_mode=? WHERE id=1",(mode,))
        self.audit(p["id"],"","wipe_policy_changed",mode,zone=ROOT_ZONE)
        return {"mode":mode}
    def wipe_request(self,p,body,ip):
        aid=body.get("agent")
        if not isinstance(aid,str):raise ValueError("Gerät erforderlich")
        zone=self.agent_zone(aid);self.require(p,zone,"wipe")
        if body.get("confirm")!=aid or body.get("authorized") is not True:raise ValueError("Geräte-ID und Freigabe bestätigen")
        reason=body.get("reason")
        if not isinstance(reason,str) or not 8<=len(reason.strip())<=500:raise ValueError("Begründung (8–500 Zeichen) erforderlich")
        self.wipe_stepup(p,body.get("password"),ip);self.expire()
        if self.db.execute("SELECT 1 FROM wipe_requests WHERE agent=? AND status IN ('pending','approved')",(aid,)).fetchone():raise ValueError("Ein aktiver Löschantrag ist bereits vorhanden")
        if self.db.execute("SELECT count(*) FROM wipe_requests WHERE requester=? AND created>?",(p["id"],now()-3600)).fetchone()[0]>=10:raise ValueError("Zu viele Anträge in der letzten Stunde")
        rid=secrets.token_hex(16);t=now()
        status="approved" if self.wipe_mode()=="single" else "pending"
        self.db.execute("INSERT INTO wipe_requests(id,agent,zone_id,requester,reason,created,expires,status,approver,updated) VALUES(?,?,?,?,?,?,?,?,?,?)",(rid,aid,zone,p["id"],reason.strip(),t,t+1800,status,p["id"] if status=="approved" else "",t))
        self.audit(p["id"],aid,"wipe_requested",rid,zone=zone)
        if status=="approved":self.audit(p["id"],aid,"wipe_single_approved",rid,zone=zone)
        return {"id":rid,"status":status,"execution":"external_mdm_required"}
    def wipe_decide(self,p,body,ip,decision):
        rid=body.get("id")
        if not isinstance(rid,str):raise ValueError("Antrags-ID erforderlich")
        self.expire();row=self.db.execute("SELECT * FROM wipe_requests WHERE id=?",(rid,)).fetchone()
        if not row:raise Denied("Antrag nicht verfügbar")
        zone=row["zone_id"];self.require(p,zone,"wipe")
        if self.agent_zone(row["agent"])!=zone:raise Denied("Gerät wurde verschoben")
        if decision=="approve":
            self.require(p,zone,"manage")
            if p["id"]==row["requester"]:raise Denied("Eigene Anträge dürfen nicht freigegeben werden")
            original={"id":row["requester"],"owner":row["requester"]=="owner"}
            u=self.db.execute("SELECT active FROM users WHERE id=?",(row["requester"],)).fetchone()
            if not u or not u["active"] or "wipe" not in self.rights(original,zone):raise Denied("Antragsteller nicht mehr berechtigt")
            if row["status"]!="pending":raise ValueError("Antrag nicht offen")
            if body.get("confirm")!=row["agent"]:raise ValueError("Geräte-ID bestätigen")
            status="approved"
        else:
            if p["id"]!=row["requester"]:self.require(p,zone,"manage")
            if row["status"] not in ("pending","approved"):raise ValueError("Antrag nicht offen")
            status="cancelled"
        self.wipe_stepup(p,body.get("password"),ip)
        self.db.execute("UPDATE wipe_requests SET status=?,approver=?,updated=? WHERE id=?",(status,p["id"] if decision=="approve" else row["approver"],now(),rid))
        self.audit(p["id"],row["agent"],"wipe_"+status,rid,zone=zone)
        return {"id":rid,"status":status,"execution":"external_mdm_required"}
    def wipe_visible(self,p,zones):
        ids=[z["id"] for z in zones if "wipe" in z["perms"]]
        if not ids:return []
        ph=",".join("?" for _ in ids)
        return [dict(r) for r in self.db.execute(f"SELECT * FROM wipe_requests WHERE zone_id IN ({ph}) ORDER BY created DESC,rowid DESC LIMIT 100",ids)]
    def state(self,p=OWNER):
        with self.lock,self.db:
            self.expire();zones=self.zone_tree(p);visible={z["id"]:z for z in zones}
            rows=[dict(r) for r in self.db.execute("SELECT * FROM agents") if r["id"] in self.agents and r["zone_id"] in visible]
            for r in rows:
                r["online"]=0<r["last_seen"] and 0<=now()-r["last_seen"]<=90
                r["response_supported"]=r["platform"]!="Android"
                r["isolation_supported"]=r["platform"] in ("Windows","Linux")
                d=self.db.execute("SELECT data FROM agent_diagnostics WHERE agent=?",(r["id"],)).fetchone()
                r["diagnostics"]=json.loads(d["data"]) if d else None
                r["readiness"]=readiness(r,r["diagnostics"],now())
                r["auto_allowed"]=bool(self.agents[r["id"]].get("auto_allowed",False) and r["auto_local"])
                r["permissions"]=visible[r["zone_id"]]["perms"]
            def records(table,order,limit,ids):
                if not ids:return []
                ph=",".join("?" for _ in ids)
                return [dict(r) for r in self.db.execute(f"SELECT * FROM {table} WHERE zone_id IN ({ph}) ORDER BY {order} LIMIT {limit}",list(ids))]
            events=[dict(json.loads(r["data"]),zone_id=r["zone_id"]) for r in records("events","seq DESC",5000,visible)]
            audit_ids=[z["id"] for z in zones if "manage" in z["perms"]]
            return {"agents":rows,"wipe_policy":self.wipe_mode(),"wipe_requests":self.wipe_visible(p,zones),"commands":records("commands","issued DESC,rowid DESC",100,visible),
                    "audit":records("audit","seq DESC",100,audit_ids),"events":events,"zones":zones,
                    "session":{"id":p["id"],"name":p["name"],"username":p.get("username"),"owner":p.get("owner",False)},"appearance":self.appearance(p),"region":self.region(),**self.users_visible(p)}
    def set_auto(self,aid,enabled,actor="owner"):
        with self.lock,self.db:
            if aid not in self.agents: raise ValueError("Unbekannter Agent")
            row=self.db.execute("SELECT auto_local FROM agents WHERE id=?",(aid,)).fetchone()
            if enabled and self.agents[aid].get("platform") in ("macOS","Android"):raise ValueError("Automatische Isolation nicht verfügbar")
            if enabled and not (self.agents[aid].get("auto_allowed",False) and row["auto_local"]): raise ValueError("Automatik nicht lokal und serverseitig freigegeben")
            self.db.execute("UPDATE agents SET auto=? WHERE id=?",(int(enabled),aid)); self.audit(actor,aid,"auto",str(enabled))
    def set_remediation_auto(self,aid,enabled,p):
        if type(enabled) is not bool:raise ValueError("Status erforderlich")
        diag=self.db.execute("SELECT data FROM agent_diagnostics WHERE agent=?",(aid,)).fetchone()
        d=json.loads(diag["data"]) if diag else {}
        if enabled and not (d.get("scanner")=="ClamAV" and d.get("remediation_auto_allowed")):raise ValueError("Lokale automatische Quarantäne nicht freigegeben")
        self.db.execute("UPDATE agents SET remediation_auto=? WHERE id=?",(int(enabled),aid))
        self.audit(p["id"],aid,"remediation_auto",str(enabled))
    def remediation_check(self,aid):
        row=self.db.execute("SELECT * FROM agents WHERE id=?",(aid,)).fetchone()
        data=self.db.execute("SELECT data FROM agent_diagnostics WHERE agent=?",(aid,)).fetchone()
        d=json.loads(data["data"]) if data else {}
        if not row["remediation_auto"] or d.get("scanner")!="ClamAV" or not d.get("remediation_auto_allowed"):return
        last=self.db.execute("SELECT id,status,result_time FROM commands WHERE agent=? AND action='scan_quick' ORDER BY issued DESC,rowid DESC LIMIT 1",(aid,)).fetchone()
        if last and last["status"]=="scan_detected" and now()-last["result_time"]<=900 and row["last_remediation_result"]!=last["id"]:
            try:
                self.queue(aid,"quarantine",300,"auto");self.db.execute("UPDATE agents SET last_remediation_result=?,last_remediation_scan=? WHERE id=?",(last["id"],now(),aid))
            except ValueError:pass
            return
        if now()-row["last_remediation_scan"]>=900:
            try:
                self.queue(aid,"scan_quick",300,"auto");self.db.execute("UPDATE agents SET last_remediation_scan=? WHERE id=?",(now(),aid))
            except ValueError:pass
    def poll(self,aid,body,transport="local-test"):
        with self.lock,self.db:
            zone=self.agent_zone(aid)
            event_cursor=self.db.execute("SELECT coalesce(max(seq),0) FROM events").fetchone()[0]
            mode=body.get("mode") if body.get("mode") in ("dry_run","enforce") else "unknown"
            iso=body.get("isolation") if body.get("isolation") in ("normal","isolated","simulated","unknown") else "unknown"
            registered=self.agents[aid].get("platform")
            report=body.get("platform")
            if report not in ("Windows","Linux","macOS","Android"):report=registered or "unknown"
            if registered in ("Windows","Linux","macOS","Android") and report!=registered:raise ValueError("Agent-Plattform stimmt nicht mit Registrierung überein")
            self.agents[aid]["platform"]=report
            self.db.execute("UPDATE agents SET platform=?, last_seen=?, mode=?, isolation=?, auto_local=? WHERE id=?",(report,now(),mode,iso,int(body.get("auto_local") is True),aid))
            diag=None
            if report!="Android":
                diag=sanitize_diagnostics(body.get("diagnostics"),transport)
                if diag:self.db.execute("INSERT INTO agent_diagnostics(agent,data) VALUES(?,?) ON CONFLICT(agent) DO UPDATE SET data=excluded.data",(aid,json.dumps(diag,ensure_ascii=True,allow_nan=False)))
            elif transport!="pq-hybrid":
                # Android compatibility preview reports only the application version; never inferred device capabilities.
                version=body.get("agent_version")
                try:version_tuple(version)
                except ValueError:version=None
                if version:
                    d={"version":version,"transport":transport,"sampled_at":now(),"service_mode":False,"integrity":"unknown"}
                    self.db.execute("INSERT INTO agent_diagnostics(agent,data) VALUES(?,?) ON CONFLICT(agent) DO UPDATE SET data=excluded.data",(aid,json.dumps(d)))
            self.update_report(aid,body.get("update"),transport,report)
            if isinstance(body.get("result"),dict):
                a=body["result"]; cid=str(a.get("id",""))[:64]
                status=a.get("status")
                if status in ("applied","simulated","failed","released","healthy","rejected","running","scan_clean","scan_detected","scan_failed","scan_requested","scan_unavailable","scan_cancelled","quarantine_reported","quarantine_failed"):
                    if status=="running" or status.startswith(("scan_","quarantine_")):
                        match=self.db.execute("SELECT 1 FROM commands WHERE id=? AND agent=? AND action IN ('scan_quick','quarantine')",(cid,aid)).fetchone()
                        if not match:status=None
                    changed=self.db.execute("UPDATE commands SET status=?,detail=?,result_time=? WHERE id=? AND agent=? AND status IN ('queued','dispatched','expired','cancelled','running')",(status,str(a.get("detail",""))[:600],now(),cid,aid)).rowcount if status else 0
                    if changed:
                        cmdrow=self.db.execute("SELECT zone_id FROM commands WHERE id=?",(cid,)).fetchone()
                        self.audit("agent",aid,"result",cid+" "+status,zone=cmdrow["zone_id"])
                        if status in ("scan_detected","quarantine_reported"):
                            evt={"timestamp":ts(),"source":"endpoint","asset":aid,"actor":"local_scanner","action":status,"message":str(a.get("detail",""))[:400],"bytes":0,"count":1,"indicators":["malware_detected"] if status=="scan_detected" else ["quarantine_reported"],"baseline":False,"id":secrets.token_hex(8)}
                            self.db.execute("INSERT INTO events(agent,received,data,zone_id) VALUES(?,?,?,?)",(aid,now(),json.dumps(evt),cmdrow["zone_id"]))
            observed=[]
            for x in body.get("events",[])[:100] if isinstance(body.get("events"),list) else []:
                if isinstance(x,dict) and "schema" in x and transport!="pq-hybrid":continue
                e=valid_event(x)
                if e:
                    # Agent association is server-assigned. Never trust a log to name a response target.
                    e["asset"]=aid; e["id"]=secrets.token_hex(8);e["baseline"]=False
                    if e["actor"] in ("vigil_behavior","vigil_sensor","vigilyn_behavior","vigilyn_sensor"):e["actor"]="local"
                    e["indicators"]=[i for i in e["indicators"] if i not in ("behavior_deviation","sensor_process_burst","sensor_connection_burst")]
                    observed.append(e)
                    self.db.execute("INSERT INTO events(agent,received,data,zone_id) VALUES(?,?,?,?)",(aid,now(),json.dumps(e,ensure_ascii=True,allow_nan=False),zone))
            for e in self.sensor_accept(aid,body.get("sensor_report"),transport,report,diag,at=now()):
                observed.append(e)
                self.db.execute("INSERT INTO events(agent,received,data,zone_id) VALUES(?,?,?,?)",(aid,now(),json.dumps(e,ensure_ascii=True,allow_nan=False),zone))
            lease=self.sensor_offer(aid,body,transport,report,at=now())
            self.agent_inventory_accept(aid,body.get("software_report"),transport,report,now())
            sw_lease=self.agent_inventory_offer(aid,body,transport,report,now())
            if report!="Android":self.behavior_observe(aid,zone,diag,observed,transport)
            self.detection_observe(aid,event_cursor,transport)
            self.db.execute("DELETE FROM events WHERE seq NOT IN (SELECT seq FROM events ORDER BY seq DESC LIMIT 10000)")
            self.auto_check(aid)
            self.remediation_check(aid)
            self.expire()
            row=self.db.execute("SELECT * FROM commands WHERE agent=? AND status IN ('queued','dispatched') ORDER BY (action='release') DESC,issued ASC LIMIT 1",(aid,)).fetchone()
            if not row:return {"command":None,"update_offer":self.offer_update(aid,transport),**({"sensor_policy":lease} if lease is not None else {}),**({"software_policy":sw_lease} if sw_lease is not None else {})}
            cmd={k:row[k] for k in ("id","agent","action","issued","expires","duration","origin")}
            self.db.execute("UPDATE commands SET status='dispatched' WHERE id=?",(row["id"],))
            return {"command":cmd,"signature":signature(self.agents[aid]["token"],cmd),**({"sensor_policy":lease} if lease is not None else {}),**({"software_policy":sw_lease} if sw_lease is not None else {})}
    def auto_check(self,aid):
        row=self.db.execute("SELECT * FROM agents WHERE id=?",(aid,)).fetchone()
        if not (row["auto"] and row["auto_local"] and self.agents[aid].get("auto_allowed",False) and row["isolation"]=="normal" and now()-row["last_auto"]>3600):return
        events=[json.loads(r["data"]) for r in self.db.execute("SELECT data FROM events WHERE agent=? AND zone_id=? AND received>=? ORDER BY seq DESC LIMIT 200",(aid,row["zone_id"],now()-600))]
        def fresh(e):
            try:
                t=datetime.fromisoformat(e["timestamp"].replace("Z","+00:00"))
                return t.tzinfo is not None and now()-600<=t.timestamp()<=now()+30
            except (ValueError,TypeError,OverflowError):return False
        sig={(e["source"],i) for e in events if not e["baseline"] and fresh(e) for i in e["indicators"]}
        # Conservative, exact flags from trusted upstream detector logs; no autonomous action on anomaly score or free text.
        if ("endpoint","malware_detected") in sig and ("network","exfiltration_alert") in sig:
            try:
                self.queue(aid,"isolate",300,"auto");self.db.execute("UPDATE agents SET last_auto=? WHERE id=?",(now(),aid));self.audit("auto",aid,"correlation","endpoint malware + network exfiltration in 10 min")
            except ValueError:pass

class Handler(http.server.BaseHTTPRequestHandler):
    server_version="VigilXDR/0.24"
    def log_message(self,fmt,*args): print("%s %s"%(self.client_address[0],fmt%args),flush=True)
    def log_request(self,code="-",size="-"):
        # A triage search may contain device labels; keep search text out of access logs.
        if self.path.partition("?")[0]=="/api/admin/detection":
            self.log_message('"%s /api/admin/detection %s" %s %s',self.command,self.request_version,str(code),str(size))
        else:super().log_request(code,size)
    def send_json(self,status,payload,cookie=None):
        b=json.dumps(payload,ensure_ascii=True,allow_nan=False).encode()
        self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(b)));self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff");
        if cookie is not None:self.send_header("Set-Cookie",cookie)
        self.end_headers();self.wfile.write(b)
    def auth(self,token):
        value=self.headers.get("Authorization","");return same(value,"Bearer "+token)
    def body(self):
        n=int(self.headers.get("Content-Length","0"))
        if not 0<n<=LIMIT:raise ValueError("Ungültige Eingabegröße")
        x=json.loads(self.rfile.read(n))
        if not isinstance(x,dict):raise ValueError("JSON-Objekt erforderlich")
        return x
    def cookie_name(self):
        return "__Host-VigilSession" if isinstance(self.connection,ssl.SSLSocket) else "VigilDevSession"
    def cookie(self,token=""):
        return self.cookie_name()+"="+token+"; Path=/; HttpOnly; SameSite=Strict"+("; Secure" if isinstance(self.connection,ssl.SSLSocket) else "")+("" if token else "; Max-Age=0")
    def session_token(self):
        try:
            jar=SimpleCookie();jar.load(self.headers.get("Cookie",""))
            return jar[self.cookie_name()].value if self.cookie_name() in jar else ""
        except CookieError:return ""
    def browser_post(self):
        if self.headers.get("Content-Type","").split(";")[0].strip().lower()!="application/json" or (self.headers.get("X-Vigil-Request") or self.headers.get("X-Vigilyn-Request") or self.headers.get("X-ManPoll-Request"))!="1":
            raise Denied("Anfrage nicht erlaubt")
        origin=self.headers.get("Origin")
        scheme="https" if isinstance(self.connection,ssl.SSLSocket) else "http"
        if origin and origin!=scheme+"://"+self.headers.get("Host",""):raise Denied("Ungültiger Ursprung")
    def csrf(self,p):
        self.browser_post()
        if not same((self.headers.get("X-Vigil-CSRF") or self.headers.get("X-Vigilyn-CSRF") or self.headers.get("X-ManPoll-CSRF","")),p.get("csrf")):raise Denied("Sitzungsprüfung fehlgeschlagen")
    def principal(self):
        value=self.headers.get("Authorization","")
        # Configured root recovery capability remains separate from browser user accounts.
        if self.auth(self.server.admin):return OWNER
        if value:return None
        return self.server.store.session_principal(self.session_token())
    def auth_post(self,path):
        self.browser_post();body=self.body();store=self.server.store;ip=self.client_address[0]
        with store.lock,store.db:
            if path=="/api/auth/setup":
                if not self.auth(self.server.admin) or not store.account_setup_required():raise Denied("Ersteinrichtung nicht erlaubt")
                store.throttle("setup",ip,"owner")
                token,info=store.setup_owner(body.get("username"),body.get("password"))
            elif path=="/api/auth/login":
                token,info=store.login_account(body.get("username"),body.get("password"),ip)
                old=self.session_token()
                if old:store.logout_account(old)
            elif path in ("/api/auth/password","/api/auth/logout"):
                p=store.session_principal(self.session_token())
                if not p:return self.send_json(401,{"error":"Bitte anmelden"},self.cookie())
                self.csrf(p)
                if path.endswith("/logout"):
                    store.logout_account(self.session_token())
                    store.audit(p["id"],"","logout","",zone=ROOT_ZONE)
                    return self.send_json(200,{"ok":True},self.cookie())
                token,info=store.change_password(p,body.get("current_password"),body.get("new_password"),ip)
            else:return self.send_json(404,{"error":"Not found"})
            result={"session":info,"region":store.region()}
        return self.send_json(200,result,self.cookie(token))
    def do_GET(self):
        path=urllib.parse.urlsplit(self.path).path
        if getattr(self.server,"agent_only",False):return self.send_json(404,{"error":"Agent endpoint"})
        if path=="/api/mode":
            with self.server.store.lock:
                return self.send_json(200,{"live":True,"version":"0.24","region":self.server.store.region(),"zones":True,"password_auth":True,"setup_required":self.server.store.account_setup_required(),"appearance":self.server.store.appearance(),"agent_setup":getattr(self.server,"agent_setup",None)})
        if path=="/api/auth/session":
            store=self.server.store
            with store.lock,store.db:
                p=store.session_principal(self.session_token())
                result={"session":store.session_info(p) if p else None,"setup_required":store.account_setup_required(),"appearance":store.appearance(p),"region":store.region()}
            return self.send_json(200,result)
        if path=="/api/admin/dashboard":
            store=self.server.store
            with store.lock,store.db:
                p=store.session_principal(self.session_token())
                if not p:return self.send_json(401,{"error":"Authentication required"})
                if p.get("must_change") or not p.get("csrf"):return self.send_json(403,{"error":"Personal account required"})
                try:
                    query=urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query,keep_blank_values=True,max_num_fields=4)
                    if set(query)-{"zone","subtree","period","agent"} or any(len(v)!=1 for v in query.values()) or query.get("subtree",["0"])[0] not in ("0","1"):raise ValueError("Invalid dashboard scope")
                    result=store.dashboard_snapshot(p,query.get("zone",["all"])[0],query.get("subtree",["0"])[0]=="1",period=query.get("period",["30m"])[0],agent=query.get("agent",["all"])[0])
                except Denied:return self.send_json(403,{"error":"Zone unavailable"})
                except ValueError:return self.send_json(400,{"error":"Invalid dashboard scope"})
            return self.send_json(200,result)
        if path in ("/api/admin/integrations","/api/admin/security"):
            store=self.server.store
            with store.lock,store.db:
                p=store.session_principal(self.session_token())
                if not p:return self.send_json(401,{"error":"Authentication required"})
                if p.get("must_change") or not p.get("csrf"):return self.send_json(403,{"error":"Personal account required"})
                result=store.security_snapshot(p) if path.endswith("/security") else store.integration_snapshot(p)
                if path.endswith("/security"):result["available"]=bool(getattr(self.server,"security_runner",None))
            return self.send_json(200,result)
        if path=="/api/admin/sensors":
            store=self.server.store
            with store.lock,store.db:
                p=store.session_principal(self.session_token())
                if not p:return self.send_json(401,{"error":"Authentication required"})
                if p.get("must_change") or not p.get("csrf"):return self.send_json(403,{"error":"Personal account required"})
                result=store.sensor_snapshot(p)
            return self.send_json(200,result)
        if path=="/api/admin/detection":
            store=self.server.store
            with store.lock,store.db:
                p=store.session_principal(self.session_token())
                if not p:return self.send_json(401,{"error":"Authentication required"})
                if p.get("must_change") or not p.get("csrf"):return self.send_json(403,{"error":"Personal account required"})
                try:
                    q=urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query,keep_blank_values=True,max_num_fields=7)
                    if set(q)-{"zone","subtree","status","review","query","sort","page"} or any(len(v)!=1 for v in q.values()):raise ValueError("Invalid case filter")
                    if q.get("subtree",["0"])[0] not in ("0","1") or not q.get("page",["1"])[0].isascii() or not q.get("page",["1"])[0].isdigit() or len(q.get("page",["1"])[0])>3:raise ValueError("Invalid case filter")
                    result=store.detection_snapshot(p,zone=q.get("zone",["all"])[0],subtree=q.get("subtree",["0"])[0]=="1",status=q.get("status",["all"])[0],review=q.get("review",["all"])[0],query=q.get("query",[""])[0],sort=q.get("sort",["recent"])[0],page=int(q.get("page",["1"])[0]))
                except Denied:return self.send_json(403,{"error":"Zone unavailable"})
                except ValueError:return self.send_json(400,{"error":"Invalid case filter"})
            return self.send_json(200,result)
        if path=="/api/admin/behavior":
            store=self.server.store
            with store.lock,store.db:
                p=store.session_principal(self.session_token())
                if not p:return self.send_json(401,{"error":"Authentication required"})
                if p.get("must_change") or not p.get("csrf"):return self.send_json(403,{"error":"Personal account required"})
                result=store.behavior_snapshot(p)
            return self.send_json(200,result)
        if path=="/api/admin/updates":
            store=self.server.store
            with store.lock,store.db:
                p=store.session_principal(self.session_token())
                if not p:return self.send_json(401,{"error":"Authentication required"})
                if p.get("must_change") or not p.get("csrf"):return self.send_json(403,{"error":"Personal account required"})
                result=store.update_snapshot(p)
            return self.send_json(200,result)
        if path=="/api/admin/settings/health":
            store=self.server.store
            with store.lock,store.db:
                p=store.session_principal(self.session_token())
                if not p:return self.send_json(401,{"error":"Authentication required"})
                if p.get("must_change") or not p.get("owner") or not p.get("csrf"):
                    return self.send_json(403,{"error":"Global administrator only"})
                data=store.health_snapshot(p)
                data["available"]=bool(getattr(self.server,"health_monitor",None))
            return self.send_json(200,data)
        if path=="/api/admin/settings/diagnostics":
            store=self.server.store
            with store.lock,store.db:
                p=store.session_principal(self.session_token())
                if not p:return self.send_json(401,{"error":"Authentication required"})
                if p.get("must_change") or not p.get("owner") or not p.get("csrf"):
                    return self.send_json(403,{"error":"Global administrator only"})
            runner=getattr(self.server,"connection_diagnostics",None)
            return self.send_json(200,runner.snapshot() if runner else unavailable())
        if path=="/api/admin/settings":
            store=self.server.store
            with store.lock,store.db:
                p=store.session_principal(self.session_token())
                if not p:return self.send_json(401,{"error":"Authentication required"})
                if p.get("must_change") or not p.get("owner"):return self.send_json(403,{"error":"Global administrator only"})
                result=store.admin_settings(p,getattr(self.server,"network",None));result["server_time"]=now()
            return self.send_json(200,result)
        if path in ("/api/admin/enrollments","/api/admin/state"):
            store=self.server.store
            with store.lock,store.db:
                p=self.principal()
                if not p:return self.send_json(401,{"error":"Bitte anmelden"})
                if p.get("must_change"):return self.send_json(403,{"error":"Zuerst Startkennwort ändern"})
                result={"enrollments":store.enrollment_list(p)} if path.endswith("enrollments") else store.state(p)
                if path.endswith("state") and p.get("owner") and p.get("csrf") and getattr(self.server,"health_monitor",None):
                    result["health_badge"]=store.health_badge()
            return self.send_json(200,result)
        allowed={"/":"index.html","/index.html":"index.html","/style.css":"style.css","/engine.js":"engine.js","/app.js":"app.js","/response.js":"response.js","/vigil-agent-kit.zip":"vigil-agent-kit.zip","/manpoll-agent-kit.zip":"vigil-agent-kit.zip","/installer.js":"installer.js","/zones.js":"zones.js","/clean.css":"clean.css","/appearance.css":"appearance.css","/design.css":"design.css","/locale.js":"locale.js","/settings.js":"settings.js","/updates.js":"updates.js","/behavior.js":"behavior.js","/detection.js":"detection.js","/sensors.js":"sensors.js","/integrations.js":"integrations.js","/security.js":"security.js","/dashboard.js":"dashboard.js","/workspace.css":"workspace.css","/settings.css":"settings.css","/demo.js":"demo.js","/installer-assets.json":"installer-assets.json","/launcher64.exe":"launcher64.exe","/launcherarm64.exe":"launcherarm64.exe"}
        if path not in allowed:return self.send_json(404,{"error":"Not found"})
        p=self.server.web/allowed[path]
        if not p.is_file():return self.send_json(404,{"error":"Not found"})
        types={".html":"text/html; charset=utf-8",".css":"text/css; charset=utf-8",".js":"application/javascript; charset=utf-8",".zip":"application/zip",".json":"application/json",".exe":"application/octet-stream"}
        b=p.read_bytes();self.send_response(200);self.send_header("Content-Type",types[p.suffix]);self.send_header("Content-Length",str(len(b)));self.send_header("X-Content-Type-Options","nosniff");self.send_header("Content-Security-Policy","default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");self.send_header("Cache-Control","no-store");self.end_headers();self.wfile.write(b)
    def do_POST(self):
        path=urllib.parse.urlsplit(self.path).path; store=self.server.store
        try:
            agent_route=path in ("/api/agent/enroll","/api/agent/poll","/api/agent/update","/api/collector/ingest")
            if getattr(self.server,"agent_only",False) and not agent_route:return self.send_json(404,{"error":"Agent endpoint"})
            if agent_route and getattr(self.server,"pq_only",False) and not getattr(self.server,"agent_only",False):return self.send_json(403,{"error":"Agenten müssen den Quantum-Safe-TLS-Endpunkt verwenden"})
            if path.startswith("/api/auth/"):return self.auth_post(path)
            if path=="/api/collector/ingest":
                if not getattr(self.server,"agent_only",False) or not getattr(self.server,"pq_only",False):raise Denied("Strict PQ collector required")
                value=self.headers.get("Authorization","");body=self.body()
                with store.lock,store.db:result=store.integration_ingest(value[7:] if value.startswith("Bearer ") else "",body,"pq-hybrid")
                return self.send_json(200,result)
            if path=="/api/agent/enroll":
                value=self.headers.get("Authorization","")
                if not value.startswith("Bearer "):return self.send_json(401,{"error":"Enrollment-Token erforderlich"})
                return self.send_json(200,store.enroll(value[7:],self.body()))
            if path=="/api/agent/update":
                aid=self.headers.get("X-Agent-ID","")
                if not getattr(self.server,"agent_only",False) or not getattr(self.server,"pq_only",False):raise Denied("Strict PQ update required")
                if aid not in store.agents or not self.auth(store.agents[aid]["token"]):return self.send_json(401,{"error":"Agent not authorized"})
                body=self.body()
                with store.lock,store.db:result=store.download_update(aid,body,"pq-hybrid")
                return self.send_json(200,result)
            if path=="/api/agent/poll":
                aid=self.headers.get("X-Agent-ID","")
                if aid not in store.agents or not self.auth(store.agents[aid]["token"]):return self.send_json(401,{"error":"Agent nicht autorisiert"})
                return self.send_json(200,store.poll(aid,self.body(),"pq-hybrid" if getattr(self.server,"agent_only",False) and getattr(self.server,"pq_only",False) else "tls" if isinstance(self.connection,ssl.SSLSocket) else "local-test"))
            if path=="/api/zone/enrollment":
                value=self.headers.get("Authorization","");body=self.body()
                if getattr(self.server,"pq_only",False) and body.get("platform")=="Android":raise ValueError("Android-Test-APK unterstützt den PQ-Endpunkt noch nicht")
                with store.lock,store.db:result=store.zone_token_enrollment(value[7:] if value.startswith("Bearer ") else "",body)
                result["agent_setup"]=getattr(self.server,"agent_setup",None)
                return self.send_json(200,result)
            if not path.startswith("/api/admin/"):return self.send_json(404,{"error":"Not found"})
            body=self.body()
            if path=="/api/admin/settings/diagnostics":
                with store.lock,store.db:
                    p=store.session_principal(self.session_token())
                    if not p:return self.send_json(401,{"error":"Authentication required"})
                    if p.get("must_change"):raise Denied("Global administrator only")
                    store.settings_owner(p);self.csrf(p)
                    if body:raise ValueError("Diagnostics accepts no target parameters")
                    runner=getattr(self.server,"connection_diagnostics",None)
                    if runner and runner.start(agent_summary(store)):
                        store.audit(p["id"],"","connection_diagnostics_started","active endpoints only",zone=ROOT_ZONE)
                return self.send_json(200,runner.snapshot() if runner else unavailable())
            with store.lock,store.db:
                p=self.principal()
                if not p:return self.send_json(401,{"error":"Bitte anmelden"})
                if p.get("must_change"):return self.send_json(403,{"error":"Zuerst Startkennwort ändern"})
                if not self.auth(self.server.admin):self.csrf(p)
                op=path[len("/api/admin/"):]
                z=body.get("zone_id",ROOT_ZONE)
                if op=="enrollment":
                    if getattr(self.server,"pq_only",False) and body.get("platform")=="Android":raise ValueError("Android-Test-APK unterstützt den PQ-Endpunkt noch nicht")
                    store.require(p,z,"enroll")
                    result=store.enrollment_create(body.get("label",""),body.get("platform"),body.get("ttl"),zone=z,actor=p["id"]);result["agent_setup"]=getattr(self.server,"agent_setup",None)
                elif op=="enrollment/revoke":store.enrollment_revoke(body.get("id"),p);result={"ok":True}
                elif op=="zone/create":result=store.zone_create(p,body.get("parent"),body.get("name"))
                elif op=="zone/rename":store.zone_rename(p,z,body.get("name"));result={"ok":True}
                elif op=="zone/token":result=store.zone_rotate(p,z)
                elif op=="zone/token/revoke":store.zone_disable(p,z);result={"ok":True}
                elif op=="integrations/create":
                    result=store.integration_create(p,body,self.client_address[0]);result["agent_setup"]=getattr(self.server,"agent_setup",None)
                elif op=="integrations/rotate":
                    result=store.integration_token(p,body,self.client_address[0],True);result["agent_setup"]=getattr(self.server,"agent_setup",None)
                elif op=="integrations/revoke":result=store.integration_token(p,body,self.client_address[0],False)
                elif op=="security/job":
                    if not getattr(self.server,"security_runner",None):raise ValueError("Installed PQ controller required")
                    result=store.security_job_set(p,body,self.client_address[0])
                elif op=="security/agent-inventory":result=store.agent_inventory_set(p,body,self.client_address[0])
                elif op=="integrations/feed":result=store.integration_feed(p,body,self.client_address[0])
                elif op=="sensors/policy":result=store.sensor_set_policy(p,body,self.client_address[0])
                elif op=="detection/detail":
                    if set(body)!={"id"}:raise ValueError("Case ID required")
                    result=store.detection_case(p,body["id"])
                elif op=="detection/status":result=store.detection_status(p,body)
                elif op=="detection/review":result=store.detection_review(p,body)
                elif op=="behavior/train":result=store.behavior_train(p,body,self.client_address[0])
                elif op=="behavior/detail":
                    if set(body)!={"agent"} or not isinstance(body["agent"],str):raise ValueError("Agent required")
                    result=store.behavior_detail(p,body["agent"])
                elif op=="updates/window":result=store.set_update_window(p,body,self.client_address[0])
                elif op=="updates/import":result=store.import_release(p,body,self.client_address[0])
                elif op=="updates/rollout":result=store.create_rollout(p,body,self.client_address[0])
                elif op=="updates/cancel":result=store.cancel_rollout(p,body)
                elif op=="settings/health":
                    if not getattr(self.server,"health_monitor",None):raise ValueError("Installed PQ controller required")
                    result=store.set_health_config(p,body);result["available"]=True
                elif op=="settings/region":result=store.set_region(p,body)
                elif op=="settings/network":result=store.request_network(p,body,self.client_address[0],getattr(self.server,"network",None))
                elif op=="dashboard/layout":result=store.dashboard_set(p,body)
                elif op=="appearance/personal":result=store.set_personal_theme(p,body.get("theme"))
                elif op=="appearance/global":result=store.set_global_theme(p,body.get("theme"),body.get("forced"))
                elif op=="user/create":result=store.create_account(p,body.get("name"),body.get("username"),z,body.get("perms"),body.get("inherit"))
                elif op=="user/grant":result={"id":store.user_grant(p,body.get("user_id"),z,body.get("perms"),body.get("inherit"),body.get("replace_id"))}
                elif op=="user/grant/revoke":store.grant_revoke(p,body.get("id"));result={"ok":True}
                elif op=="user/reset":result=store.reset_account(p,body.get("user_id"),body.get("username"))
                elif op=="user/disable":store.deactivate_user(p,body.get("user_id"));result={"ok":True}
                elif op=="wipe/policy":result=store.set_wipe_mode(p,body,self.client_address[0])
                elif op=="wipe/request":result=store.wipe_request(p,body,self.client_address[0])
                elif op in ("wipe/approve","wipe/cancel"):result=store.wipe_decide(p,body,self.client_address[0],op.split("/")[1])
                elif op=="agent/move":store.move_agent(p,body.get("agent"),z);result={"ok":True}
                elif op in ("command","auto","remediation/auto"):
                    aid=body.get("agent")
                    if not isinstance(aid,str):raise ValueError("Agent erforderlich")
                    store.require(p,store.agent_zone(aid),"respond")
                    if op=="remediation/auto":store.set_remediation_auto(aid,body.get("enabled"),p);result={"ok":True}
                    elif op=="auto":
                        if not isinstance(body.get("enabled"),bool):raise ValueError("Status erforderlich")
                        store.set_auto(aid,body["enabled"],actor=p["id"]);result={"ok":True}
                    else:
                        act=body.get("action")
                        if act not in ACTIONS:raise ValueError("Aktion nicht erlaubt")
                        if act in ("isolate","quarantine") and body.get("confirm")!=aid:raise ValueError("Zielbestätigung erforderlich")
                        duration=body.get("duration",300)
                        if type(duration) is not int or not 60<=duration<=900:raise ValueError("Dauer muss 60–900 Sekunden betragen")
                        result={"id":store.queue(aid,act,duration,"admin",actor=p["id"])}
                else:return self.send_json(404,{"error":"Not found"})
            return self.send_json(200,result)
        except LoginLimited as e:return self.send_json(429,{"error":str(e)})
        except Denied as e:return self.send_json(403,{"error":str(e)[:200]})
        except PermissionError as e:return self.send_json(401,{"error":str(e)[:200]})
        except (ValueError,TypeError,KeyError,OverflowError,json.JSONDecodeError) as e:return self.send_json(400,{"error":str(e)[:300]})
        except Exception:return self.send_json(500,{"error":"Interner Fehler; Serverprotokoll prüfen"})
def main():
    p=argparse.ArgumentParser();p.add_argument("--config",default="controller.json");p.add_argument("--web",default=str(ROOT/"web"));p.add_argument("--db",default="vigil.db");p.add_argument("--bind",default="127.0.0.1");p.add_argument("--port",default=8443,type=int);p.add_argument("--cert");p.add_argument("--key");p.add_argument("--dev-http",action="store_true");p.add_argument("--pq-dir");p.add_argument("--public-origin");p.add_argument("--agent-ca");p.add_argument("--update-key");a=p.parse_args()
    cfg=load_json(a.config); admin=cfg.get("admin_token",""); agents=cfg.get("agents",{})
    if not isinstance(admin,str) or len(admin)<32 or not isinstance(agents,dict):raise SystemExit("Admin-Token >=32 Zeichen und agents-Konfiguration erforderlich")
    if len(agents)>500 or any(not isinstance(k,str) or not k or len(k)>100 or not isinstance(v,dict) or not isinstance(v.get("token"),str) or len(v["token"])<32 for k,v in agents.items()):raise SystemExit("Ungültige Agentenkonfiguration")
    tokens=[admin]+[v["token"] for v in agents.values()]
    if len(set(tokens))!=len(tokens):raise SystemExit("Alle Tokens müssen eindeutig sein")
    pq=None;network=None
    if a.pq_dir:
        from pq_tls import PQ_CONFIG,check_runtime,verify_server
        pq=pathlib.Path(a.pq_dir).resolve();m=load_json(pq/"manifest.json");policy=pq/"pq-openssl.cnf"
        if policy.read_text(encoding="utf-8").replace("\r\n","\n")!=PQ_CONFIG:raise SystemExit("Ungültige PQ TLS-Richtlinie")
        if pathlib.Path(os.environ.get("OPENSSL_CONF","")).resolve()!=policy:
            env=dict(os.environ,OPENSSL_CONF=str(policy));os.execve(sys.executable,[sys.executable,*sys.argv],env)
        check_runtime(policy);a.port=int(m["dashboard_port"])
        if not a.dev_http:
            if not (a.cert and a.key):a.cert=str(pq/"dashboard-server.pem");a.key=str(pq/"dashboard-server.key")
        ca=(pq/"agent-ca.pem").read_text(encoding="utf-8")
        agent_ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);agent_ctx.minimum_version=ssl.TLSVersion.TLSv1_3;agent_ctx.load_cert_chain(pq/"agent-server.pem",pq/"agent-server.key")
        verify_server(agent_ctx,ca,m["hostname"],pq/"agent-server.pem")
        network=active_network(m,a.bind)
        agent_setup={"origin":endpoint_origin(network["hostname"],network["public_agent_port"]),"ca_pem":ca,"pq_required":True,"tls":"pq-hybrid","dev_http":False}
    else:
        origin=a.public_origin or cfg.get("public_origin")
        scheme="https" if a.cert and a.key else "http"
        if origin:
            parsed=urllib.parse.urlsplit(origin)
            if parsed.scheme!=scheme or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ("","/") or parsed.query or parsed.fragment:origin=None
        ca=pathlib.Path(a.agent_ca).read_text(encoding="utf-8") if a.agent_ca else None
        agent_setup={"origin":origin,"ca_pem":ca,"pq_required":False,"tls":"tls" if scheme=="https" else "local-test","dev_http":scheme=="http"}
    if not (a.cert and a.key) and not (a.dev_http and ipaddress.ip_address(a.bind).is_loopback):raise SystemExit("HTTPS erforderlich; HTTP nur explizit auf Loopback für Tests")
    if os.name!="nt":
        os.umask(0o077)
        if pathlib.Path(a.db).exists():os.chmod(a.db,0o600)
    config_dir=pathlib.Path(a.config).resolve().parent
    import security_mail
    security_mail.CONFIG=config_dir/"notification.json"
    store=Store(a.db,agents,a.update_key or str(config_dir/"agent-update-public.pem"))
    def create(port,only=False):
        server=http.server.ThreadingHTTPServer((a.bind,port),Handler);server.store=store;server.admin=admin;server.web=pathlib.Path(a.web).resolve();server.agent_only=only;server.pq_only=bool(pq);server.agent_setup=agent_setup;server.network=network;return server
    s=create(a.port)
    if a.cert and a.key:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_3 if pq else ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(a.cert,a.key);s.socket=ctx.wrap_socket(s.socket,server_side=True)
    agent_server=None
    if pq:
        agent_server=create(int(m["agent_port"]),True);agent_server.socket=agent_ctx.wrap_socket(agent_server.socket,server_side=True)
        threading.Thread(target=agent_server.serve_forever,daemon=True).start()
        if not a.dev_http and pathlib.Path(a.cert).resolve()==(pq/"dashboard-server.pem").resolve():
            s.connection_diagnostics=ConnectionDiagnostics(network,m,pq,on_complete=store.record_health)
            s.health_monitor=HealthMonitor(store,s.connection_diagnostics)
            s.health_monitor.start()
            s.security_runner=SecurityRunner(store);s.security_runner.start()
        print("PQ agent endpoint (ML-DSA-65 / hybrid X25519MLKEM768):",m["agent_origin"],flush=True)
    print("Vigil XDR controller: %s:%d"%(a.bind,a.port),flush=True)
    try:s.serve_forever()
    finally:
        if getattr(s,"security_runner",None):s.security_runner.stop()
        if getattr(s,"health_monitor",None):s.health_monitor.stop()
        if agent_server:agent_server.shutdown();agent_server.server_close()
        s.server_close()
if __name__=="__main__":main()
