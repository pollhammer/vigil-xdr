"""Restrictive zone sensor leases and bounded aggregate reports; no response commands."""
import hashlib,hmac,json,re,secrets,time
from datetime import datetime,timezone
from access import Denied
from monitor import SENSOR_FEATURES,SENSOR_STATES,SENSOR_LEASE_SECONDS,SENSOR_INTERVAL,SENSOR_MAX,SENSOR_YARA_IDS

def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()
def sign(token,lease):return hmac.new(token.encode(),canonical(lease),hashlib.sha256).hexdigest()
def valid_hex(x,n):return isinstance(x,str) and re.fullmatch("[0-9a-f]{"+str(n)+"}",x) is not None
def feature_list(x):return isinstance(x,list) and len(x)<=len(SENSOR_FEATURES) and all(isinstance(f,str) and f in SENSOR_FEATURES for f in x) and len(set(x))==len(x)
def integer(x,n=SENSOR_MAX):return type(x) is int and 0<=x<=n

def validate_metrics(results,features):
    if not isinstance(results,dict) or set(results)!=set(features):raise ValueError("Invalid sensor results")
    schemas={"processes":{"visible","new"},"network":{"visible","new"},"files":{"entries","changed","unusual_renames"},"integrity":{"changed"},"auth":{"failures"},"yara":{"scanned","matches"}}
    clean={}
    for feature,r in results.items():
        if not isinstance(r,dict) or r.get("status") not in SENSOR_STATES:raise ValueError("Invalid sensor status")
        status=r["status"];keys=set(r)-{"status"};want=schemas[feature]
        if status=="ok" and keys!=want or keys and keys!=want or status in ("local_disabled","unavailable","not_supported") and keys:raise ValueError("Invalid sensor fields")
        out={"status":status}
        for k in keys:
            v=r[k]
            if k=="matches":
                if not isinstance(v,list) or len(v)>len(SENSOR_YARA_IDS) or any(not isinstance(n,str) or n.replace("vigilyn_","vigil_",1) not in SENSOR_YARA_IDS for n in v) or len(set(v))!=len(v):raise ValueError("Invalid YARA identifier")
                out[k]=sorted({n.replace("vigilyn_","vigil_",1) for n in v})
                if len(out[k])!=len(v):raise ValueError("Duplicate YARA identifier")
            else:
                cap=1 if feature=="integrity" else 3 if k=="scanned" else 200 if k=="failures" else SENSOR_MAX
                if not integer(v,cap):raise ValueError("Invalid aggregate")
                out[k]=v
        if "new" in out and out["new"]>out["visible"] or "changed" in out and feature=="files" and (out["changed"]>out["entries"] or out["unusual_renames"]>out["changed"]):raise ValueError("Inconsistent aggregate")
        if "matches" in out and out["matches"] and not out["scanned"]:raise ValueError("Missing scanned file")
        clean[feature]=out
    return clean

class SensorPolicies:
    def migrate_sensors(self):
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS sensor_policies(zone_id TEXT PRIMARY KEY, features TEXT, revision TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sensor_reports(agent TEXT PRIMARY KEY,zone_id TEXT NOT NULL,generation TEXT NOT NULL,sampled INTEGER NOT NULL,received INTEGER NOT NULL,results TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sensor_samples(agent TEXT NOT NULL,zone_id TEXT NOT NULL,sample_id TEXT NOT NULL,received INTEGER NOT NULL,PRIMARY KEY(agent,zone_id,sample_id));
        """)
    def sensor_personal(self,p):
        if not p.get("csrf") or p.get("must_change"):raise Denied("Personal account required")
    def sensor_effective(self,zone):
        lineage=list(self.ancestors(zone))
        if not lineage:raise ValueError("Zone not available")
        profiles=[];stamps=[]
        for z in lineage:
            r=self.db.execute("SELECT * FROM sensor_policies WHERE zone_id=?",(z,)).fetchone()
            stamps.append([z,r["revision"] if r else ""])
            if r and r["features"] is not None:profiles.append(set(json.loads(r["features"])))
        features=sorted(set.intersection(*profiles)) if profiles else []
        generation=hashlib.sha256(canonical([stamps,features])).hexdigest()
        return features,generation
    def sensor_set_policy(self,p,body,ip):
        self.sensor_personal(p)
        if set(body)!={"zone_id","mode","features","revision","password"} or body["mode"] not in ("inherit","explicit") or not feature_list(body["features"]) or (body["mode"]=="inherit" and body["features"]):raise ValueError("Invalid sensor policy")
        zone=body["zone_id"]
        # Policies affect descendant devices; require authority across the subtree.
        self.require(p,zone,"manage",True)
        old=self.db.execute("SELECT revision FROM sensor_policies WHERE zone_id=?",(zone,)).fetchone()
        if body["revision"]!=(old["revision"] if old else ""):raise ValueError("Policy changed; reload")
        self.wipe_stepup(p,body["password"],ip)
        revision=secrets.token_hex(16)
        data=json.dumps(sorted(body["features"])) if body["mode"]=="explicit" else None
        self.db.execute("INSERT INTO sensor_policies(zone_id,features,revision) VALUES(?,?,?) ON CONFLICT(zone_id) DO UPDATE SET features=excluded.features,revision=excluded.revision",(zone,data,revision))
        self.audit(p["id"],"","sensor_policy",body["mode"]+" "+",".join(sorted(body["features"])),zone=zone)
        return {"ok":True,"revision":revision}
    def sensor_snapshot(self,p,at=None):
        self.sensor_personal(p);at=int(time.time()) if at is None else int(at)
        zones={z["id"]:z for z in self.zone_tree(p)};items=[];devices=[]
        for zid,z in zones.items():
            effective,generation=self.sensor_effective(zid)
            row=self.db.execute("SELECT * FROM sensor_policies WHERE zone_id=?",(zid,)).fetchone()
            own=json.loads(row["features"]) if row and row["features"] is not None else None
            items.append({"id":zid,"name":z["name"],"zone_id":zid,"own":own,"revision":row["revision"] if row else "","effective":effective,"can_manage":"manage" in z["inherited_perms"]})
            for a in self.db.execute("SELECT id,label,platform,last_seen FROM agents WHERE zone_id=?",(zid,)):
                if a["id"] not in self.agents:continue
                r=self.db.execute("SELECT * FROM sensor_reports WHERE agent=? AND zone_id=?",(a["id"],zid)).fetchone()
                current=bool(r and r["generation"]==generation and 0<=at-r["received"]<=SENSOR_LEASE_SECONDS)
                devices.append({**dict(a),"zone_id":zid,"expected":effective,"current":current,"sampled":r["sampled"] if current else None,"received":r["received"] if current else None,"results":json.loads(r["results"]) if current else {}})
        return {"zones":items,"devices":devices,"features":list(SENSOR_FEATURES),"interval":SENSOR_INTERVAL,"lease":SENSOR_LEASE_SECONDS,"now":at}
    def sensor_offer(self,aid,body,transport,platform,at=None):
        if transport!="pq-hybrid" or platform not in ("Linux","Windows","macOS") or body.get("sensor_support")!=1 or type(body.get("sensor_support")) is not int:return None
        at=int(time.time()) if at is None else int(at);zone=self.agent_zone(aid)
        fs,generation=self.sensor_effective(zone)
        lease={"agent":aid,"zone":zone,"generation":generation,"features":fs,"issued":at,"expires":at+SENSOR_LEASE_SECONDS}
        return {"lease":lease,"signature":sign(self.agents[aid]["token"],lease)}
    def sensor_accept(self,aid,report,transport,platform,diag,at=None):
        if transport!="pq-hybrid" or platform not in ("Linux","Windows","macOS") or not isinstance(report,dict):return []
        try:
            if set(report)!={"lease","signature","sample_id","sampled","results"}:return []
            lease=report["lease"];sig=report["signature"];stamp=report["sampled"]
            if not isinstance(lease,dict) or set(lease)!={"agent","zone","generation","features","issued","expires"} or not valid_hex(sig,64) or not valid_hex(report["sample_id"],32):return []
            if not hmac.compare_digest(sign(self.agents[aid]["token"],lease),sig):return []
            at=int(time.time()) if at is None else int(at);zone=self.agent_zone(aid)
            fs,gen=self.sensor_effective(zone)
            if lease["agent"]!=aid or lease["zone"]!=zone or lease["generation"]!=gen or lease["features"]!=fs:return []
            issued,expires=lease["issued"],lease["expires"]
            if not all(type(x) is int for x in (issued,expires,stamp)) or expires-issued!=SENSOR_LEASE_SECONDS or not issued<=at<=expires or not issued-30<=stamp<=min(at+30,expires):return []
            results=validate_metrics(report["results"],fs)
            if self.db.execute("SELECT 1 FROM sensor_samples WHERE agent=? AND zone_id=? AND sample_id=?",(aid,zone,report["sample_id"])).fetchone():return []
            previous=self.db.execute("SELECT sampled,generation FROM sensor_reports WHERE agent=?",(aid,)).fetchone()
            if previous and previous["generation"]==gen and stamp<=previous["sampled"]:return []
        except (ValueError,TypeError,KeyError,OverflowError):return []
        self.db.execute("INSERT INTO sensor_samples(agent,zone_id,sample_id,received) VALUES(?,?,?,?)",(aid,zone,report["sample_id"],at))
        self.db.execute("DELETE FROM sensor_samples WHERE agent=? AND sample_id NOT IN (SELECT sample_id FROM sensor_samples WHERE agent=? ORDER BY received DESC,rowid DESC LIMIT 64)",(aid,aid))
        self.db.execute("INSERT INTO sensor_reports(agent,zone_id,generation,sampled,received,results) VALUES(?,?,?,?,?,?) ON CONFLICT(agent) DO UPDATE SET zone_id=excluded.zone_id,generation=excluded.generation,sampled=excluded.sampled,received=excluded.received,results=excluded.results",(aid,zone,gen,stamp,at,json.dumps(results,sort_keys=True)))
        events=[]
        def emit(source,action,indicators,count=1):
            events.append({"timestamp":datetime.fromtimestamp(at,timezone.utc).isoformat(),"source":source,"asset":aid,"actor":"vigil_sensor","action":action,"message":"Bounded sensor aggregate; review required","count":count,"bytes":0,"indicators":indicators,"baseline":False,"id":secrets.token_hex(8)})
        for f,r in results.items():
            if r["status"]!="ok" and not (f=="yara" and r["status"]=="limited"):continue
            if f=="files" and r.get("unusual_renames",0)>=40:emit("endpoint","file_change_burst",["mass_rename","unusual_extension"],r["unusual_renames"])
            if f=="processes" and r.get("new",0)>=50:emit("endpoint","process_burst",["sensor_process_burst"],r["new"])
            if f=="network" and r.get("new",0)>=30:emit("network","connection_burst",["sensor_connection_burst"],r["new"])
            if f=="auth" and r.get("failures",0)>=8:emit("identity","login_failed",[],r["failures"])
            if f=="integrity" and (r.get("changed")==1 or (diag or {}).get("integrity")=="mismatch"):emit("endpoint","integrity_change",["tamper_detected"])
            if f=="yara":
                for m in r.get("matches",[]):emit("endpoint","yara_match",[m])
        return events
