"""Bounded, per-device explainable behavior analytics; no response commands."""
import json,math,secrets,statistics,time
from datetime import datetime,timezone
from access import Denied

MIN_SAMPLES=12
SAMPLE_SECONDS=60
HISTORY_LIMIT=240
FINDING_THRESHOLD=60
FEATURES={
    "endpoint":{"cpu_pct":10.0,"memory_pct":5.0,"disk_pct":3.0,"process_count":10.0},
    "ai":{"events":0.45,"operations":0.5,"bytes":0.8},
}
AI_SIGNALS=frozenset(("prompt_injection","instruction_override","unauthorized_tool","permission_violation","sensitive_output","dlp_violation","data_leak","rag_tampering","untrusted_document","training_poisoning","model_abuse","rate_limit_exceeded"))
EP_SIGNALS=frozenset(("suspicious_execution","malware_detected","tamper_detected","quarantine_reported"))
def bucket_time(t):return int(t)//SAMPLE_SECONDS*SAMPLE_SECONDS
def encode(obj):return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False)
def bounded(v,maximum):
    return min(maximum,max(0,float(v))) if type(v) in (float,int) and math.isfinite(v) else None
def transformed(source,k,v):
    return math.log1p(v) if source=="ai" else v
def fit(source,samples):
    if source not in FEATURES or not MIN_SAMPLES<=len(samples)<=HISTORY_LIMIT:raise ValueError("Not enough reviewed samples (minimum 12)")
    result={}
    for k,floor in FEATURES[source].items():
        vals=[transformed(source,k,r[k]) for r in samples]
        median=statistics.median(vals)
        scale=max(floor,1.4826*statistics.median(abs(v-median) for v in vals))
        result[k]={"center":median,"scale":scale,"reference":round(math.expm1(median) if source=="ai" else median,2)}
    return result
def score(source,metrics,model):
    reasons=[]
    for k in FEATURES[source]:
        ref=model[k];v=metrics[k];z=(transformed(source,k,v)-ref["center"])/ref["scale"]
        # High activity/resource use can be suspicious; low activity is not a detection.
        if z>3:reasons.append({"feature":k,"observed":round(v,2),"reference":ref["reference"],"deviation":round(z,2)})
    reasons.sort(key=lambda r:r["deviation"],reverse=True)
    return min(100,max(0,round((reasons[0]["deviation"]-3)*20))) if reasons else 0,reasons

class BehaviorAnalytics:
    def migrate_behavior(self):
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS behavior_samples(
          agent TEXT NOT NULL, zone_id TEXT NOT NULL, source TEXT NOT NULL, bucket INTEGER NOT NULL,
          metrics TEXT NOT NULL, signals TEXT NOT NULL, evaluated INTEGER NOT NULL DEFAULT 0,
          score INTEGER, reasons TEXT NOT NULL DEFAULT '[]', model_id TEXT,
          PRIMARY KEY(agent,zone_id,source,bucket));
        CREATE INDEX IF NOT EXISTS behavior_zone ON behavior_samples(zone_id,bucket);
        CREATE TABLE IF NOT EXISTS behavior_models(
          agent TEXT NOT NULL, zone_id TEXT NOT NULL, source TEXT NOT NULL, id TEXT NOT NULL,
          created INTEGER NOT NULL, window_start INTEGER NOT NULL, window_end INTEGER NOT NULL,
          n INTEGER NOT NULL, model TEXT NOT NULL, PRIMARY KEY(agent,zone_id,source));
        """)
    def behavior_personal(self,p):
        if not p.get("csrf") or p.get("must_change"):raise Denied("Personal account required")
    def behavior_finalize(self,aid,zone,at):
        cur=bucket_time(at)
        rows=self.db.execute("SELECT * FROM behavior_samples WHERE agent=? AND zone_id=? AND evaluated=0 AND bucket<? ORDER BY bucket",(aid,zone,cur)).fetchall()
        for row in rows:
            model=self.db.execute("SELECT * FROM behavior_models WHERE agent=? AND zone_id=? AND source=?",(aid,zone,row["source"])).fetchone()
            # Do not back-score the model's training interval or stale historical samples.
            s=None;reasons=[];mid=None
            if model and json.loads(row["metrics"]) and row["bucket"]>=bucket_time(model["created"])+SAMPLE_SECONDS and row["bucket"]>=cur-300:
                s,reasons=score(row["source"],json.loads(row["metrics"]),json.loads(model["model"]));mid=model["id"]
            self.db.execute("UPDATE behavior_samples SET evaluated=1,score=?,reasons=?,model_id=? WHERE agent=? AND zone_id=? AND source=? AND bucket=?",(s,encode(reasons),mid,aid,zone,row["source"],row["bucket"]))
            if s is not None and s>=FINDING_THRESHOLD:
                # Deduplicated alert in incident stream; intentionally NOT an isolation/quarantine indicator.
                duplicate=self.db.execute("SELECT 1 FROM behavior_samples WHERE agent=? AND zone_id=? AND source=? AND bucket<? AND bucket>=? AND score>=? LIMIT 1",(aid,zone,row["source"],row["bucket"],row["bucket"]-600,FINDING_THRESHOLD)).fetchone()
                if not duplicate:
                    e={"id":secrets.token_hex(8),"timestamp":datetime.fromtimestamp(row["bucket"]+60,timezone.utc).isoformat(),"source":row["source"],"asset":aid,"actor":"vigilyn_behavior","action":"behavior_anomaly","message":"Behavior deviation "+str(s)+"/100: "+", ".join(r["feature"] for r in reasons),"bytes":0,"count":1,"indicators":["behavior_deviation"],"baseline":False,"behavior_evidence":{"score":s,"model_id":mid,"reasons":reasons}}
                    insert=self.db.execute("INSERT INTO events(agent,received,data,zone_id) VALUES(?,?,?,?)",(aid,int(at),encode(e),zone))
                    # Finalization can occur during a dashboard read, not only agent polling.
                    # Evaluate the server-generated result now; normal poll ingestion is idempotent.
                    self.detection_observe(aid,insert.lastrowid-1,"pq-hybrid")
        if rows:
            # At most 240 minute rows per device/source, no raw process names or prompt contents.
            for src in FEATURES:
                self.db.execute("DELETE FROM behavior_samples WHERE agent=? AND zone_id=? AND source=? AND bucket NOT IN (SELECT bucket FROM behavior_samples WHERE agent=? AND zone_id=? AND source=? ORDER BY bucket DESC LIMIT ?)",(aid,zone,src,aid,zone,src,HISTORY_LIMIT))
    def behavior_observe(self,aid,zone,diagnostics,events,transport,at=None):
        if transport!="pq-hybrid":return
        at=int(time.time()) if at is None else int(at);b=bucket_time(at)
        self.behavior_finalize(aid,zone,at)
        endpoint_signals=set()
        for e in events:
            if e["source"]=="endpoint":endpoint_signals.update(EP_SIGNALS.intersection(e["indicators"]))
        if isinstance(diagnostics,dict):
            if diagnostics.get("integrity")=="mismatch":endpoint_signals.add("integrity_mismatch")
            if (diagnostics.get("last_scan") or {}).get("status") in ("scan_detected","quarantine_reported"):endpoint_signals.add("scanner_detection")
            m={k:bounded(diagnostics.get(k),100000 if k=="process_count" else 100) for k in FEATURES["endpoint"]}
            # Do not invent missing measurements; only first fresh measurement in each minute.
            if all(v is not None for v in m.values()) and m["process_count"]>0:
                self.db.execute("INSERT INTO behavior_samples(agent,zone_id,source,bucket,metrics,signals) VALUES(?,?,?,?,?,?) ON CONFLICT(agent,zone_id,source,bucket) DO UPDATE SET metrics=excluded.metrics WHERE behavior_samples.metrics='{}'",(aid,zone,"endpoint",b,encode(m),"[]"))
                self.history_observe(aid,zone,b,m)
        # Flag an existing endpoint sample even when later polls report only a signal.
        if endpoint_signals:
            self.db.execute("INSERT OR IGNORE INTO behavior_samples(agent,zone_id,source,bucket,metrics,signals) VALUES(?,?,?,?,?,?)",(aid,zone,"endpoint",b,"{}","[]"))
            r=self.db.execute("SELECT signals FROM behavior_samples WHERE agent=? AND zone_id=? AND source='endpoint' AND bucket=?",(aid,zone,b)).fetchone()
            self.db.execute("UPDATE behavior_samples SET signals=? WHERE agent=? AND zone_id=? AND source='endpoint' AND bucket=?",(encode(sorted(set(json.loads(r["signals"]))|endpoint_signals)),aid,zone,b))
        ai=[e for e in events if e["source"]=="ai"]
        if ai:
            flags=set()
            for e in ai:flags.update(AI_SIGNALS.intersection(e["indicators"]))
            prev=self.db.execute("SELECT metrics,signals FROM behavior_samples WHERE agent=? AND zone_id=? AND source='ai' AND bucket=?",(aid,zone,b)).fetchone()
            m=json.loads(prev["metrics"]) if prev else {"events":0,"operations":0,"bytes":0}
            if prev:flags.update(json.loads(prev["signals"]))
            m["events"]=min(100000,m["events"]+len(ai))
            m["operations"]=min(1e12,m["operations"]+sum(bounded(e["count"],1e12) or 0 for e in ai))
            m["bytes"]=min(1e12,m["bytes"]+sum(bounded(e["bytes"],1e12) or 0 for e in ai))
            self.db.execute("INSERT INTO behavior_samples(agent,zone_id,source,bucket,metrics,signals) VALUES(?,?,?,?,?,?) ON CONFLICT(agent,zone_id,source,bucket) DO UPDATE SET metrics=excluded.metrics,signals=excluded.signals",(aid,zone,"ai",b,encode(m),encode(sorted(flags))))
    def behavior_train(self,p,body,ip,at=None):
        self.behavior_personal(p)
        if set(body)!={"agent","source","minutes","reviewed","password"} or body["source"] not in FEATURES or type(body["minutes"]) is not int or body["minutes"] not in (30,60,120,240) or body["reviewed"] is not True:raise ValueError("Explicitly reviewed reference period required")
        aid=body["agent"]
        if not isinstance(aid,str):raise ValueError("Agent required")
        zone=self.agent_zone(aid);self.require(p,zone,"manage");self.require(p,zone,"respond")
        self.wipe_stepup(p,body["password"],ip)
        at=int(time.time()) if at is None else int(at);end=bucket_time(at);start=end-body["minutes"]*60
        self.behavior_finalize(aid,zone,at)
        rows=self.db.execute("SELECT metrics FROM behavior_samples WHERE agent=? AND zone_id=? AND source=? AND bucket>=? AND bucket<? AND evaluated=1 AND signals='[]' ORDER BY bucket",(aid,zone,body["source"],start,end)).fetchall()
        values=[json.loads(r["metrics"]) for r in rows]
        m=fit(body["source"],values);mid=secrets.token_hex(12)
        self.db.execute("INSERT OR REPLACE INTO behavior_models VALUES(?,?,?,?,?,?,?,?,?)",(aid,zone,body["source"],mid,at,start,end,len(values),encode(m)))
        self.audit(p["id"],aid,"behavior_model_trained",body["source"]+" "+mid+" samples="+str(len(values)),zone=zone)
        return {"id":mid,"samples":len(values)}
    def behavior_snapshot(self,p,at=None):
        self.behavior_personal(p);at=int(time.time()) if at is None else int(at)
        zones={z["id"]:z for z in self.zone_tree(p)}
        devices=[]
        for a in self.db.execute("SELECT id,label,platform,zone_id,last_seen FROM agents ORDER BY label").fetchall():
            if a["zone_id"] not in zones or a["id"] not in self.agents:continue
            aid=a["id"];zone=a["zone_id"];self.behavior_finalize(aid,zone,at)
            entry=dict(a);entry["can_train"]={"manage","respond"}.issubset(zones[zone]["perms"]);entry["sources"]={}
            for src in FEATURES:
                model=self.db.execute("SELECT id,created,n,window_start,window_end,model FROM behavior_models WHERE agent=? AND zone_id=? AND source=?",(aid,zone,src)).fetchone()
                rows=self.db.execute("SELECT bucket,metrics,signals,score,reasons,model_id FROM behavior_samples WHERE agent=? AND zone_id=? AND source=? AND evaluated=1 ORDER BY bucket DESC LIMIT 60",(aid,zone,src)).fetchall()
                count=self.db.execute("SELECT count(*) FROM behavior_samples WHERE agent=? AND zone_id=? AND source=? AND evaluated=1 AND signals='[]' AND bucket>=?",(aid,zone,src,bucket_time(at)-14400)).fetchone()[0]
                history=[dict(r,metrics=json.loads(r["metrics"]),signals=json.loads(r["signals"]),reasons=json.loads(r["reasons"])) for r in reversed(rows)]
                # Summary only across authorized devices. Detail endpoint below provides actual chart.
                last=history[-1] if history else None
                entry["sources"][src]={"model":({k:model[k] for k in ("id","created","n","window_start","window_end")} if model else None),"samples":count,
                    "last":({k:last[k] for k in ("bucket","score","signals")} if last else None),
                    "findings":sum(r["score"] is not None and r["score"]>=FINDING_THRESHOLD for r in history)}
            devices.append(entry)
        return {"devices":devices,"min_samples":MIN_SAMPLES,"threshold":FINDING_THRESHOLD,"now":at}
    def behavior_detail(self,p,aid,at=None):
        self.behavior_personal(p)
        # Uniform denial for unknown/out-of-zone target.
        try:zone=self.agent_zone(aid)
        except ValueError:raise Denied("Device unavailable") from None
        self.require(p,zone,"view")
        at=int(time.time()) if at is None else int(at);self.behavior_finalize(aid,zone,at)
        data={}
        for src in FEATURES:
            model=self.db.execute("SELECT id,created,n,window_start,window_end,model FROM behavior_models WHERE agent=? AND zone_id=? AND source=?",(aid,zone,src)).fetchone()
            rows=self.db.execute("SELECT bucket,metrics,signals,score,reasons,model_id FROM behavior_samples WHERE agent=? AND zone_id=? AND source=? AND evaluated=1 ORDER BY bucket DESC LIMIT 60",(aid,zone,src)).fetchall()
            data[src]={"model":dict(model,model=json.loads(model["model"])) if model else None,"history":[dict(r,metrics=json.loads(r["metrics"]),signals=json.loads(r["signals"]),reasons=json.loads(r["reasons"])) for r in reversed(rows)]}
        return {"agent":aid,"zone_id":zone,"sources":data}
