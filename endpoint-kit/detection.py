"""Small, bounded server-side detection engine. Findings are evidence, not response authorization."""
import hashlib
import json
import secrets
import time
from datetime import datetime,timezone
from access import Denied
from investigation import analyze,explain_case

ENGINE_VERSION="1.4"
CASE_PAGE_SIZE=50
CASE_STATUSES=("all","active","priority","open","investigating","closed","lab")
CASE_REVIEWS=("all","pending","unreviewed","outdated","current")
CASE_SORTS=("recent","priority","oldest")
WINDOW=1800
DEDUP=120
MAX_CASES=5000
MAX_FINDINGS=20000
MAX_CASE_FINDINGS=200
REVIEW_VERDICTS=("actionable","benign","inconclusive")
# Original rules: JSON-compatible Sigma subset on Vigil's normalized event schema.
# Explicit category mapping; no arbitrary rule upload or code execution.
SIGMA_RULES=(
 {"id":"26175381-82f7-460c-b1ae-53e7590c48aa","title":"Repeated authentication failures","logsource":{"category":"vigil_identity"},"detection":{"selection":{"action":"login_failed","indicators":"brute_force_reported"},"condition":"selection"},"level":"high","tags":["attack.t1110"]},
 {"id":"eae9af86-f9f8-43ca-92fc-be4d532c87d6","title":"Reported security monitoring impairment","logsource":{"category":"vigil_endpoint"},"detection":{"selection":{"indicators":"tamper_detected"},"condition":"selection"},"level":"high","tags":["attack.t1685"]},
 {"id":"00fd9510-3423-4f20-9b20-31b7f4849d13","title":"Reported access policy violation","logsource":{"category":"vigil_cloud"},"detection":{"selection":{"indicators":"unauthorized_access"},"condition":"selection"},"level":"medium","tags":[]},
)
CATEGORIES={"vigil_identity":"identity","vigil_endpoint":"endpoint","vigil_cloud":"cloud","vigil_ai":"ai","vigil_network":"network"}
LEVEL={"medium":60,"high":80,"critical":90}
FIELDS={"action","indicators"}
# Every non-Sigma predicate is explicit; thresholds are indicative, not a probability.
SIGNALS=(
 ("VIG-AI-01","Reported prompt manipulation","ai",76,("prompt_injection","instruction_override"),(),()),
 ("VIG-AI-02","Reported AI tool policy alert","ai",85,("unauthorized_tool","permission_violation"),(),()),
 ("VIG-AI-03","Reported AI data protection alert","ai",88,("sensitive_output","dlp_violation","data_leak"),(),()),
 ("VIG-AI-04","Reported knowledge-base integrity issue","ai",79,("rag_tampering","training_poisoning","untrusted_document"),(),()),
 ("VIG-AI-05","Reported model access policy alert","ai",68,("model_abuse","rate_limit_exceeded"),(),()),
 ("VIG-EP-01","Reported scanner detection","endpoint",83,("malware_detected",),(),()),
 ("VIG-EP-02","Reported suspicious execution","endpoint",75,("suspicious_execution",),(),()),
 ("VIG-NW-01","Reported data loss alert","network",80,("exfiltration_alert",),(),()),
 ("VIG-BEH-01","Reviewed reference deviation","endpoint",65,("behavior_deviation",),(),()),
 ("VIG-BEH-02","Reviewed AI reference deviation","ai",65,("behavior_deviation",),(),()),
)
YARA_IDS={
 "vigil_lab_canary":("VIG-YARA-TEST","YARA laboratory canary (not malware)",30,()),
 "vigil_script_download_exec_indicators":("VIG-YARA-01","YARA script download/execution indicators",70,()),
 "vigil_process_injection_indicators":("VIG-YARA-02","YARA process-injection API indicators",75,("T1055",)),
}
def sigma_validate(rule):
    if not isinstance(rule,dict) or set(rule)!={"id","title","logsource","detection","level","tags"}:raise ValueError("Unsupported Sigma fields")
    if not isinstance(rule["logsource"],dict) or set(rule["logsource"])!={"category"} or rule["logsource"]["category"] not in CATEGORIES:raise ValueError("Unsupported Sigma logsource")
    d=rule["detection"]
    if not isinstance(d,dict) or set(d)!={"selection","condition"} or d["condition"]!="selection":raise ValueError("Unsupported Sigma condition")
    selection=d["selection"]
    if not isinstance(selection,dict) or not selection or not set(selection)<=FIELDS:raise ValueError("Unsupported Sigma field or modifier")
    for v in selection.values():
        vals=v if isinstance(v,list) else [v]
        if not vals or len(vals)>20 or any(not isinstance(x,str) or not x or len(x)>80 or any(c in x for c in "*?\\") for x in vals):raise ValueError("Unsupported Sigma value")
    if rule["level"] not in LEVEL or not isinstance(rule["tags"],list) or any(t not in ("attack.t1110","attack.t1685","attack.t1055") for t in rule["tags"]):raise ValueError("Unsupported Sigma level/tag")
    return rule
def sigma_match(rule,event):
    sigma_validate(rule)
    if event["source"]!=CATEGORIES[rule["logsource"]["category"]]:return False
    for field,v in rule["detection"]["selection"].items():
        vals=v if isinstance(v,list) else [v]
        actual=event.get(field)
        actual=actual if isinstance(actual,list) else [actual]
        if not any(isinstance(a,str) and a.casefold()==x.casefold() for a in actual for x in vals):return False
    return True

def record(rid,title,source,risk,techniques=(),kind="signal",why=""):
    return {"rule_id":rid,"title":title,"source":source,"risk":risk,"techniques":list(techniques),"kind":kind,"evidence":why}

def catalog():
    rows=[record(r["id"],r["title"],CATEGORIES[r["logsource"]["category"]],LEVEL[r["level"]],[x[7:].upper() for x in r["tags"]],"sigma") for r in SIGMA_RULES]
    rows.extend(record(i,t,s,r,tech,"signal") for i,t,s,r,_,tech,_ in SIGNALS)
    rows.extend([record("VIG-RW-01","Reported unusual mass file changes","endpoint",82,("T1486",),"threshold"),
                 record("VIG-ID-01","Reported repeated login failures","identity",75,("T1110",),"threshold"),
                 record("VIG-AI-06","Reported large external AI transfer","ai",75,(),"threshold")])
    rows.extend([record("VIG-SENSOR-01","Reported process activity burst","endpoint",60,(),"threshold"),record("VIG-SENSOR-02","Reported external TCP connection burst","network",60,(),"threshold")])
    rows.extend(record(i,t,"endpoint",r,tech,"yara") for i,t,r,tech in YARA_IDS.values())
    for r in rows:
        rid=r["rule_id"]
        # Catalog documents what the rule consumes; these are not arbitrary uploaded rules.
        r["condition"]=rule_condition(rid)
    return rows

def rule_condition(rid):
    for r in SIGMA_RULES:
        if r["id"]==rid:return " + ".join(k+" = "+str(v) for k,v in r["detection"]["selection"].items())
    for i,_,_,_,indicators,_,_ in SIGNALS:
        if i==rid:return " | ".join(indicators)
    for name,(i,_,_,_) in YARA_IDS.items():
        if i==rid:return name
    return {"VIG-RW-01":"file_change_burst; count >= 40; mass_rename + unusual_extension",
            "VIG-ID-01":"login_failed; count >= 8",
            "VIG-AI-06":"external_destination; bytes >= 200000",
            "VIG-SENSOR-01":"server sensor; process_burst; count >= 50",
            "VIG-SENSOR-02":"server sensor; connection_burst; count >= 30"}.get(rid,"")

def match_event(e):
    source=e["source"];ind=set(e.get("indicators",[]));action=e.get("action","");out=[]
    for rule in SIGMA_RULES:
        if sigma_match(rule,e):
            out.append(record(rule["id"],rule["title"],source,LEVEL[rule["level"]],[t[7:].upper() for t in rule["tags"]],"sigma","Exact normalized selection matched"))
    for rid,title,src,risk,indicators,tech,_ in SIGNALS:
        if src!=source or not ind.intersection(indicators):continue
        if rid.startswith("VIG-BEH") and e.get("actor")!="vigil_behavior":continue
        out.append(record(rid,title,src,risk,tech,"signal",", ".join(sorted(ind.intersection(indicators)))))
    if source=="endpoint" and action=="file_change_burst" and e.get("count",0)>=40 and {"mass_rename","unusual_extension"}<=ind:
        out.append(record("VIG-RW-01","Reported unusual mass file changes",source,82,("T1486",),"threshold","Reported count >= 40; mass rename + unusual extension in reported batch"))
    if source=="identity" and action=="login_failed" and e.get("count",0)>=8:
        out.append(record("VIG-ID-01","Reported repeated login failures",source,75,("T1110",),"threshold","Reported count >= 8"))
    if source=="ai" and "external_destination" in ind and e.get("bytes",0)>=200000:
        out.append(record("VIG-AI-06","Reported large external AI transfer",source,75,(),"threshold","Reported external destination; bytes >= 200000"))
    if e.get("actor")=="vigil_sensor" and source=="endpoint" and action=="process_burst" and "sensor_process_burst" in ind and e.get("count",0)>=50:
        out.append(record("VIG-SENSOR-01","Reported process activity burst",source,60,(),"threshold","At least 50 newly visible processes in bounded sample"))
    if e.get("actor")=="vigil_sensor" and source=="network" and action=="connection_burst" and "sensor_connection_burst" in ind and e.get("count",0)>=30:
        out.append(record("VIG-SENSOR-02","Reported external TCP connection burst",source,60,(),"threshold","At least 30 newly observed established public-address TCP connections"))
    if source=="endpoint" and action=="yara_match":
        for name,(rid,title,risk,tech) in YARA_IDS.items():
            if name in ind or name.replace("vigil_","vigilyn_",1) in ind:out.append(record(rid,title,source,risk,tech,"yara","Reported YARA match: "+name))
    return out

class DetectionEngine:
    def migrate_detection(self):
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS detection_cases(
          id TEXT PRIMARY KEY, agent TEXT NOT NULL, zone_id TEXT NOT NULL,
          first_at INTEGER NOT NULL, last_at INTEGER NOT NULL,
          risk INTEGER NOT NULL, total INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open',
          revision INTEGER NOT NULL DEFAULT 0, status_at INTEGER, status_actor TEXT);
        CREATE INDEX IF NOT EXISTS detection_cases_scope ON detection_cases(zone_id,last_at);
        CREATE INDEX IF NOT EXISTS detection_cases_agent ON detection_cases(agent,zone_id,last_at);
        CREATE TABLE IF NOT EXISTS detection_findings(
          seq INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL, event_seq INTEGER NOT NULL,
          received INTEGER NOT NULL, event_id TEXT NOT NULL, rule_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
          data TEXT NOT NULL, UNIQUE(event_seq,rule_id));
        CREATE INDEX IF NOT EXISTS detection_findings_case ON detection_findings(case_id,seq);
        CREATE INDEX IF NOT EXISTS detection_findings_dedup ON detection_findings(case_id,fingerprint,received);
        CREATE TABLE IF NOT EXISTS detection_reviews(
          case_id TEXT PRIMARY KEY, verdict TEXT NOT NULL, observed_total INTEGER NOT NULL,
          reviewed_at INTEGER NOT NULL, actor TEXT NOT NULL);
        """)
    def detection_observe(self,aid,after,transport):
        if transport!="pq-hybrid":return
        changed=False
        for row in self.db.execute("SELECT * FROM events WHERE seq>? AND agent=? ORDER BY seq",(after,aid)).fetchall():
            e=json.loads(row["data"]);zone=row["zone_id"];at=row["received"]
            # Historical event remains in its original zone, never reassigned by an event sender.
            if zone!=self.agent_zone(aid):continue
            for finding in match_event(e):
                fp=hashlib.sha256(json.dumps([finding["rule_id"],e["source"],e["action"],finding["evidence"]],separators=(",",":")).encode()).hexdigest()
                # Never mix laboratory canaries and security signals in one case.
                lab=finding["risk"]<50
                c=self.db.execute("SELECT * FROM detection_cases WHERE agent=? AND zone_id=? AND last_at>=? AND last_at<=? AND status!='closed' AND (risk<50)=? ORDER BY last_at DESC,id LIMIT 1",(aid,zone,at-WINDOW,at,int(lab))).fetchone()
                if c and self.db.execute("SELECT 1 FROM detection_findings WHERE case_id=? AND fingerprint=? AND received>=? LIMIT 1",(c["id"],fp,at-DEDUP)).fetchone():continue
                if self.db.execute("SELECT 1 FROM detection_findings WHERE event_seq=? AND rule_id=?",(row["seq"],finding["rule_id"])).fetchone():continue
                cid=c["id"] if c else secrets.token_hex(12)
                if not c:self.db.execute("INSERT INTO detection_cases(id,agent,zone_id,first_at,last_at,risk,total) VALUES(?,?,?,?,?,?,0)",(cid,aid,zone,at,at,finding["risk"]))
                # Store only bounded rule metadata, not message content, prompt text, paths or actor identifiers.
                try:
                    stamp=datetime.fromisoformat(e["timestamp"].replace("Z","+00:00"))
                    reported=stamp.astimezone(timezone.utc).isoformat() if stamp.tzinfo else None
                except (ValueError,TypeError,OverflowError):reported=None
                d={**finding,"reported_at":reported,"event_id":e["id"]}
                # Only the server-generated reviewed model can supply numerical explanations.
                if e.get("actor")=="vigil_behavior" and finding["rule_id"].startswith("VIG-BEH") and isinstance(e.get("behavior_evidence"),dict):
                    d["model_context"]=e["behavior_evidence"]
                if e.get("telemetry_schema") in ("vigil.ai.observation.v1","vigilyn.ai.observation.v1"):
                    d["gateway_decision"]=e["gateway_decision"]
                self.db.execute("INSERT INTO detection_findings(case_id,event_seq,received,event_id,rule_id,fingerprint,data) VALUES(?,?,?,?,?,?,?)",(cid,row["seq"],at,e["id"],finding["rule_id"],fp,json.dumps(d,ensure_ascii=True,allow_nan=False)))
                self.db.execute("UPDATE detection_cases SET last_at=?,risk=max(risk,?),total=total+1,revision=revision+1 WHERE id=?",(at,finding["risk"],cid))
                changed=True
                self.db.execute("DELETE FROM detection_findings WHERE case_id=? AND seq NOT IN (SELECT seq FROM detection_findings WHERE case_id=? ORDER BY seq DESC LIMIT ?)",(cid,cid,MAX_CASE_FINDINGS))
        # Fixed global limits; explicitly exposed as retained recent cases, not a complete audit archive.
        if not changed:return
        self.db.execute("DELETE FROM detection_findings WHERE seq NOT IN (SELECT seq FROM detection_findings ORDER BY seq DESC LIMIT ?)",(MAX_FINDINGS,))
        self.db.execute("DELETE FROM detection_cases WHERE id NOT IN (SELECT id FROM detection_cases ORDER BY last_at DESC,id LIMIT ?)",(MAX_CASES,))
        self.db.execute("DELETE FROM detection_findings WHERE case_id NOT IN (SELECT id FROM detection_cases)")
        self.db.execute("DELETE FROM detection_reviews WHERE case_id NOT IN (SELECT id FROM detection_cases)")
    def detection_personal(self,p):
        if not p.get("csrf") or p.get("must_change"):raise Denied("Personal account required")
    def detection_review_summary(self,c):
        row=self.db.execute("SELECT verdict,observed_total,reviewed_at FROM detection_reviews WHERE case_id=?",(c["id"],)).fetchone()
        if not row:return {"verdict":None,"state":"unreviewed","reviewed_at":None}
        return {"verdict":row["verdict"],"state":"current" if row["observed_total"]==c["total"] else "outdated","reviewed_at":row["reviewed_at"]}
    def detection_rule_stats(self,zones):
        if not zones:return []
        ph=",".join("?" for _ in zones)
        # Counts are retained evidence and reviewed CASES associated with the rule, never measured rule accuracy.
        sql="""SELECT c.zone_id,f.rule_id,count(*) AS findings,count(DISTINCT c.id) AS cases,
            count(DISTINCT CASE WHEN r.observed_total=c.total AND r.verdict='benign' THEN c.id END) AS benign,
            count(DISTINCT CASE WHEN r.observed_total=c.total AND r.verdict='actionable' THEN c.id END) AS actionable,
            count(DISTINCT CASE WHEN r.observed_total=c.total AND r.verdict='inconclusive' THEN c.id END) AS inconclusive
            FROM detection_findings f JOIN detection_cases c ON c.id=f.case_id
            LEFT JOIN detection_reviews r ON r.case_id=c.id
            WHERE c.zone_id IN ("""+ph+") GROUP BY c.zone_id,f.rule_id"
        return [dict(r) for r in self.db.execute(sql,list(zones))]
    def detection_snapshot(self,p,zone="all",subtree=False,status="all",review="all",query="",sort="recent",page=1):
        """Triage over retained cases only. Apply authorization and zone scope before filtering/pages."""
        self.detection_personal(p)
        if (status not in CASE_STATUSES or review not in CASE_REVIEWS or sort not in CASE_SORTS
                or not isinstance(query,str) or len(query)>120 or any(ord(c)<32 for c in query)
                or type(page) is not int or not 1<=page<=(MAX_CASES+CASE_PAGE_SIZE-1)//CASE_PAGE_SIZE
                or type(subtree) is not bool):
            raise ValueError("Invalid case filter")
        selected=set(self.dashboard_scope(p,zone,subtree))
        zones={z["id"]:z for z in self.zone_tree(p) if z["id"] in selected}
        cases=[]
        summary={"retained":0,"active":0,"priority":0,"pending":0,"unreviewed":0,"outdated":0,"lab":0}
        term=query.strip().casefold()
        if zones:
            # Include the latest review in the same read. Retention already limits this to MAX_CASES.
            q="""SELECT c.*,a.label,a.zone_id AS current_zone,r.verdict AS review_verdict,
                r.observed_total AS review_total,r.reviewed_at FROM detection_cases c
                LEFT JOIN agents a ON a.id=c.agent LEFT JOIN detection_reviews r ON r.case_id=c.id
                WHERE c.zone_id IN ("""+",".join("?" for _ in zones)+") ORDER BY c.last_at DESC,c.id"
            for row in self.db.execute(q,list(zones)):
                c=dict(row);current=c.pop("current_zone");verdict=c.pop("review_verdict");observed=c.pop("review_total");reviewed_at=c.pop("reviewed_at")
                c.pop("status_actor",None)
                c["can_review"]="respond" in zones[c["zone_id"]]["perms"]
                c["can_respond"]=current==c["zone_id"] and c["can_review"]
                # Historical cases must never expose or MATCH a label from the agent's new zone.
                if current!=c["zone_id"]:c["label"]=c["agent"]
                state="unreviewed" if verdict is None else "current" if observed==c["total"] else "outdated"
                c["review"]={"verdict":verdict,"state":state,"reviewed_at":reviewed_at}
                lab=c["risk"]<50;active=not lab and c["status"]!="closed"
                summary["retained"]+=1
                if lab:summary["lab"]+=1
                if active:
                    summary["active"]+=1
                    if c["risk"]>=75:summary["priority"]+=1
                    if state in ("unreviewed","outdated"):
                        summary["pending"]+=1;summary[state]+=1
                if status!="all" and not (lab if status=="lab" else active if status=="active" else active and c["risk"]>=75 if status=="priority" else not lab and c["status"]==status):continue
                if review!="all" and (lab or not (state in ("unreviewed","outdated") if review=="pending" else review==state)):continue
                if term and not any(term in str(value or "").casefold() for value in (c["id"],c["agent"],c["label"])):continue
                cases.append(c)
        if sort=="priority":cases.sort(key=lambda c:(-c["risk"],-c["last_at"],c["id"]))
        elif sort=="oldest":cases.sort(key=lambda c:(c["last_at"],c["id"]))
        total=len(cases);pages=max(1,(total+CASE_PAGE_SIZE-1)//CASE_PAGE_SIZE);page=min(page,pages)
        at=int(time.time())
        return {"version":ENGINE_VERSION,"cases":cases[(page-1)*CASE_PAGE_SIZE:page*CASE_PAGE_SIZE],
                "device_risks":[d for d in self.risk_inventory(p,at) if d["zone_id"] in zones],
                "rules":catalog(),"rule_stats":self.detection_rule_stats(zones),"limit":CASE_PAGE_SIZE,
                "summary":summary,"total":total,"page":page,"pages":pages,"scope":list(zones),"transport":"pq-hybrid","now":at}
    def detection_case(self,p,cid):
        self.detection_personal(p)
        if not isinstance(cid,str) or len(cid)!=24:raise ValueError("Case ID required")
        c=self.db.execute("SELECT * FROM detection_cases WHERE id=?",(cid,)).fetchone()
        if not c:raise Denied("Case not available")
        self.require(p,c["zone_id"],"view")
        v=dict(c);v.pop("status_actor",None)
        v["can_review"]="respond" in self.rights(p,c["zone_id"])
        v["can_respond"]=v["can_review"] and c["agent"] in self.agents and self.agent_zone(c["agent"])==c["zone_id"]
        v["findings"]=[dict(json.loads(r["data"]),received=r["received"],seq=r["seq"]) for r in self.db.execute("SELECT * FROM detection_findings WHERE case_id=? ORDER BY seq",(cid,))]
        v["investigation"]=analyze(v["findings"],int(time.time()),active=c["status"]!="closed")
        v["explanation"]=explain_case(v["findings"])
        v["review"]=self.detection_review_summary(c)
        return v
    def detection_status(self,p,body):
        self.detection_personal(p)
        if set(body)!={"id","status","revision"} or body["status"] not in ("open","investigating","closed") or type(body["revision"]) is not int:raise ValueError("Invalid case status")
        c=self.detection_case(p,body["id"]);self.require(p,c["zone_id"],"respond")
        if c["revision"]!=body["revision"]:raise ValueError("Case changed; reload")
        if c["status"]==body["status"]:return c
        self.db.execute("UPDATE detection_cases SET status=?,revision=revision+1,status_at=?,status_actor=? WHERE id=?",(body["status"],int(time.time()),p["id"],c["id"]))
        self.audit(p["id"],c["agent"],"detection_case_status",c["id"]+" "+body["status"],zone=c["zone_id"])
        return self.detection_case(p,c["id"])
    def detection_review(self,p,body):
        self.detection_personal(p)
        if not isinstance(body,dict) or set(body)!={"id","verdict","revision"} or body["verdict"] not in REVIEW_VERDICTS or type(body["revision"]) is not int:
            raise ValueError("Invalid review")
        c=self.detection_case(p,body["id"])
        self.require(p,c["zone_id"],"respond")
        if c["risk"]<50 or not c["findings"]:raise ValueError("Retained security evidence required for review")
        if body["revision"]!=c["revision"]:raise ValueError("Case changed; reload")
        previous=c["review"]
        if previous["state"]=="current" and previous["verdict"]==body["verdict"]:return c
        self.db.execute("INSERT INTO detection_reviews VALUES(?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET verdict=excluded.verdict,observed_total=excluded.observed_total,reviewed_at=excluded.reviewed_at,actor=excluded.actor",
                        (c["id"],body["verdict"],c["total"],int(time.time()),p["id"]))
        self.db.execute("UPDATE detection_cases SET revision=revision+1 WHERE id=?",(c["id"],))
        self.audit(p["id"],c["agent"],"detection_case_review",c["id"]+" "+body["verdict"],zone=c["zone_id"])
        return self.detection_case(p,c["id"])
