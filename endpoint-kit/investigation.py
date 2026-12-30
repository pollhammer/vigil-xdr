"""Read-only, bounded risk prioritization over retained strict-PQ case findings.
Scores are heuristic priorities, not malware probabilities or response authority.
"""
from collections import defaultdict
import json
import time

MODEL_VERSION="1.0"
WINDOW_SECONDS=86400
HALF_LIFE_SECONDS=21600
SOURCES=("endpoint","identity","network","cloud","ai")
RECOMMENDATIONS={
    "endpoint":"verify_endpoint", "identity":"review_identity",
    "network":"review_network", "cloud":"review_cloud", "ai":"review_ai",
}

def analyze(findings, at, active=True):
    """Collapse repeat observations by source; never add a lab canary to risk."""
    groups={}
    techniques=set()
    for f in findings:
        src=f["source"]
        if src not in SOURCES or f["risk"]<50:continue
        row=groups.setdefault(src,{"source":src,"count":0,"max_risk":0,"last_at":0,"rules":set(),"events":set(),"active_risk":0})
        row["count"]+=1;row["max_risk"]=max(row["max_risk"],f["risk"])
        row["last_at"]=max(row["last_at"],f["received"])
        row["rules"].add(f["rule_id"]);row["events"].add(f["event_id"])
        techniques.update(f["techniques"])
        age=at-f["received"]
        if active and 0<=age<WINDOW_SECONDS:
            # Decay each observation rather than refreshing old risk on a new low-risk hit.
            row["active_risk"]=max(row["active_risk"],round(f["risk"]*2**(-age/HALF_LIFE_SECONDS)))
    result=[]
    for src,row in sorted(groups.items()):
        row["rules"]=sorted(row["rules"]);row["distinct_events"]=len(row.pop("events"))
        result.append(row)
    positive=sorted((r["active_risk"] for r in result if r["active_risk"]>0),reverse=True)
    base=positive[0] if positive else None
    # Extra evidence across sources only, capped; repeated rules or observations do not inflate the score.
    bonus=min(12,round(sum(positive[1:])*0.08))
    overall=min(100,base+bonus) if base is not None else None
    return {"version":MODEL_VERSION,"score":overall,"base":base,"corroboration":bonus,
        "sources":result,"techniques":sorted(techniques),"recommendations":[RECOMMENDATIONS[r["source"]] for r in result],
        "window_seconds":WINDOW_SECONDS,"half_life_seconds":HALF_LIFE_SECONDS}

class InvestigationAnalytics:
    def risk_inventory(self,p,at=None):
        self.detection_personal(p)
        at=int(time.time()) if at is None else int(at)
        visible={z["id"] for z in self.zone_tree(p)}
        if not visible:return []
        ph=",".join("?" for _ in visible)
        # One bounded scan of retained findings, filtered by CURRENT agent zone and status.
        cases={}
        for r in self.db.execute(
            "SELECT c.id,c.agent,c.zone_id,f.received,f.data FROM detection_cases c "
            "JOIN agents a ON a.id=c.agent AND a.zone_id=c.zone_id "
            "JOIN detection_findings f ON f.case_id=c.id "
            "WHERE c.zone_id IN ("+ph+") AND c.status!='closed' AND c.risk>=50 "
            "AND f.received>? AND f.received<=? ORDER BY f.seq",
            (*sorted(visible),at-WINDOW_SECONDS,at)):
            if r["agent"] not in self.agents:continue
            v=cases.setdefault(r["id"],{"agent":r["agent"],"zone":r["zone_id"],"findings":[]})
            v["findings"].append(dict(json.loads(r["data"]),received=r["received"]))
        best={}
        for cid,c in cases.items():
            analysis=analyze(c["findings"],at);score=analysis["score"]
            if score is None:continue
            key=(c["agent"],c["zone"])
            candidate={"score":score,"case_id":cid,"sources":[r["source"] for r in analysis["sources"] if r["active_risk"]>0],"last_finding":max(f["received"] for f in c["findings"])}
            old=best.get(key)
            if old is None or (score,candidate["last_finding"],cid)>(old["score"],old["last_finding"],old["case_id"]):best[key]=candidate
        rows=[]
        for a in self.db.execute("SELECT id,label,platform,zone_id,last_seen FROM agents WHERE zone_id IN ("+ph+")",sorted(visible)):
            if a["id"] not in self.agents:continue
            v=dict(a);v["agent"]=v.pop("id");v["online"]=0<a["last_seen"]<=at and at-a["last_seen"]<=90
            v.update(best.get((a["id"],a["zone_id"]),{"score":None,"case_id":None,"sources":[],"last_finding":None}))
            rows.append(v)
        return sorted(rows,key=lambda a:(a["score"] is None,-(a["score"] or 0),a["label"].casefold(),a["agent"]))
