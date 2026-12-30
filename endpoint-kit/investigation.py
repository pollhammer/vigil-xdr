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

# These are bounded co-occurrences, not proof of causation. No changes to response authority or risk scores.
CORRELATION_WINDOW=600
PATTERNS=(
    ("ai_endpoint",{"VIG-AI-01","VIG-AI-02","VIG-AI-03","VIG-AI-04"},{"VIG-EP-01","VIG-EP-02","VIG-RW-01"}, "gateway_policy",None),
    ("ai_network_transfer",{"VIG-AI-06"},{"VIG-NW-01"}, "gateway_allow",None),
    ("ai_network_policy",{"VIG-AI-03"},{"VIG-NW-01"}, "gateway_policy",None),
    ("process_network",{"VIG-SENSOR-01"},{"VIG-SENSOR-02"},None,None),
    ("identity_cloud",{"VIG-ID-01","26175381-82f7-460c-b1ae-53e7590c48aa"},{"00fd9510-3423-4f20-9b20-31b7f4849d13"},None,None),
    ("file_endpoint",{"VIG-RW-01"},{"VIG-EP-01","VIG-EP-02"},None,None),
)
def _eligible(f,rule_ids,requirement):
    if f.get("risk",0)<50 or f.get("rule_id") not in rule_ids:return False
    if requirement=="gateway_policy":return f.get("gateway_decision") in {"deny","flag"}
    if requirement=="gateway_allow":return f.get("gateway_decision")=="allow"
    return True

def explain_case(findings):
    """Derive a compact, reproducible explanation from case-local stored evidence only.

    Do not infer identity, process lineage, data content, or attack execution. The
    time relationship uses server receipt times, not endpoint-supplied clocks.
    """
    retained=[f for f in findings[-200:] if f.get("risk",0)>=50]
    events={f["event_id"] for f in retained}
    decisions={k:set() for k in ("allow","deny","flag")}
    for f in retained:
        if f.get("gateway_decision") in decisions:decisions[f["gateway_decision"]].add(f["event_id"])
    links=[]
    for pid,left,right,lreq,rreq in PATTERNS:
        a=[f for f in retained if _eligible(f,left,lreq)]
        b=[f for f in retained if _eligible(f,right,rreq)]
        candidates=[]
        unique=set()
        for x in a:
            for y in b:
                gap=abs(x["received"]-y["received"])
                if x["event_id"]==y["event_id"] or gap>CORRELATION_WINDOW:continue
                pair=tuple(sorted((x["event_id"],y["event_id"])))
                unique.add(pair)
                candidates.append((gap,max(x["received"],y["received"]),x["seq"],y["seq"],x,y))
        if not candidates:continue
        # Nearest exemplar, with deterministic tie breaking. One link per pattern.
        gap,_,_,_,x,y=min(candidates,key=lambda v:v[:4])
        ordered=sorted((x,y),key=lambda f:(f["received"],f["seq"]))
        links.append({"pattern":pid,"gap_seconds":gap,"pair_count":len(unique),
                      "findings":[{"seq":f["seq"],"rule_id":f["rule_id"],"source":f["source"],"received":f["received"],"event_id":f["event_id"]} for f in ordered]})
    return {"version":"1.0","method":"deterministic_evidence","window_seconds":CORRELATION_WINDOW,
            "events":len(events),"rules":len({f["rule_id"] for f in retained}),
            "source_count":len({f["source"] for f in retained}),
            "gateway_decisions":{k:len(v) for k,v in decisions.items()},
            "links":links,"lab_only":bool(findings) and not retained}
