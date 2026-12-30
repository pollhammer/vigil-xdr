#!/usr/bin/env python3
"""Handwritten synthetic detector regression matrix; not a detection efficacy benchmark."""
import json,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"endpoint-kit"))
from detection import match_event,catalog
def e(source,action,indicators=(),count=1,bytes_=0,actor="collector"):
    return {"source":source,"action":action,"indicators":list(indicators),"count":count,"bytes":bytes_,"actor":actor}
fixtures=[
 ("AI prompt alert",e("ai","prompt_check",["prompt_injection"]),True),
 ("AI tool denial",e("ai","tool_denied",["unauthorized_tool"]),True),
 ("AI DLP signal",e("ai","output_check",["sensitive_output"]),True),
 ("AI RAG integrity",e("ai","rag_check",["rag_tampering"]),True),
 ("AI quota alert",e("ai","rate_limit",["rate_limit_exceeded"]),True),
 ("AI external transfer",e("ai","transfer",["external_destination"],bytes_=200000),True),
 ("AI ordinary transfer",e("ai","transfer",["external_destination"],bytes_=199999),False),
 ("AI routine operation",e("ai","tool_allowed"),False),
 ("AI keyword only",e("ai","prompt_injection"),False),
 ("Endpoint scanner detection",e("endpoint","scan_detected",["malware_detected"]),True),
 ("Endpoint scanner clean",e("endpoint","scan_clean"),False),
 ("Endpoint tamper report",e("endpoint","integrity",["tamper_detected"]),True),
 ("Reported unusual rename batch",e("endpoint","file_change_burst",["mass_rename","unusual_extension"],40),True),
 ("Ordinary rename batch",e("endpoint","file_change_burst",["mass_rename"],100),False),
 ("Small unusual rename batch",e("endpoint","file_change_burst",["mass_rename","unusual_extension"],39),False),
 ("Repeated auth failures",e("identity","login_failed",count=8),True),
 ("Normal unsuccessful login",e("identity","login_failed",count=1),False),
 ("Sigma explicit brute-force report",e("identity","login_failed",["brute_force_reported"]),True),
 ("Wrong source",e("network","login_failed",["brute_force_reported"],100),False),
 ("Cloud access violation",e("cloud","audit",["unauthorized_access"]),True),
 ("Routine cloud access",e("cloud","audit"),False),
 ("YARA known API combination report",e("endpoint","yara_match",["vigilyn_process_injection_indicators"]),True),
 ("YARA lab canary (excluded from security)",e("endpoint","yara_match",["vigilyn_lab_canary"]),False),
 ("YARA unknown result",e("endpoint","yara_match",["invalid_rule"]),False),
 ("Reviewed behavior deviation",e("endpoint","behavior_anomaly",["behavior_deviation"],actor="vigilyn_behavior"),True),
 ("Untrusted reserved actor",e("endpoint","behavior_anomaly",["behavior_deviation"]),False),
]
results=[]
for name,event,want in fixtures:
    hits=match_event(event)
    detected=any(x["risk"]>=50 for x in hits)
    results.append({"name":name,"expected_security_finding":want,"observed_security_finding":detected,"matches":[x["rule_id"] for x in hits],"passed":want==detected})
report={"scope":"Constructed rule-contract cases, not real attacks; no efficacy estimate","rules":len(catalog()),"cases":len(results),"passed":sum(x["passed"] for x in results),"fixtures":results}
print(json.dumps(report,indent=2))
if report["passed"]!=report["cases"]:sys.exit(1)
