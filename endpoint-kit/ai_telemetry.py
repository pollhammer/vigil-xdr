"""Strict, content-free local AI gateway observation contract.
Integrations report decisions/metadata, not prompts or completion bodies.
"""
import json
from datetime import datetime,timezone

SCHEMA="vigil.ai.observation.v1"
LEGACY_SCHEMA="vigilyn.ai.observation.v1"
ENUMS={
    "operation":{"request","tool_call","response","retrieval","model_access"},
    "decision":{"allow","deny","flag","unknown"},
    "policy":{"none","instruction_conflict","tool_permission","data_protection","knowledge_integrity","model_quota"},
    "destination":{"internal","external","unknown"},
}
POLICIES={
    "instruction_conflict":"instruction_override",
    "tool_permission":"unauthorized_tool",
    "data_protection":"dlp_violation",
    "knowledge_integrity":"rag_tampering",
    "model_quota":"rate_limit_exceeded",
}
COMPATIBLE={
    "instruction_conflict":{"request","retrieval"},
    "tool_permission":{"tool_call"},
    "data_protection":{"tool_call","response"},
    "knowledge_integrity":{"retrieval"},
    "model_quota":{"model_access","request"},
}
FIELDS=set(ENUMS)|{"schema","bytes","count"}

def normalize(x):
    if not isinstance(x,dict) or set(x)!=FIELDS or x.get("schema") not in (SCHEMA,LEGACY_SCHEMA):return None
    for k,options in ENUMS.items():
        if not isinstance(x[k],str) or x[k] not in options:return None
    if type(x["bytes"]) is not int or not 0<=x["bytes"]<=10**12:return None
    if type(x["count"]) is not int or not 1<=x["count"]<=10000:return None
    policy=x["policy"];operation=x["operation"];decision=x["decision"]
    if policy!="none" and operation not in COMPATIBLE[policy]:return None
    if decision in ("deny","flag") and policy=="none":return None
    if decision in ("allow","unknown") and policy!="none":return None
    indicators=[]
    if decision in ("deny","flag"):indicators.append(POLICIES[policy])
    # A denied attempt is not an actual transfer. Only an observed allowed external response/tool transfer.
    if decision=="allow" and x["destination"]=="external" and operation in ("tool_call","response") and x["bytes"]>0:
        indicators.append("external_destination")
    return {"timestamp":datetime.now(timezone.utc).isoformat(),"source":"ai","asset":"","actor":"local_ai_gateway",
        "action":"gateway_"+operation,"message":"Gateway metadata: "+decision+" / "+policy,
        "bytes":x["bytes"] if decision=="allow" else 0,"count":x["count"],"indicators":indicators,"baseline":False,
        "telemetry_schema":SCHEMA,"gateway_decision":decision}
