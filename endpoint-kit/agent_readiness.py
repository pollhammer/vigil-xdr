"""Read-only assessment of received diagnostics; not trusted remote attestation."""
from monitor import VERSION
def readiness(agent,diagnostics,at):
    d=diagnostics if isinstance(diagnostics,dict) else {}
    last=agent.get("last_seen",0)
    online=type(last) is int and last>0 and 0<=at-last<=90
    if agent.get("platform")=="Android":
        return {"status":"compatibility","online":online,"checks":[{"id":"contact","status":"reported" if online else "missing"}]}
    received=d.get("sampled_at")
    recent=type(received) is int and received>0 and 0<=at-received<=90
    sample=d.get("reported_sampled_at")
    actual_fresh=recent and type(sample) is int and -30<=at-sample<=90
    checks=[{"id":"contact","status":"reported" if online else "missing"},
            {"id":"diagnostics","status":"reported" if actual_fresh else "missing" if not recent or sample is None else "attention"}]
    trusted=online and recent
    checks.extend([
        {"id":"transport","status":("reported" if d.get("transport")=="pq-hybrid" else "attention") if trusted else "missing"},
        {"id":"version","status":("reported" if d.get("version")==VERSION else "attention") if trusted and d.get("version") else "missing"},
        {"id":"service","status":("reported" if d.get("service_mode") is True else "attention") if trusted else "missing"},
        {"id":"integrity","status":({"match":"reported","mismatch":"attention"}.get(d.get("integrity"),"missing")) if trusted else "missing"},
        {"id":"measurements","status":"reported" if actual_fresh and all(type(d.get(k)) in (int,float) and 0<=d[k]<=100 for k in ("cpu_pct","memory_pct","disk_pct")) and type(d.get("process_count")) is int and d["process_count"]>0 else "missing"},
        # Optional and platform-dependent; absence must not imply a detected compromise.
        {"id":"scanner","status":"reported" if trusted and d.get("scanner") in ("Microsoft Defender","ClamAV") else "optional"},
    ])
    base=[c["status"] for c in checks if c["id"]!="scanner"]
    status="offline" if not online else "attention" if "attention" in base else "incomplete" if "missing" in base else "reported"
    return {"status":status,"online":online,"checks":checks,"diagnostic_received":received if recent else None,"measurement_at":sample if actual_fresh else None}
