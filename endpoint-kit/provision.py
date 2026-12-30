#!/usr/bin/env python3
"""Generate fresh unique credentials locally. No secrets shipped in the kit."""
import argparse, json, os, pathlib, secrets, urllib.parse
p=argparse.ArgumentParser()
p.add_argument("--controller",default="http://127.0.0.1:8443")
p.add_argument("--agent",action="append",help="Agent identifier; repeat for each device")
p.add_argument("--enrollment-only",action="store_true",help="Create only admin configuration; clients enroll via dashboard")
p.add_argument("--output",default="config")
a=p.parse_args()
out=pathlib.Path(a.output);out.mkdir(mode=0o700,parents=True,exist_ok=False)
ids=[] if a.enrollment_only else a.agent or ["lab-linux","lab-windows"]
if len(ids)!=len(set(ids)) or any(not x or len(x)>60 or not all(c.isalnum() or c in "-_" for c in x) for x in ids):raise SystemExit("Unique alphanumeric agent identifiers with - or _ only")
def write(p,v):
    p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as f:json.dump(v,f,indent=2)
admin=secrets.token_urlsafe(48);agents={}
for aid in ids:
    t=secrets.token_urlsafe(48);agents[aid]={"label":aid,"token":t,"auto_allowed":False}
    write(out/aid/"agent.json",{"agent_id":aid,"token":t,"controller":a.controller,"enforce":False,"auto_allowed":False,"dev_http":a.controller.startswith("http://127.0.0.1:"),"ca_file":None,"event_file":None})
write(out/"controller.json",{"admin_token":admin,"agents":agents,"public_origin":a.controller})
print("Konfiguration erzeugt:",out)
print("Admin-Token steht in controller.json. Konfigurationen nicht teilen; nur jeweilige Agent-Datei auf das Zielgerät kopieren.")
