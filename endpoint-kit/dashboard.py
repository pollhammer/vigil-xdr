"""Personal dashboard layout and scoped, measured monitoring summaries."""
import json, math, time
from access import Denied
from behavior import bucket_time

MODULES=("monitor","devices","risk","activity","cases","sources","models")
DEFAULT_LAYOUT=list(MODULES)
WINDOW_MINUTES=30
METRICS=("cpu_pct","memory_pct","disk_pct")

def validate_layout(value):
    if not isinstance(value,list) or len(value)>len(MODULES) or any(not isinstance(x,str) or x not in MODULES for x in value) or len(set(value))!=len(value):
        raise ValueError("Invalid dashboard modules")
    return value

class Dashboard:
    def migrate_dashboard(self):
        self.db.execute("CREATE TABLE IF NOT EXISTS dashboard_layout(user_id TEXT PRIMARY KEY, modules TEXT NOT NULL)")
    def dashboard_personal(self,p):
        if not p.get("csrf") or p.get("must_change"):raise Denied("Personal account required")
    def dashboard_layout(self,p):
        self.dashboard_personal(p)
        row=self.db.execute("SELECT modules FROM dashboard_layout WHERE user_id=?",(p["id"],)).fetchone()
        return validate_layout(json.loads(row["modules"])) if row else list(DEFAULT_LAYOUT)
    def dashboard_set(self,p,body):
        self.dashboard_personal(p)
        if not isinstance(body,dict) or set(body)!={"modules"}:raise ValueError("Only personal modules are accepted")
        modules=validate_layout(body["modules"])
        self.db.execute("INSERT INTO dashboard_layout VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET modules=excluded.modules",(p["id"],json.dumps(modules)))
        return {"modules":modules}
    def dashboard_scope(self,p,zone,subtree):
        self.dashboard_personal(p)
        zones={z["id"]:z for z in self.zone_tree(p)}
        if zone=="all":return list(zones)
        if zone not in zones:raise Denied("Zone unavailable")
        if not subtree:return [zone]
        # Follow the same visible tree as the selector; never traverse hidden ancestors.
        out=[zone]
        for z in zones:
            cur=z
            while cur in zones and cur!=zone:cur=zones[cur]["parent"]
            if cur==zone and z!=zone:out.append(z)
        return out
    def dashboard_snapshot(self,p,zone="all",subtree=False,at=None):
        at=int(time.time()) if at is None else int(at)
        selected=self.dashboard_scope(p,zone,subtree)
        end=bucket_time(at);start=end-(WINDOW_MINUTES-1)*60
        bins={b:{"at":b,"count":0,**{k:0.0 for k in METRICS}} for b in range(start,end+1,60)}
        result={"modules":self.dashboard_layout(p),"now":at,"window_minutes":WINDOW_MINUTES,"devices":0,"online":0,"isolated":0,"monitored":0,"open_cases":0,"critical_cases":0,"max_risk":None,"events_30m":0,"series":[]}
        if selected:
            ph=",".join("?" for _ in selected)
            agents={r["id"]:dict(r) for r in self.db.execute("SELECT id,zone_id,last_seen,isolation FROM agents WHERE zone_id IN ("+ph+")",selected) if r["id"] in self.agents}
            result["devices"]=len(agents);result["online"]=sum(at-90<=a["last_seen"]<=at for a in agents.values())
            result["isolated"]=sum(a["isolation"]=="isolated" for a in agents.values())
            # Samples only for currently registered endpoints in their current zone; never reattribute on move.
            for row in self.db.execute("SELECT agent,zone_id,bucket,metrics FROM behavior_samples WHERE zone_id IN ("+ph+") AND source='endpoint' AND bucket BETWEEN ? AND ?",(*selected,start,end)):
                a=agents.get(row["agent"])
                if not a or a["zone_id"]!=row["zone_id"]:continue
                values=json.loads(row["metrics"])
                if not all(type(values.get(k)) in (int,float) and math.isfinite(values[k]) and 0<=values[k]<=100 for k in METRICS):continue
                b=bins[row["bucket"]];b["count"]+=1
                for k in METRICS:b[k]+=values[k]
            # Count stored server cases, not browser correlations or fabricated health scores.
            row=self.db.execute("SELECT count(*) AS n, sum(CASE WHEN risk>=90 THEN 1 ELSE 0 END) AS critical, max(risk) AS maximum FROM detection_cases WHERE zone_id IN ("+ph+") AND risk>=50 AND status!='closed'",selected).fetchone()
            result["open_cases"]=row["n"];result["critical_cases"]=row["critical"] or 0
            result["max_risk"]=row["maximum"]
            result["events_30m"]=self.db.execute("SELECT count(*) FROM events WHERE zone_id IN ("+ph+") AND received>=? AND received<=?",(*selected,start,at)).fetchone()[0]
            result["monitored"]=bins[end]["count"]
        for b in bins.values():
            count=b["count"]
            result["series"].append({"at":b["at"],"count":count,**{k:round(b[k]/count,1) if count else None for k in METRICS}})
        return result
