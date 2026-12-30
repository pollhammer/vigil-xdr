"""Personal dashboard layout and scoped, measured monitoring summaries."""
import json, math, time
from access import Denied
from behavior import bucket_time
from agent_readiness import readiness

MODULES=("monitor","devices","risk","activity","cases","sources","models","patches","fleet","sites")
DEFAULT_LAYOUT=list(MODULES[:7])
PERIODS={"30m":(30,60),"24h":(24,3600),"7d":(28,21600),"30d":(30,86400)}
WINDOW_MINUTES=30
METRICS=("cpu_pct","memory_pct","disk_pct")

def validate_layout(value):
    if not isinstance(value,list) or len(value)>len(MODULES) or any(not isinstance(x,str) or x not in MODULES for x in value) or len(set(value))!=len(value):
        raise ValueError("Invalid dashboard modules")
    return value

class Dashboard:
    def migrate_dashboard(self):
        self.db.execute("CREATE TABLE IF NOT EXISTS dashboard_layout(user_id TEXT PRIMARY KEY, modules TEXT NOT NULL)")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS resource_hourly(agent TEXT NOT NULL,zone_id TEXT NOT NULL,hour INTEGER NOT NULL,last_minute INTEGER NOT NULL,n INTEGER NOT NULL,cpu_pct REAL NOT NULL,memory_pct REAL NOT NULL,disk_pct REAL NOT NULL,PRIMARY KEY(agent,zone_id,hour));
        CREATE INDEX IF NOT EXISTS resource_hourly_zone ON resource_hourly(zone_id,hour);
        CREATE INDEX IF NOT EXISTS resource_hourly_age ON resource_hourly(hour);
        """)
    def history_observe(self,aid,zone,minute,metrics):
        hour=minute//3600*3600
        self.db.execute("""INSERT INTO resource_hourly VALUES(?,?,?,?,1,?,?,?)
        ON CONFLICT(agent,zone_id,hour) DO UPDATE SET last_minute=excluded.last_minute,n=n+1,cpu_pct=cpu_pct+excluded.cpu_pct,memory_pct=memory_pct+excluded.memory_pct,disk_pct=disk_pct+excluded.disk_pct WHERE resource_hourly.last_minute<excluded.last_minute""",(aid,zone,hour,minute,*(metrics[k] for k in METRICS)))
        self.db.execute("DELETE FROM resource_hourly WHERE hour<?",(hour-30*86400,))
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
    def dashboard_snapshot(self,p,zone="all",subtree=False,at=None,period="30m",agent="all"):
        at=int(time.time()) if at is None else int(at)
        selected=self.dashboard_scope(p,zone,subtree)
        if period not in PERIODS:raise ValueError("Invalid period")
        size,step=PERIODS[period];end=at//step*step;start=end-(size-1)*step
        bins={b:{"at":b,"count":0,"samples":0,**{k:0.0 for k in METRICS}} for b in range(start,end+1,step)}
        result={"modules":self.dashboard_layout(p),"now":at,"window_minutes":size*step//60,"bucket_seconds":step,"period":period,"devices":0,"online":0,"isolated":0,"monitored":0,"open_cases":0,"critical_cases":0,"max_risk":None,"events_30m":0,"series":[],"device_options":[],"fleet":[],"sites":[],"patches":{},"agent_health":{}}
        agents={}
        if selected:
            ph=",".join("?" for _ in selected)
            agents={r["id"]:dict(r) for r in self.db.execute("SELECT a.id,a.label,a.platform,a.zone_id,a.last_seen,a.isolation,d.data FROM agents a LEFT JOIN agent_diagnostics d ON d.agent=a.id WHERE a.zone_id IN ("+ph+") ORDER BY a.label",selected) if r["id"] in self.agents}
        if agent!="all" and agent not in agents:raise Denied("Device unavailable")
        result["device_options"]=[{"id":a["id"],"label":a["label"]} for a in agents.values()]
        if selected:
            from collections import Counter
            fleet=Counter();health=Counter()
            sites={z["id"]:{"id":z["id"],"name":z["name"],"parent":z["parent"] if z["parent"] in selected else None,"devices":0,"online":0,"isolated":0} for z in self.zone_tree(p) if z["id"] in selected}
            for a in agents.values():
                active=at-90<=a["last_seen"]<=at
                isolated=a["isolation"]=="isolated"
                result["devices"]+=1;result["online"]+=active;result["isolated"]+=isolated
                site=sites[a["zone_id"]];site["devices"]+=1;site["online"]+=active;site["isolated"]+=isolated
                d=json.loads(a["data"]) if a["data"] else {}
                fleet[(a["platform"],d.get("version") or "—")]+=1
                health[readiness(a,d,at)["status"]]+=1
            result["agent_health"]=dict(health)
            result["fleet"]=[{"platform":k[0],"version":k[1],"count":n} for k,n in sorted(fleet.items())]
            result["sites"]=list(sites.values())
            chosen={k:v for k,v in agents.items() if agent=="all" or k==agent}
            # Current registration and current zone are checked for every sample.
            if period=="30m":
                for row in self.db.execute("SELECT agent,zone_id,bucket,metrics FROM behavior_samples WHERE zone_id IN ("+ph+") AND source='endpoint' AND bucket BETWEEN ? AND ?",(*selected,start,end)):
                    a=chosen.get(row["agent"])
                    if not a or a["zone_id"]!=row["zone_id"]:continue
                    values=json.loads(row["metrics"])
                    if not all(type(values.get(k)) in (int,float) and math.isfinite(values[k]) and 0<=values[k]<=100 for k in METRICS):continue
                    b=bins[row["bucket"]];b["count"]+=1;b["samples"]+=1
                    for k in METRICS:b[k]+=values[k]
            else:
                sql="SELECT agent,zone_id,(hour/?)*? AS bucket,sum(n) AS samples,sum(cpu_pct) AS cpu_pct,sum(memory_pct) AS memory_pct,sum(disk_pct) AS disk_pct FROM resource_hourly WHERE zone_id IN ("+ph+") AND hour BETWEEN ? AND ? GROUP BY agent,zone_id,bucket"
                for row in self.db.execute(sql,(step,step,*selected,start,at)):
                    a=chosen.get(row["agent"])
                    if not a or a["zone_id"]!=row["zone_id"] or row["bucket"] not in bins:continue
                    b=bins[row["bucket"]];b["count"]+=1;b["samples"]+=row["samples"]
                    for k in METRICS:b[k]+=row[k]
            row=self.db.execute("SELECT count(*) AS n, sum(CASE WHEN risk>=90 THEN 1 ELSE 0 END) AS critical, max(risk) AS maximum FROM detection_cases WHERE zone_id IN ("+ph+") AND risk>=50 AND status!='closed'",selected).fetchone()
            result["open_cases"]=row["n"];result["critical_cases"]=row["critical"] or 0
            result["max_risk"]=row["maximum"]
            result["events_30m"]=self.db.execute("SELECT count(*) FROM events WHERE zone_id IN ("+ph+") AND received>=? AND received<=?",(*selected,bucket_time(at)-29*60,at)).fetchone()[0]
            result["monitored"]=bins[end]["count"]
            patches=Counter()
            if "patches" in result["modules"]:
                for zid in selected:
                    _,summary=self.security_inventory(zid,at,0);_,software=self.software_snapshot_zone(zid,at,0)
                    patches["candidates"]+=summary.get("candidates",0)+software.get("software_candidates",0)
                    patches["kev"]+=summary.get("kev",0)+software.get("software_kev",0)
                    patches["updates"]+=software.get("software_updates",0)
                    patches["stale"]+=summary.get("stale",0)+software.get("software_stale",0)
                    patches["packages"]+=summary.get("packages",0)+software.get("software_packages",0)
            result["patches"]=dict(patches)
        for b in bins.values():
            n=b["samples"]
            result["series"].append({"at":b["at"],"count":b["count"],"samples":n,**{k:round(b[k]/n,1) if n else None for k in METRICS}})
        return result
