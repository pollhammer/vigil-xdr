"""Zone-scoped read-only security jobs and current observed package inventory."""
import collections, hashlib, json, os, pathlib, re, subprocess, sys, threading, time
from integrations import encode, exact, stamp, validate_feed, WINDOW
from security_mail import configured as mail_configured,send_notice

JOBS=("kev","report","mail")
INTERVALS=(6,24,168)
MAIL_LEVELS=("any","priority","critical")
EMPTY={"hashes":[],"kev":[],"advisories":[]}
MAX_INVENTORY=1000
MAX_REPORTS=1000
STALE=7*86400
def advisory_signature(feed):
    return hashlib.sha256(encode(sorted(feed["advisories"],key=lambda a:(a["suite"],a["package"],a["cve"]))).encode()).hexdigest()

def fetch_kev():
    # Separate public-Web-PKI client. Never alter the running PQ agent listener.
    env=dict(os.environ)
    env.pop("OPENSSL_CONF",None)
    r=subprocess.run([sys.executable,str(pathlib.Path(__file__).with_name("kev_fetch.py"))],env=env,capture_output=True,timeout=40,check=True)
    return json.loads(r.stdout)

class SecurityAutomation:
    def migrate_security_automation(self):
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS security_inventory(source_id TEXT NOT NULL,zone_id TEXT NOT NULL,suite TEXT NOT NULL,package TEXT NOT NULL,observed INTEGER NOT NULL,versions TEXT NOT NULL,candidates TEXT NOT NULL,advisory_sig TEXT NOT NULL,PRIMARY KEY(source_id,suite,package));
        CREATE INDEX IF NOT EXISTS security_inventory_scope ON security_inventory(zone_id,observed);
        CREATE TABLE IF NOT EXISTS security_jobs(zone_id TEXT NOT NULL,kind TEXT NOT NULL,enabled INTEGER NOT NULL,interval_hours INTEGER NOT NULL,due INTEGER NOT NULL,rev INTEGER NOT NULL,last_run INTEGER NOT NULL DEFAULT 0,status TEXT NOT NULL DEFAULT 'pending',catalog_date TEXT NOT NULL DEFAULT '',PRIMARY KEY(zone_id,kind));
        CREATE TABLE IF NOT EXISTS security_history(seq INTEGER PRIMARY KEY AUTOINCREMENT,zone_id TEXT NOT NULL,kind TEXT NOT NULL,at INTEGER NOT NULL,status TEXT NOT NULL,data TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS security_history_scope ON security_history(zone_id,seq);
        """)
        if "severity" not in {r["name"] for r in self.db.execute("PRAGMA table_info(security_jobs)")}:
            self.db.execute("ALTER TABLE security_jobs ADD COLUMN severity TEXT NOT NULL DEFAULT 'any'")
    def inventory_observe(self,sid,z,records,findings,feed,at):
        grouped=collections.defaultdict(set)
        for rec in records:grouped[(rec["suite"],rec["package"])].add(rec["version"])
        matches=collections.defaultdict(list)
        for f in findings:matches[(f["suite"],f["package"])].append(f)
        sig=advisory_signature(feed)
        for (suite,pkg),versions in grouped.items():
            self.db.execute("""INSERT INTO security_inventory VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(source_id,suite,package) DO UPDATE SET observed=excluded.observed,versions=excluded.versions,candidates=excluded.candidates,advisory_sig=excluded.advisory_sig""",(sid,z,suite,pkg,at,encode(sorted(versions)),encode(matches[(suite,pkg)]),sig))
        self.db.execute("DELETE FROM security_inventory WHERE source_id=? AND rowid NOT IN (SELECT rowid FROM security_inventory WHERE source_id=? ORDER BY observed DESC,rowid DESC LIMIT ?)",(sid,sid,MAX_INVENTORY))
    def security_feed(self,z):
        row=self.db.execute("SELECT data FROM integration_feeds WHERE zone_id=?",(z,)).fetchone()
        return json.loads(row["data"]) if row else dict(EMPTY)
    def security_inventory(self,z,at,limit=300):
        feed=self.security_feed(z);sig=advisory_signature(feed);kev=set(feed["kev"])
        items=[];summary=collections.Counter()
        for row in self.db.execute("SELECT i.*,s.label,s.expires FROM security_inventory i JOIN integration_sources s ON s.id=i.source_id WHERE i.zone_id=? ORDER BY observed DESC,source_id,suite,package",(z,)):
            item=dict(row);candidates=json.loads(item.pop("candidates"));item["versions"]=json.loads(item["versions"])
            item["stale"]=item["observed"]<=at-STALE or item["expires"]<=at or item.pop("advisory_sig")!=sig
            item.pop("advisory_sig",None)
            summary["packages"]+=1
            if item["stale"]:summary["stale"]+=1
            for f in candidates:
                f["kev"]=f["cve"] in kev;f["risk"]=80 if f["kev"] else 65
                if not item["stale"]:
                    summary["candidates"]+=1
                    if f["kev"]:summary["kev"]+=1
            item["candidate_total"]=len(candidates)
            item["candidates"]=candidates[:20]
            if len(items)<limit:items.append(item)
        return items,dict(summary)
    def security_job_set(self,p,b,ip,at=None):
        if not isinstance(b,dict) or set(b) not in ({"zone_id","kind","enabled","interval_hours","password"},{"zone_id","kind","enabled","interval_hours","password","severity"}) or b["kind"] not in JOBS or type(b["enabled"]) is not bool or type(b["interval_hours"]) is not int or b["interval_hours"] not in INTERVALS:raise ValueError("Invalid security job")
        severity=b.get("severity","any")
        if severity not in MAIL_LEVELS or (b["kind"]!="mail" and severity!="any"):raise ValueError("Invalid notification threshold")
        z=b["zone_id"];self.integration_manage(p,z,b["password"],ip);at=stamp() if at is None else at
        if b["kind"]=="mail" and b["enabled"] and not mail_configured(z):raise ValueError("Approved local mail relay configuration required")
        self.db.execute("""INSERT INTO security_jobs(zone_id,kind,enabled,interval_hours,due,rev,severity) VALUES(?,?,?,?,?,1,?)
        ON CONFLICT(zone_id,kind) DO UPDATE SET enabled=excluded.enabled,interval_hours=excluded.interval_hours,due=excluded.due,rev=security_jobs.rev+1,status='pending',severity=excluded.severity""",(z,b["kind"],int(b["enabled"]),b["interval_hours"],at if b["enabled"] else 0,severity))
        self.audit(p["id"],"","security_job_set",b["kind"]+" "+("enabled" if b["enabled"] else "disabled"),zone=z)
        return {"ok":True}
    def security_snapshot(self,p,at=None):
        self.integration_personal(p);at=stamp() if at is None else at
        zones=self.zone_tree(p);out={"now":at,"jobs":[],"inventory":[],"software":[],"summaries":[],"history":[],"inventory_limit":300,"inventory_policy_days":7,"agent_inventory_policies":[],"agent_inventory_reports":[]}
        for z in zones:
            zid=z["id"]
            items,summary=self.security_inventory(zid,at,max(0,300-len(out["inventory"])))
            out["inventory"].extend(items)
            software,software_summary=self.software_snapshot_zone(zid,at,max(0,300-len(out["software"])))
            out["software"].extend(software);out["summaries"].append({"zone_id":zid,**summary,**software_summary})
            policy=self.agent_inventory_policy(zid);out["agent_inventory_policies"].append({"zone_id":zid,"enabled":policy["enabled"],"can_manage":"manage" in z["perms"]})
            _,_,reports=self.agent_inventory_snapshot(zid,at,0);out["agent_inventory_reports"].extend(reports[:max(0,300-len(out["agent_inventory_reports"]))])
            for kind in JOBS:
                row=self.db.execute("SELECT * FROM security_jobs WHERE zone_id=? AND kind=?",(zid,kind)).fetchone()
                job=dict(row) if row else {"zone_id":zid,"kind":kind,"enabled":0,"interval_hours":24,"due":0,"last_run":0,"status":"pending","catalog_date":"","severity":"any"}
                job.pop("rev",None);job["can_manage"]="manage" in z["perms"];
                if kind=="mail":job["configured"]=mail_configured(zid)
                out["jobs"].append(job)
            for row in self.db.execute("SELECT * FROM security_history WHERE zone_id=? ORDER BY seq DESC LIMIT 100",(zid,)):
                item=dict(row);item["data"]=json.loads(item["data"]);out["history"].append(item)
        out["history"]=sorted(out["history"],key=lambda x:x["seq"],reverse=True)[:100]
        return out
    def security_report(self,z,at):
        _,summary=self.security_inventory(z,at,0);_,software=self.software_snapshot_zone(z,at,0);summary.update(software);counts=collections.Counter()
        for row in self.db.execute("SELECT counts FROM integration_batches WHERE zone_id=? AND received>? AND received<=?",(z,at-WINDOW,at)):
            counts["batches"]+=1
            counts.update(json.loads(row["counts"]))
        counts["findings"]=self.db.execute("SELECT count(*) FROM integration_findings WHERE zone_id=? AND received>? AND received<=?",(z,at-WINDOW,at)).fetchone()[0]
        row=self.db.execute("SELECT count(*) AS n,sum(CASE WHEN risk>=90 THEN 1 ELSE 0 END) AS critical FROM detection_cases WHERE zone_id=? AND risk>=50 AND status!='closed'",(z,)).fetchone()
        counts["open_cases"]=row["n"];counts["critical_cases"]=row["critical"] or 0
        return {"window_seconds":WINDOW,"inventory":summary,"counts":dict(counts)}
    def security_tick(self,fetch=fetch_kev,at=None,mail=send_notice):
        at=stamp() if at is None else at
        with self.lock,self.db:
            row=self.db.execute("SELECT * FROM security_jobs WHERE enabled=1 AND due<=? ORDER BY due,zone_id,kind LIMIT 1",(at,)).fetchone()
            if not row:return False
            job=dict(row)
        z,kind=job["zone_id"],job["kind"];status="ok";result={}
        if kind=="kev":
            try:
                result=fetch()
                if not exact(result,("kev","catalog_date")) or not isinstance(result["catalog_date"],str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",result["catalog_date"]):raise ValueError("Invalid catalog")
                validate_feed({"hashes":[],"advisories":[],"kev":result["kev"]})
                if not result["kev"] or result["catalog_date"]<job["catalog_date"]:raise ValueError("Empty or older catalog")
            except Exception:
                status="error";result={"reason":"catalog_unavailable"}
        if kind=="mail":
            # Recheck the revision before handing aggregate counts to the approved local relay.
            with self.lock,self.db:
                current=self.db.execute("SELECT * FROM security_jobs WHERE zone_id=? AND kind=?",(z,kind)).fetchone()
                if not current or not current["enabled"] or current["rev"]!=job["rev"] or current["due"]!=job["due"]:return False
                report=self.security_report(z,at)
            critical=report["counts"].get("critical_cases",0)
            kev=report["inventory"].get("kev",0)+report["inventory"].get("software_kev",0)
            if job["severity"]=="critical" and not critical or job["severity"]=="priority" and not (critical or kev):
                result={"sent":False,"reason":"threshold_not_met"}
            else:
                try:result=mail(z,report)
                except Exception:status="error";result={"reason":"mail_unavailable"}
        with self.lock,self.db:
            current=self.db.execute("SELECT * FROM security_jobs WHERE zone_id=? AND kind=?",(z,kind)).fetchone()
            if not current or not current["enabled"] or current["rev"]!=job["rev"] or current["due"]!=job["due"]:return False
            if kind=="report":result=self.security_report(z,at)
            elif kind=="kev" and status=="ok":
                feed=self.security_feed(z);feed["kev"]=result["kev"];feed=validate_feed(feed)
                self.db.execute("INSERT INTO integration_feeds(zone_id,data,updated) VALUES(?,?,?) ON CONFLICT(zone_id) DO UPDATE SET data=excluded.data,updated=excluded.updated",(z,encode(feed),at))
                self.db.execute("UPDATE security_jobs SET catalog_date=? WHERE zone_id=? AND kind=?",(result["catalog_date"],z,kind))
                result={"catalog_date":result["catalog_date"],"kev":len(feed["kev"])}
            self.db.execute("UPDATE security_jobs SET due=?,last_run=?,status=? WHERE zone_id=? AND kind=?",(at+job["interval_hours"]*3600,at,status,z,kind))
            self.db.execute("INSERT INTO security_history(zone_id,kind,at,status,data) VALUES(?,?,?,?,?)",(z,kind,at,status,encode(result)))
            self.db.execute("DELETE FROM security_history WHERE seq NOT IN (SELECT seq FROM security_history ORDER BY seq DESC LIMIT ?)",(MAX_REPORTS,))
        return True

class SecurityRunner:
    def __init__(self,store):
        self.store=store;self.halt=threading.Event()
        self.thread=threading.Thread(target=self.loop,name="security-jobs",daemon=True)
    def start(self):self.thread.start()
    def stop(self):self.halt.set();self.thread.join(timeout=45)
    def loop(self):
        while not self.halt.is_set():
            try:self.store.security_tick()
            except Exception:
                # A database failure must not kill the controller or disclose input.
                print("Security scheduler: internal error",file=sys.stderr,flush=True)
            self.halt.wait(10)
