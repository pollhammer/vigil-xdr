"""Persistent, read-only controller health alerts and a single scheduled worker."""
import json
import threading
import time
from access import ROOT_ZONE
from connection_diagnostics import agent_summary

INTERVALS=(300,900,1800,3600)
PRIORITY={"pass":0,"warn":1,"fail":2}
# Sampling is informational, not a connection fault. Expiry is represented
# independently by the stored public certificate checks, avoiding duplicates.

class HealthSettings:
    def migrate_health(self):
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS controller_health_config(
          id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 1,
          interval_seconds INTEGER NOT NULL DEFAULT 300, last_finished INTEGER NOT NULL DEFAULT 0,
          last_state TEXT NOT NULL DEFAULT 'idle', last_source TEXT NOT NULL DEFAULT '');
        INSERT OR IGNORE INTO controller_health_config(id) VALUES(1);
        CREATE TABLE IF NOT EXISTS controller_health_alerts(
          key TEXT PRIMARY KEY, code TEXT NOT NULL, severity TEXT NOT NULL,
          first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, resolved_at INTEGER NOT NULL DEFAULT 0,
          occurrences INTEGER NOT NULL DEFAULT 1, evidence TEXT NOT NULL);
        """)
    def health_config(self):
        row=self.db.execute("SELECT * FROM controller_health_config WHERE id=1").fetchone()
        return {"enabled":bool(row["enabled"]),"interval_seconds":row["interval_seconds"],
                "last_finished":row["last_finished"],"last_state":row["last_state"],"last_source":row["last_source"]}
    def health_badge(self):
        cfg=self.health_config()
        return {"active":self.db.execute("SELECT count(*) FROM controller_health_alerts WHERE resolved_at=0").fetchone()[0],
                "enabled":cfg["enabled"],"last_finished":cfg["last_finished"]}
    def health_snapshot(self,p):
        self.settings_owner(p)
        rows=[dict(r) for r in self.db.execute("""SELECT * FROM controller_health_alerts ORDER BY
                resolved_at=0 DESC, severity='fail' DESC, last_seen DESC LIMIT 50""")]
        for row in rows:row["evidence"]=json.loads(row["evidence"])
        return {**self.health_config(),**self.health_badge(),"alerts":rows}
    def set_health_config(self,p,body):
        self.settings_owner(p)
        if set(body)!={"enabled","interval_seconds"} or type(body.get("enabled")) is not bool or type(body.get("interval_seconds")) is not int or body["interval_seconds"] not in INTERVALS:
            raise ValueError("Invalid monitoring settings")
        self.db.execute("UPDATE controller_health_config SET enabled=?,interval_seconds=? WHERE id=1",(int(body["enabled"]),body["interval_seconds"]))
        self.audit(p["id"],"","health_monitor_configured",json.dumps(body),zone=ROOT_ZONE)
        return self.health_snapshot(p)
    def record_health(self,report):
        if report.get("state") not in ("complete","error"):return
        finished=int(report["finished_at"])
        # Collapse multiple DNS addresses for the same endpoint to the worst
        # observed result; skipped/unobserved checks cannot resolve an alert.
        observed={}
        for check in report.get("checks",[]):
            code=check.get("code")
            status=check.get("status")
            key=check.get("key")
            if status not in PRIORITY or not isinstance(key,str):continue
            if code=="dns_sampled" or (code=="certificate_expiring" and not key.startswith("cert_")):status="pass"
            old=observed.get(key)
            if old is None or PRIORITY[status]>PRIORITY[old[0]]:observed[key]=(status,check)
        if report["state"]=="complete" and "diagnostic" not in observed:
            observed["diagnostic"]=("pass",{"code":"ok"})
        with self.lock,self.db:
            cfg=self.health_config()
            # Ignore a stale completion if the controller clock moved backwards.
            if finished<cfg["last_finished"]:return
            for key,(status,check) in observed.items():
                previous=self.db.execute("SELECT * FROM controller_health_alerts WHERE key=?",(key,)).fetchone()
                if status=="pass":
                    if previous and not previous["resolved_at"]:
                        self.db.execute("UPDATE controller_health_alerts SET resolved_at=? WHERE key=?",(finished,key))
                        self.audit("system","","health_alert_resolved",key,zone=ROOT_ZONE)
                    continue
                evidence={k:check[k] for k in ("host","ip","port","expires_at","days_left") if k in check}
                fresh=not previous or previous["resolved_at"] or previous["code"]!=check.get("code") or previous["severity"]!=status
                if fresh:
                    self.db.execute("""INSERT INTO controller_health_alerts(key,code,severity,first_seen,last_seen,resolved_at,occurrences,evidence)
                         VALUES(?,?,?,?,?,0,1,?) ON CONFLICT(key) DO UPDATE SET code=excluded.code,severity=excluded.severity,
                         first_seen=excluded.first_seen,last_seen=excluded.last_seen,resolved_at=0,occurrences=1,evidence=excluded.evidence""",
                         (key,check["code"],status,finished,finished,json.dumps(evidence)))
                    self.audit("system","","health_alert_opened",key+" "+check["code"],zone=ROOT_ZONE)
                else:
                    self.db.execute("UPDATE controller_health_alerts SET last_seen=?,occurrences=occurrences+1,evidence=? WHERE key=?",(finished,json.dumps(evidence),key))
            self.db.execute("UPDATE controller_health_config SET last_finished=?,last_state=?,last_source=? WHERE id=1",(finished,report["state"],report.get("source","manual")))


class HealthMonitor:
    """Check only the diagnosed controller, with no external notification or mutation."""
    def __init__(self,store,runner):
        self.store=store;self.runner=runner;self.stop_event=threading.Event()
        self.thread=None
    def tick(self):
        with self.store.lock,self.store.db:
            cfg=self.store.health_config()
            if not cfg["enabled"] or not self.runner.due(cfg["interval_seconds"]):return False
            if not self.runner.start(agent_summary(self.store),source="scheduled"):return False
            self.store.audit("system","","health_check_scheduled","active endpoints only",zone=ROOT_ZONE)
            return True
    def start(self):
        if self.thread:return
        self.thread=threading.Thread(target=self.loop,name="controller-health",daemon=True)
        self.thread.start()
    def loop(self):
        # Let both listeners become available first. A manual check postpones
        # the next scheduled check to avoid duplicate traffic.
        if self.stop_event.wait(20):return
        while not self.stop_event.is_set():
            try:self.tick()
            except Exception:
                # The controller remains available after transient DB errors.
                print("Vigilyn health monitoring iteration failed",flush=True)
            self.stop_event.wait(5)
    def stop(self):
        self.stop_event.set()
        if self.thread:self.thread.join(timeout=2)
