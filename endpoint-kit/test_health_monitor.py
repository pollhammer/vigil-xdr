import pathlib,tempfile,unittest,time,threading
from unittest.mock import Mock,patch
from controller import Store
from health_monitor import HealthMonitor
from access import Denied,OWNER
from connection_diagnostics import certificate_lifetime

class HealthTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=".")
        self.db=pathlib.Path(self.tmp.name)/"db"
        self.store=Store(self.db,{})
        self.owner={"owner":True,"csrf":"session","id":"owner"}
    def tearDown(self):
        self.store.db.close();self.tmp.cleanup()
    def report(self,when,checks,state="complete"):
        return {"state":state,"finished_at":when,"source":"scheduled","checks":checks}
    def check(self,key,status,code,**kw):
        return {"key":key,"status":status,"code":code,**kw}
    def test_deduplicate_recover_and_persist(self):
        s=self.store;t=int(time.time())
        a=self.check("proxy_agent","fail","tcp_failed",host="configured.example",port=9444)
        b=self.check("cert_dashboard_server","warn","certificate_expiring",days_left=15)
        good=self.check("proxy_agent","pass","ok")
        s.record_health(self.report(t,[a,b,good]))
        self.assertEqual(s.health_badge()["active"],2)
        s.record_health(self.report(t+10,[a,b]))
        h=s.health_snapshot(self.owner)
        self.assertEqual(h["active"],2)
        self.assertTrue(all(x["occurrences"]==2 for x in h["alerts"]))
        self.assertEqual(s.db.execute("SELECT count(*) FROM audit WHERE action='health_alert_opened'").fetchone()[0],2)
        # A skipped check is not positive evidence of recovery.
        s.record_health(self.report(t+20,[self.check("proxy_agent","skip","dns_required")]))
        self.assertEqual(s.health_badge()["active"],2)
        s.record_health(self.report(t+30,[good,self.check("cert_dashboard_server","pass","certificate_valid")]))
        self.assertEqual(s.health_badge()["active"],0)
        self.assertTrue(all(x["resolved_at"]==t+30 for x in s.health_snapshot(self.owner)["alerts"]))
        s.db.close();self.store=Store(self.db,{})
        self.assertEqual(self.store.health_snapshot(self.owner)["last_finished"],t+30)
        self.store.record_health(self.report(t+40,[a]))
        self.assertEqual(self.store.health_badge()["active"],1)
    def test_config_auth_and_schedule(self):
        s=self.store
        self.assertTrue(s.health_config()["enabled"])
        with self.assertRaises(Denied):s.set_health_config(OWNER,{"enabled":False,"interval_seconds":300})
        with self.assertRaises(ValueError):s.set_health_config(self.owner,{"enabled":True,"interval_seconds":1})
        r=Mock();r.due.return_value=True;r.start.return_value=True
        m=HealthMonitor(s,r)
        self.assertTrue(m.tick())
        r.start.assert_called_once_with({"registered":0,"online":0,"pq_recent":0},source="scheduled")
        s.set_health_config(self.owner,{"enabled":False,"interval_seconds":900})
        self.assertFalse(m.tick());self.assertEqual(r.start.call_count,1)
        s.set_health_config(self.owner,{"enabled":True,"interval_seconds":1800})
        r.due.return_value=False
        self.assertFalse(m.tick());r.due.assert_called_with(1800)
    def test_certificate_expiry_even_without_connection(self):
        import subprocess
        from datetime import datetime,timezone,timedelta
        def date(days):
            return "notAfter="+(datetime.now(timezone.utc)+timedelta(days=days)).strftime("%b %d %H:%M:%S %Y GMT")
        for days,status,code in [(45,"pass","certificate_valid"),(15,"warn","certificate_expiring"),(-1,"fail","certificate_expired")]:
            with patch("connection_diagnostics.subprocess.run",return_value=Mock(stdout=date(days))):
                row=certificate_lifetime("cert_agent_ca",pathlib.Path("unused.pem"))
                self.assertEqual((row["status"],row["code"]),(status,code))
        with patch("connection_diagnostics.subprocess.run",side_effect=subprocess.TimeoutExpired("openssl",4)):
            self.assertEqual(certificate_lifetime("cert_agent_ca",pathlib.Path("unused.pem"))["status"],"fail")
if __name__=="__main__":unittest.main()
