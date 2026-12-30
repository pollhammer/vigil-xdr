"""Exact software observations, zone scoping, cache candidates and local mail notices."""
import pathlib,tempfile,time,unittest,json
from unittest.mock import patch
from types import SimpleNamespace
from controller import Store
from access import OWNER,Denied
from software_local import linux_rows,allowlist
from software_contract import observation
from security_mail import validate_config,notice
CVE="CVE-2099-12345"
FEED={"hashes":[],"kev":[CVE],"advisories":[],"software":[{"platform":"Windows","product":"Example Application","version":"1.0","cve":CVE,"fixed":"2.0"}]}
class SoftwareTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=".")
        self.s=Store(pathlib.Path(self.tmp.name)/"db",{})
        self.p={"id":"owner","owner":True,"csrf":"session"};self.reader={"id":"reader","owner":False,"csrf":"session"}
        self.z=self.s.zone_create(OWNER,"root","Branch")["zone_id"];self.t=int(time.time())
        self.step=patch.object(self.s,"wipe_stepup");self.step.start()
    def tearDown(self):
        self.step.stop();self.s.db.close();self.tmp.cleanup()
    def test_exact_candidates_refresh_and_zone(self):
        self.s.integration_feed(self.p,{"zone_id":"root","password":"test","feed":FEED},"local")
        src=self.s.integration_create(self.p,{"zone_id":"root","label":"Windows lab","kind":"software","password":"test"},"local")
        def ingest(platform,product,version,i,available=None):
            return self.s.integration_ingest(src["token"],{"batch_id":f"{i:032x}","records":[{"platform":platform,"product":product,"version":version,"available":available}]},"pq-hybrid",self.t+i*6)
        self.assertEqual(ingest("Windows","Example Application","1.0",1)["findings"],1)
        snap=self.s.security_snapshot(self.p,self.t+7);row=snap["software"][0]
        self.assertEqual(row["candidates"][0]["cve"],CVE);self.assertTrue(row["candidates"][0]["kev"])
        ingest("Windows","Example Application","2.0",2);self.assertEqual(self.s.security_snapshot(self.p,self.t+13)["software"][0]["candidate_total"],0)
        ingest("Ubuntu","lab","1.0",3,"2.0")
        summary=next(x for x in self.s.security_snapshot(self.p,self.t+19)["summaries"] if x["zone_id"]=="root")
        self.assertEqual(summary["software_updates"],1)
        with patch.object(self.s,"rights",side_effect=lambda p,z,*a,**kw:{"view"} if z==self.z else set()):
            self.assertEqual(self.s.security_snapshot(self.reader,self.t+19)["software"],[])
        self.s.integration_token(self.p,{"id":src["id"],"password":"test"},"local",False)
        self.assertTrue(all(x["stale"] for x in self.s.security_snapshot(self.p,self.t+19)["software"]))
        with self.assertRaises(ValueError):observation({"platform":"Windows","product":"x","version":"1","available":"2"})
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
    def test_local_linux_contract_read_only(self):
        def run(args,**kw):
            self.assertIsInstance(args,list)
            if args[0].endswith("dpkg-query"):
                self.assertIs(kw.get("text"),True);self.assertNotIn("software_text",kw);return SimpleNamespace(returncode=0,stdout="ii \tlab\t1.0\n")
            if args[0].endswith("apt-cache"):
                self.assertIs(kw.get("text"),True);self.assertNotIn("software_text",kw);return SimpleNamespace(returncode=0,stdout="lab:\n  Installed: 1.0\n  Candidate: 2.0\n")
            self.assertEqual(args,["/usr/bin/dpkg","--compare-versions","1.0","lt","2.0"])
            return SimpleNamespace(returncode=0)
        with patch("software_local.subprocess.run",side_effect=run):
            self.assertEqual(linux_rows({"lab"},"Ubuntu")[0]["available"],"2.0")
        with self.assertRaises(ValueError):linux_rows({"--bad"},"Ubuntu")
        with self.assertRaises(ValueError):allowlist([])
    def test_mail_explicit_zone_config_and_data_minimization(self):
        settings=validate_config({"sender":"vigilyn@example.org","recipients":{"root":["security@example.org"]}})
        with self.assertRaises(ValueError):validate_config({"sender":"vigilyn@example.org\nBcc: other@example.org","recipients":{}})
        report={"inventory":{"software_kev":1,"software_candidates":2},"counts":{"findings":3}}
        msg=notice("root",report,settings)
        self.assertIn("Current KEV candidates: 1",msg.get_content());self.assertNotIn("Example Application",msg.get_content())
        with self.assertRaises(ValueError):notice(self.z,report,settings)
        payload={"zone_id":"root","kind":"mail","enabled":True,"interval_hours":24,"password":"test"}
        with patch("security_automation.mail_configured",return_value=False):
            with self.assertRaises(ValueError):self.s.security_job_set(self.p,payload,"local",self.t)
        with patch("security_automation.mail_configured",return_value=True):self.s.security_job_set(self.p,payload,"local",self.t)
        sent=[]
        def deliver(z,r):sent.append(z);return {"sent":True}
        self.assertTrue(self.s.security_tick(at=self.t,mail=deliver));self.assertEqual(sent,["root"])
if __name__=="__main__":unittest.main()
