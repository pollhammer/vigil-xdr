import collections,json,pathlib,socket,tempfile,time,unittest
from unittest.mock import patch
from controller import Store
from access import OWNER,Denied
from kev_fetch import parse_catalog
from syslog_receiver import receive,batch
CVE="CVE-2099-12345"
FEED={"hashes":["b"*64],"kev":[],"advisories":[{"suite":"trixie","package":"lab","fixed":"2.0","cve":CVE}]}

class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=".")
        self.s=Store(pathlib.Path(self.tmp.name)/"db",{})
        self.p={"id":"owner","owner":True,"csrf":"session"}
        self.reader={"id":"reader","owner":False,"csrf":"session"}
        self.t=int(time.time())
        self.z=self.s.zone_create(OWNER,"root","Branch")["zone_id"]
        self.step=patch.object(self.s,"wipe_stepup");self.step.start()
    def tearDown(self):
        self.step.stop();self.s.db.close();self.tmp.cleanup()
    def job(self,kind="report",enabled=True,zone="root",p=None):
        return self.s.security_job_set(p or self.p,{"zone_id":zone,"kind":kind,"enabled":enabled,"interval_hours":24,"password":"test"},"local",self.t)
    def feed(self,data=FEED,zone="root"):
        self.s.integration_feed(self.p,{"zone_id":zone,"password":"test","feed":data},"local")
    def source(self,zone="root"):
        return self.s.integration_create(self.p,{"zone_id":zone,"label":"Debian lab","kind":"debian","password":"test"},"local")
    def ingest(self,src,ver,i=1):
        return self.s.integration_ingest(src["token"],{"batch_id":f"{i:032x}","records":[{"suite":"trixie","package":"lab","version":ver}]},"pq-hybrid",self.t+6*i)
    @unittest.skipUnless(pathlib.Path("/usr/bin/dpkg").is_file(),"dpkg required")
    def test_inventory_remediation_staleness_and_scope(self):
        self.feed();src=self.source()
        self.ingest(src,"1.0");snap=self.s.security_snapshot(self.p,self.t+6)
        self.assertEqual(snap["inventory"][0]["candidates"][0]["cve"],CVE)
        self.assertFalse(snap["inventory"][0]["stale"])
        self.job("kev");self.assertTrue(self.s.security_tick(lambda:{"kev":[CVE],"catalog_date":"2026-12-30"},self.t+8))
        snap=self.s.security_snapshot(self.p,self.t+8)
        self.assertTrue(snap["inventory"][0]["candidates"][0]["kev"])
        self.assertEqual(self.s.security_feed("root")["hashes"],FEED["hashes"])
        self.ingest(src,"2.0",2);snap=self.s.security_snapshot(self.p,self.t+12)
        self.assertEqual(snap["inventory"][0]["versions"],["2.0"]);self.assertEqual(snap["inventory"][0]["candidates"],[])
        self.feed({"hashes":[],"kev":[],"advisories":[]});self.assertTrue(self.s.security_snapshot(self.p,self.t+12)["inventory"][0]["stale"])
        with patch.object(self.s,"rights",side_effect=lambda p,z,*a,**kw:{"view"} if z==self.z else set()):
            snap=self.s.security_snapshot(self.reader,self.t+12);self.assertEqual(snap["inventory"],[]);self.assertEqual(snap["history"],[])
            with self.assertRaises(Denied):self.job(p=self.reader,zone=self.z)
        with self.assertRaises(Denied):self.s.security_snapshot(OWNER)
    def test_scheduler_opt_in_report_failure_race_and_rollback(self):
        self.feed();self.assertFalse(self.s.security_tick(at=self.t))
        self.job();self.assertTrue(self.s.security_tick(at=self.t))
        self.assertFalse(self.s.security_tick(at=self.t+1))
        self.assertEqual(self.s.security_snapshot(self.p,self.t)["history"][0]["data"]["window_seconds"],86400)
        self.job("kev");self.assertTrue(self.s.security_tick(lambda:{"kev":[],"catalog_date":"2026-12-30"},self.t))
        self.assertEqual(self.s.security_feed("root"),FEED)
        self.assertEqual(self.s.security_snapshot(self.p,self.t)["history"][0]["status"],"error")
        self.job("kev")
        def canceled():
            self.job("kev",False)
            return {"kev":[CVE],"catalog_date":"2026-12-30"}
        self.assertFalse(self.s.security_tick(canceled,self.t));self.assertEqual(self.s.security_feed("root"),FEED)
        self.job("kev");self.assertTrue(self.s.security_tick(lambda:{"kev":[CVE],"catalog_date":"2026-12-30"},self.t))
        self.job("kev");self.assertTrue(self.s.security_tick(lambda:{"kev":["CVE-2099-99999"],"catalog_date":"2026-12-29"},self.t))
        self.assertEqual(self.s.security_feed("root")["kev"],[CVE])
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
    def test_all_dashboard_assets_served(self):
        import re,threading,urllib.request
        from http.server import ThreadingHTTPServer
        from controller import Handler
        server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        server.store=self.s;server.web=pathlib.Path(__file__).resolve().parents[1]/"dist"
        origin="http://127.0.0.1:"+str(server.server_port)
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            with urllib.request.urlopen(origin+"/",timeout=5) as r:html=r.read().decode()
            assets=re.findall(r'(?:src|href)="([^"]+\.(?:js|css))"',html)
            self.assertIn("security.js",assets)
            for asset in assets:
                with self.subTest(asset=asset),urllib.request.urlopen(origin+"/"+asset,timeout=5) as r:
                    self.assertEqual(r.status,200);self.assertGreater(len(r.read()),0)
        finally:server.shutdown();server.server_close();t.join()
    def test_catalog_and_syslog_privacy(self):
        raw={"count":1,"dateReleased":"2026-12-30T00:00:00Z","vulnerabilities":[{"cveID":CVE,"notes":"private"}]}
        self.assertEqual(parse_catalog(json.dumps(raw)),{"kev":[CVE],"catalog_date":"2026-12-30"})
        raw["count"]=2
        with self.assertRaises(ValueError):parse_catalog(json.dumps(raw))
        a,b=socket.socketpair();counts=collections.Counter()
        try:
            a.sendall(b"<10>1 - - - - - - sensitive message\n<14>1 - - - - - - other\n<192>1 malformed\n")
            a.shutdown(socket.SHUT_WR);receive(b,counts)
        finally:a.close();b.close()
        obj=batch(counts);self.assertEqual(len(obj["records"]),2);self.assertNotIn("sensitive",json.dumps(obj))
if __name__=="__main__":unittest.main()
