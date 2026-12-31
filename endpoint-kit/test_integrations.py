"""Bounded defensive telemetry and zone authorization test fixtures."""
import copy,json,os,pathlib,tempfile,time,unittest
from unittest.mock import patch
from controller import Store
from access import OWNER,Denied
from integrations import evaluate,validate_feed,version_lt
from collector import audit_records,syslog_records,defender_records
from ai_telemetry import SCHEMA
EMPTY={"hashes":[],"kev":[],"advisories":[]}
CVE="CVE-2099-12345" # synthetic, not a real vulnerability claim
HASH="a"*64
class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=".")
        self.s=Store(pathlib.Path(self.tmp.name)/"db",{"a":{"label":"A","platform":"Linux","token":"a"*48}})
        self.p={"id":"owner","owner":True,"csrf":"session"}
        self.reader={"id":"reader","owner":False,"csrf":"session"}
        self.t=int(time.time())
        self.z=self.s.zone_create(OWNER,"root","Branch")["zone_id"]
        self.step=patch.object(self.s,"wipe_stepup");self.step.start()
    def tearDown(self):
        self.step.stop();self.s.db.close();self.tmp.cleanup()
    def source(self,kind="defender",zone="root"):
        return self.s.integration_create(self.p,{"zone_id":zone,"label":kind+" lab","kind":kind,"password":"test"},"local")
    def ingest(self,src,records,i=1,transport="pq-hybrid",at=None):
        return self.s.integration_ingest(src["token"],{"batch_id":f"{i:032x}","records":records},transport,self.t if at is None else at)
    def test_legacy_ai_schema_normalizes_to_vigil(self):
        from ai_telemetry import normalize,LEGACY_SCHEMA
        event={"schema":LEGACY_SCHEMA,"operation":"request","decision":"allow","policy":"none","destination":"internal","bytes":0,"count":1}
        self.assertEqual(normalize(event)["telemetry_schema"],SCHEMA)
        event["schema"]="invalid"
        self.assertIsNone(normalize(event))
    def test_strict_scope_dedup_rate_rotate_and_revoke(self):
        a=self.source();b=self.source("syslog",self.z);rec=[{"event_id":1116,"count":1}]
        with self.assertRaises(Denied):self.ingest(a,rec,transport="tls")
        with self.assertRaises(Denied):self.ingest({"token":"a"*48},rec)
        self.assertEqual(self.ingest(a,rec)["findings"],1)
        self.assertTrue(self.ingest(a,rec)["duplicate"])
        with self.assertRaises(ValueError):self.ingest(a,rec,2)
        self.assertEqual(self.ingest(b,[{"facility":1,"severity":2,"count":2}])["findings"],1)
        with patch.object(self.s,"rights",side_effect=lambda p,z,*args,**kwargs:{"view"} if z==self.z else set()):
            snap=self.s.integration_snapshot(self.reader,self.t)
            self.assertEqual([r["id"] for r in snap["sources"]],[b["id"]])
            self.assertEqual([r["source_id"] for r in snap["findings"]],[b["id"]])
            self.assertFalse(snap["sources"][0]["can_manage"])
            with self.assertRaises(Denied):self.s.integration_token(self.reader,{"id":b["id"],"password":"test"},"local",True)
        with self.assertRaises(Denied):self.s.integration_snapshot(OWNER)
        snap=self.s.integration_snapshot(self.p,self.t)
        self.assertNotIn(a["token"],json.dumps(snap));self.assertNotIn("token_digest",json.dumps(snap))
        new=self.s.integration_token(self.p,{"id":a["id"],"password":"test"},"local",True)
        with self.assertRaises(Denied):self.ingest(a,rec,3,at=self.t+6)
        self.assertEqual(self.ingest(new,rec,3,at=self.t+6)["findings"],1)
        self.s.integration_token(self.p,{"id":a["id"],"password":"test"},"local",False)
        with self.assertRaises(Denied):self.ingest(new,rec,4,at=self.t+12)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM events").fetchone()[0],0)
    def test_forgery_privacy_and_atomic_validation(self):
        a=self.source()
        for bad in ([{"event_id":1116,"count":1,"message":"private"}],[{"event_id":1116,"count":True}],[{"event_id":1116,"count":1},{"event_id":9999,"count":1}]):
            with self.assertRaises(ValueError):self.ingest(a,bad)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM integration_batches").fetchone()[0],0)
        self.ingest(a,[{"event_id":1117,"count":1},{"event_id":5007,"count":2}])
        self.assertEqual(self.s.integration_snapshot(self.p,self.t)["findings"],[])
    def test_feeds_exact_zone_hash_and_kev(self):
        self.s.integration_feed(self.p,{"zone_id":"root","password":"test","feed":{"hashes":[HASH],"kev":[CVE],"advisories":[]}},"local")
        a=self.source("hash");b=self.source("hash",self.z)
        self.assertEqual(self.ingest(a,[{"sha256":HASH},{"sha256":HASH}])["findings"],1)
        self.assertEqual(self.ingest(b,[{"sha256":HASH}])["findings"],0)
        self.assertEqual(self.s.integration_snapshot(self.p,self.t)["reports"][0]["counts"]["hash_checked"],1)
        with self.assertRaises(ValueError):validate_feed({"hashes":["bad"],"kev":[],"advisories":[]})
    @unittest.skipUnless(pathlib.Path("/usr/bin/dpkg").is_file(),"Debian dpkg required")
    def test_real_dpkg_version_comparison(self):
        self.assertTrue(version_lt("1:2.0~rc1-1","1:2.0-1"));self.assertFalse(version_lt("2:1.0","1:99.0"))
        feed=validate_feed({"hashes":[],"kev":[CVE],"advisories":[{"suite":"trixie","package":"lab-pkg","fixed":"1:2.0-1","cve":CVE}]})
        self.s.integration_feed(self.p,{"zone_id":"root","password":"test","feed":feed},"local")
        s=self.source("debian")
        self.ingest(s,[{"suite":"trixie","package":"lab-pkg","version":"1:2.0~rc1-1"},{"suite":"bookworm","package":"lab-pkg","version":"1.0"},{"suite":"trixie","package":"lab-pkg","version":"1:2.0-1"}])
        f=self.s.integration_snapshot(self.p,self.t)["findings"];self.assertEqual(len(f),1);self.assertEqual(f[0]["cve"],CVE);self.assertTrue(f[0]["kev"])
    def test_offline_feed_import(self):
        from feed_local import build
        d=pathlib.Path(self.tmp.name);k=d/"kev.json";h=d/"hashes.txt"
        k.write_text(json.dumps({"vulnerabilities":[{"cveID":CVE,"notes":"ignored raw text"}]}));h.write_text(HASH+"\n")
        result=build(k,h);self.assertEqual(result["kev"],[CVE]);self.assertEqual(result["hashes"],[HASH]);self.assertNotIn("ignored",json.dumps(result))
    def test_real_contracts(self):
        d=defender_records([1116,1116,5007]);self.assertEqual(evaluate("defender",d,EMPTY)[1][0]["count"],2)
        a=audit_records(["type=USER_LOGIN msg=audit(1:1): msg='acct=private res=failed'"]*8+["type=CONFIG_CHANGE msg=audit(1:2): res=1"])
        self.assertEqual(evaluate("audit",a,EMPTY)[1][0]["code"],"audit_login_burst");self.assertNotIn("private",json.dumps(a))
        s=syslog_records(["<10>1 2026-01-01T10:00:00Z host app - - - private","<14>1 - - - - - - normal"])
        self.assertEqual(evaluate("syslog",s,EMPTY)[1][0]["severity"],2);self.assertNotIn("private",json.dumps(s))
        with self.assertRaises(ValueError):syslog_records(["<192>1 - - - - - -"])
        ai={"schema":SCHEMA,"operation":"tool_call","decision":"deny","policy":"tool_permission","destination":"external","bytes":12345,"count":1}
        self.assertEqual(evaluate("ai",[ai],EMPTY)[1][0]["code"],"VIG-AI-02")
        with self.assertRaises(ValueError):evaluate("ai",[dict(ai,prompt="private")],EMPTY)
if __name__=="__main__":unittest.main()
