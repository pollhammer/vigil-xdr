"""Sensor policy, collection and case-ingest tests with benign temporary fixtures."""
import copy,json,os,pathlib,platform,shutil,tempfile,time,unittest
from unittest.mock import patch
from access import OWNER,Denied
from controller import Store
from monitor import SensorSampler,sensor_files,sensor_diff,sensor_journal_count,sensor_network,sensor_pids,sensor_yara,SENSOR_FEATURES,SENSOR_LEASE_SECONDS
from sensor_policy import sign,validate_metrics
from agent import SensorRuntime

class SensorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=".")
        self.s=Store(pathlib.Path(self.tmp.name)/"db",{"a":{"label":"A","platform":"Linux","token":"a"*48},"b":{"label":"B","platform":"Linux","token":"b"*48}})
        self.owner={"id":"owner","owner":True,"csrf":"session"}
        self.reader={"id":"reader","owner":False,"csrf":"session"}
        self.t=1800000000
    def tearDown(self):
        self.s.db.close();self.tmp.cleanup()
    def policy(self,zone,fs,mode="explicit"):
        row=self.s.db.execute("SELECT revision FROM sensor_policies WHERE zone_id=?",(zone,)).fetchone()
        with self.s.lock,self.s.db,patch.object(self.s,"wipe_stepup"):
            self.s.sensor_set_policy(self.owner,{"zone_id":zone,"mode":mode,"features":sorted(fs),"revision":row["revision"] if row else "","password":"test"},"local")
    def offer(self,aid="a",transport="pq-hybrid",at=None):
        return self.s.sensor_offer(aid,{"sensor_support":1},transport,"Linux",self.t if at is None else at)
    def report(self,results,offer=None,stamp=None,sid="a"*32):
        return {**(offer or self.offer()),"sample_id":sid,"sampled":self.t if stamp is None else stamp,"results":results}
    def poll(self,r=None,aid="a",transport="pq-hybrid",at=None,events=()):
        with patch("controller.now",return_value=self.t if at is None else at):
            return self.s.poll(aid,{"sensor_support":1,"sensor_report":r,"platform":"Linux","mode":"dry_run","isolation":"normal","events":list(events)},transport)
    def test_inheritance_revision_rights_move(self):
        s=self.s
        with s.db:z=s.zone_create(OWNER,"root","Branch")["zone_id"]
        with s.db:s.db.execute("UPDATE agents SET zone_id=? WHERE id='b'",(z,))
        self.assertEqual(self.offer()["lease"]["features"],[])
        self.policy("root",["files","processes"]);self.policy(z,["files","network"])
        self.assertEqual(self.offer("b")["lease"]["features"],["files"])
        self.policy(z,[],mode="inherit")
        self.assertEqual(self.offer("b")["lease"]["features"],["files","processes"])
        prev=self.offer("b");self.policy("root",[])
        self.assertNotEqual(prev["lease"]["generation"],self.offer("b")["lease"]["generation"])
        with patch.object(s,"rights",side_effect=lambda p,zone,*a,**kw:{"view"} if zone==z else set()):
            snap=s.sensor_snapshot(self.reader,self.t);self.assertEqual([x["id"] for x in snap["devices"]],["b"]);self.assertFalse(snap["zones"][0]["can_manage"])
            with self.assertRaises(Denied):s.sensor_set_policy(self.reader,{"zone_id":z,"mode":"explicit","features":["auth"],"revision":"","password":"test"},"local")
        self.policy("root",["files"]);self.policy(z,[],mode="inherit")
        prev=self.offer();self.poll(self.report({"files":{"status":"warming_up","entries":1,"changed":0,"unusual_renames":0}},prev))
        self.assertEqual(s.db.execute("SELECT count(*) FROM sensor_reports").fetchone()[0],1)
        with s.db:s.move_agent(OWNER,"a",z)
        self.poll(self.report({"files":{"status":"ok","entries":3,"changed":2,"unusual_renames":0}},prev),at=self.t+1)
        self.assertEqual(s.db.execute("SELECT count(*) FROM sensor_reports").fetchone()[0],0)
    def test_end_to_end_and_replay(self):
        self.policy("root",SENSOR_FEATURES);offer=self.offer()
        data={"auth":{"status":"ok","failures":9},"files":{"status":"ok","entries":50,"changed":42,"unusual_renames":42},"integrity":{"status":"ok","changed":1},"network":{"status":"ok","visible":40,"new":30},"processes":{"status":"ok","visible":60,"new":50},"yara":{"status":"limited","scanned":1,"matches":["vigilyn_lab_canary"]}}
        r=self.report(data,offer);reply=self.poll(r)
        self.assertEqual(reply["command"],None);self.assertIn("sensor_policy",reply)
        records=self.s.db.execute("SELECT data FROM events").fetchall()
        self.assertEqual(len(records),6);self.assertTrue(all(json.loads(e[0])["actor"]=="vigilyn_sensor" for e in records))
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM detection_cases").fetchone()[0],2)
        self.poll(r,at=self.t+1);self.assertEqual(self.s.db.execute("SELECT count(*) FROM events").fetchone()[0],6)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
        snap=self.s.sensor_snapshot(self.owner,self.t+1)
        a=next(x for x in snap["devices"] if x["id"]=="a");self.assertTrue(a["current"]);self.assertEqual(a["results"]["auth"]["failures"],9)
        self.policy("root",["files"]);self.poll(r,at=self.t+2)
        self.assertFalse(next(x for x in self.s.sensor_snapshot(self.owner,self.t+2)["devices"] if x["id"]=="a")["current"])
    def test_bad_reports_and_transport(self):
        self.policy("root",["files"]);valid=self.report({"files":{"status":"ok","entries":42,"changed":42,"unusual_renames":42}})
        for r in (dict(valid,signature="0"*64),dict(valid,results={"files":{"status":"ok","entries":1,"changed":2,"unusual_renames":3}}),dict(valid,results={"files":{"status":"ok","entries":42,"changed":42,"unusual_renames":42,"path":"/private"}})):
            self.poll(r)
        self.assertIsNone(self.offer(transport="tls"));self.assertNotIn("sensor_policy",self.poll(valid,transport="tls"))
        self.poll(valid,aid="b");self.poll(valid,at=self.t+SENSOR_LEASE_SECONDS+1)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM sensor_reports").fetchone()[0],0)
        self.poll(events=[{"source":"endpoint","actor":"vigilyn_sensor","action":"process_burst","count":100,"indicators":["sensor_process_burst"]}])
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM detection_cases").fetchone()[0],0)
    def test_runtime_local_optin_lease_expiry_and_report(self):
        self.policy("root",["files","processes"])
        root=pathlib.Path(self.tmp.name).resolve();d=root/"approved";d.mkdir()
        (d/"a.txt").write_text("benign")
        runtime=SensorRuntime({"pq_required":True,"sensor_profile":{"directory":str(d),"files":True}},"a","a"*48)
        try:
            now=int(time.time());offer=self.offer(at=now);runtime.configure(offer)
            self.assertIsNone(runtime.prepare());runtime.future.result(timeout=15)
            report=runtime.prepare();self.assertEqual(report["results"]["files"]["status"],"warming_up")
            self.assertEqual(report["results"]["processes"],{"status":"local_disabled"})
            self.poll(report,at=now);runtime.acknowledged(report)
            runtime.deadline=0;self.assertIsNone(runtime.prepare());self.assertIsNone(runtime.policy)
            runtime.configure(dict(offer,signature="0"*64));self.assertIsNone(runtime.policy)
        finally:runtime.close()
    def test_real_file_sampler_and_privacy(self):
        d=pathlib.Path(self.tmp.name).resolve()/"files";d.mkdir()
        for i in range(40):(d/f"private-{i}.txt").write_text("harmless")
        m=SensorSampler({"sensor_profile":{"directory":str(d),"files":True}})
        self.assertEqual(m.collect(["files"])["files"]["status"],"warming_up")
        for p in list(d.iterdir()):p.rename(p.with_suffix(".labtest"))
        report=m.collect(["files"]);self.assertEqual(report["files"]["unusual_renames"],40)
        self.assertNotIn("private-",json.dumps(report));self.assertNotIn(str(d),json.dumps(report))
        validate_metrics(report,["files"])
    def test_journal_parser_never_exports_message(self):
        rows=[json.dumps({"__REALTIME_TIMESTAMP":str(self.t*1000000),"MESSAGE":"Failed password for private_user from private_address"}),json.dumps({"__REALTIME_TIMESTAMP":str(self.t*1000000),"MESSAGE":"ordinary login"})]
        self.assertEqual(sensor_journal_count(rows,self.t-10,self.t+1),1)
    def test_native_read_only_sources(self):
        if platform.system() not in ("Linux","Windows","Darwin"):self.skipTest("Desktop platform required")
        pids=sensor_pids();self.assertIn(os.getpid(),pids)
        if platform.system()=="Linux":
            # A runner may not have visibility of all tables; actual proc parsing still exercised.
            self.assertIsInstance(sensor_network(),set)
        m=SensorSampler({"sensor_profile":{"processes":True,"integrity":True}})
        first=m.collect(["processes","integrity"]);self.assertEqual(first["processes"]["status"],"warming_up")
        self.assertEqual(m.collect(["processes"])["processes"]["status"],"ok")
    @unittest.skipUnless(platform.system()!="Windows" and any(pathlib.Path(x).is_file() for x in ("/usr/bin/yara","/usr/local/bin/yara","/opt/homebrew/bin/yara")),"YARA CLI installed by dedicated Linux CI")
    def test_continuous_yara_on_changed_file(self):
        d=pathlib.Path(self.tmp.name).resolve()/"scan";d.mkdir()
        m=SensorSampler({"sensor_profile":{"directory":str(d),"yara":True}})
        self.assertEqual(m.collect(["yara"])["yara"]["status"],"warming_up")
        p=d/"private-test.txt";p.write_text("VIGILYN_LOCAL_DETECTION_CANARY_2026")
        result=m.collect(["yara"])["yara"]
        self.assertEqual(result["matches"],["vigilyn_lab_canary"]);self.assertTrue(p.exists())
        self.assertNotIn("private-test",json.dumps(result))
if __name__=="__main__":unittest.main()
