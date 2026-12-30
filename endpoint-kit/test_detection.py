"""Synthetic, defensive detection regression suite. No malware or real endpoint actions."""
import copy,json,os,pathlib,shutil,tempfile,time,unittest
from unittest.mock import patch
from controller import Store
from access import OWNER,Denied
from detection import SIGMA_RULES,match_event,sigma_match,sigma_validate,catalog
from file_activity_local import snapshot,compare
from yara_local import scan

def event(source="ai",action="tool_denied",indicators=("unauthorized_tool",),count=1,bytes_=0,**more):
    return {"timestamp":"2026-01-01T10:00:00+00:00","source":source,"asset":"forged","actor":more.pop("actor","tester"),"action":action,"indicators":list(indicators),"count":count,"bytes":bytes_,"message":"DO NOT COPY THIS RAW MESSAGE",**more}

class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=".")
        self.db=pathlib.Path(self.tmp.name)/"db"
        self.cfg={"a":{"label":"A","platform":"Linux","token":"a"*48},"b":{"label":"B","platform":"Linux","token":"b"*48}}
        self.s=Store(self.db,copy.deepcopy(self.cfg))
        self.owner={"id":"owner","owner":True,"csrf":"session"}
        self.viewer={"id":"viewer","owner":False,"csrf":"session"}
    def tearDown(self):
        self.s.db.close();self.tmp.cleanup()
    def poll(self,events,aid="a",transport="pq-hybrid",at=1800000000):
        with patch("controller.now",return_value=at):
            return self.s.poll(aid,{"platform":"Linux","events":events,"mode":"dry_run","isolation":"normal"},transport)
    def cases(self,p=None):
        with self.s.lock,self.s.db:return self.s.detection_snapshot(p or self.owner)["cases"]
    def details(self,cid,p=None):
        with self.s.lock,self.s.db:return self.s.detection_case(p or self.owner,cid)
    def test_scoped_persistent_case_and_dedup(self):
        self.poll([event(),event(),event("identity","login_failed",(),count=8)])
        c=self.cases()[0];self.assertEqual(c["total"],2)
        self.poll([event()],at=1800000060);self.assertEqual(self.cases()[0]["total"],2)
        self.poll([event()],at=1800000121);self.assertEqual(self.cases()[0]["total"],3)
        self.assertEqual(self.cases()[0]["id"],c["id"])
        detail=self.details(c["id"]);self.assertEqual(len(detail["findings"]),3)
        self.assertNotIn("DO NOT COPY",json.dumps(detail));self.assertNotIn("forged",json.dumps(detail))
        # Persisted across actual restart.
        self.s.db.close();self.s=Store(self.db,copy.deepcopy(self.cfg))
        self.assertEqual(self.cases()[0]["id"],c["id"])
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
    def test_pq_only_and_reserved_behavior(self):
        self.poll([event()],transport="tls")
        self.poll([event()],transport="local-test")
        self.poll([event("endpoint","behavior_anomaly",("behavior_deviation",),actor="vigilyn_behavior")])
        self.assertEqual(self.cases(),[])
        self.poll([event()]);self.assertEqual(len(self.cases()),1)
        with self.assertRaises(Denied):self.cases(OWNER)
    def test_zone_isolation_and_move(self):
        with self.s.db:
            z=self.s.zone_create(OWNER,"root","Branch")["zone_id"]
            self.s.db.execute("UPDATE agents SET zone_id=? WHERE id='b'",(z,))
        self.poll([event()],aid="a");self.poll([event()],aid="b")
        self.assertEqual(len(self.cases()),2)
        rootcase=next(c for c in self.cases() if c["agent"]=="a")
        with patch.object(self.s,"rights",side_effect=lambda p,zone,*args,**kw:{"view"} if zone==z else set()):
            b=self.cases(self.viewer)
            self.assertEqual([x["agent"] for x in b],["b"]);self.assertFalse(b[0]["can_review"])
            with self.assertRaises(Denied):self.details(rootcase["id"],self.viewer)
            with self.assertRaises(Denied):self.s.detection_status(self.viewer,{"id":b[0]["id"],"status":"closed","revision":b[0]["revision"]})
        with self.s.db:self.s.move_agent(OWNER,"a",z)
        self.poll([event()],aid="a",at=1800000010)
        self.assertFalse(self.details(rootcase["id"])["can_respond"])
        self.assertEqual(len(self.cases()),3)
        with patch.object(self.s,"rights",side_effect=lambda p,zone,*args,**kw:{"view","respond"} if zone==z else set()):
            self.assertEqual(len(self.cases(self.viewer)),2)
    def test_status_conflict_and_reopen_new_case(self):
        self.poll([event()]);c=self.cases()[0]
        with self.s.db:
            d=self.s.detection_status(self.owner,{"id":c["id"],"status":"investigating","revision":c["revision"]})
            self.assertEqual(d["status"],"investigating")
            with self.assertRaises(ValueError):self.s.detection_status(self.owner,{"id":c["id"],"status":"closed","revision":c["revision"]})
            self.s.detection_status(self.owner,{"id":c["id"],"status":"closed","revision":d["revision"]})
        self.poll([event()],at=1800000121);self.assertEqual(len(self.cases()),2)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM audit WHERE action='detection_case_status'").fetchone()[0],2)
    def test_finding_revision_and_correlation_window(self):
        self.poll([event()]);c=self.cases()[0]
        self.poll([event("ai","dlp",("dlp_violation",))],at=1800000010)
        with self.assertRaises(ValueError):self.s.detection_status(self.owner,{"id":c["id"],"status":"closed","revision":c["revision"]})
        self.poll([event()],at=1800001900);self.assertEqual(len(self.cases()),2)
    def test_yara_lab_not_security_case(self):
        self.poll([event(),event("endpoint","yara_match",("vigilyn_lab_canary",)),event("endpoint","yara_match",("not_a_rule",))])
        self.assertEqual(sorted(c["risk"] for c in self.cases()),[30,85])
        self.assertEqual(sum(c["total"] for c in self.cases()),2)
    def test_sigma_and_threshold_negatives(self):
        r=SIGMA_RULES[0];self.assertTrue(sigma_match(r,event("identity","login_failed",("brute_force_reported",))))
        self.assertFalse(sigma_match(r,event("endpoint","login_failed",("brute_force_reported",))))
        self.assertFalse(sigma_match(r,event("identity","login_success",("brute_force_reported",))))
        invalid=copy.deepcopy(r);invalid["detection"]["selection"]={"action|contains":"*fail*"}
        with self.assertRaises(ValueError):sigma_validate(invalid)
        self.assertFalse(match_event(event("endpoint","file_change_burst",("mass_rename","unusual_extension"),39)))
        self.assertFalse(match_event(event("endpoint","file_change_burst",("mass_rename",),40)))
        self.assertEqual(match_event(event("endpoint","file_change_burst",("mass_rename","unusual_extension"),40))[0]["techniques"],["T1486"])
        self.assertFalse(match_event(event("ai","output",("external_destination",),bytes_=199999)))
        self.assertEqual(match_event(event("ai","output",("external_destination",),bytes_=200000))[0]["rule_id"],"VIG-AI-06")
        self.assertEqual(len({r["rule_id"] for r in catalog()}),len(catalog()))
    def test_directory_sampler_real_rename_only(self):
        d=pathlib.Path(self.tmp.name)/"files";d.mkdir()
        for i in range(40):(d/f"doc-{i}.txt").write_text("benign fixture")
        before=snapshot(d);self.assertIsNone(compare(before,snapshot(d)))
        for p in d.iterdir():p.rename(p.with_suffix(".labtest"))
        e=compare(before,snapshot(d));self.assertEqual(e["count"],40);self.assertNotIn("doc-",json.dumps(e))
        self.assertEqual(match_event(e)[0]["rule_id"],"VIG-RW-01")
    @unittest.skipUnless(shutil.which("yara"),"YARA CLI not installed; dedicated CI installs it")
    def test_actual_yara_cli(self):
        p=pathlib.Path(self.tmp.name)/"sample"
        p.write_text("ordinary text");self.assertEqual(scan(p),[])
        p.write_text("VIGILYN_LOCAL_DETECTION_CANARY_2026")
        got=scan(p);self.assertEqual(got[0]["indicators"],["vigilyn_lab_canary"]);self.assertNotIn(str(p),json.dumps(got))
        self.poll(got);self.assertEqual(self.cases()[0]["risk"],30)
        p.write_text("OpenProcess WriteProcessMemory VirtualAllocEx CreateRemoteThread")
        self.assertEqual(scan(p)[0]["indicators"],["vigilyn_process_injection_indicators"])
        self.assertTrue(p.exists())
        with self.assertRaises(ValueError):scan(p.parent)
        if os.name!="nt":
            link=p.with_name("link");link.symlink_to(p.resolve())
            with self.assertRaises(ValueError):scan(link)
if __name__=="__main__":unittest.main()
