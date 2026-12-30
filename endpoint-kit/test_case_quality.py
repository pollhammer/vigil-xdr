"""Case review and evidence correlations use synthetic metadata, not real attacks."""
import json,time,unittest
from unittest.mock import patch
import test_detection as fixtures
from test_detection import event
from test_investigation import observation
from access import OWNER,Denied
from investigation import explain_case
from agent_readiness import readiness
from monitor import VERSION,integrity_digest
from controller import sanitize_diagnostics

class CaseQualityTests(unittest.TestCase):
    setUp=fixtures.DetectionTests.setUp
    tearDown=fixtures.DetectionTests.tearDown
    poll=fixtures.DetectionTests.poll
    cases=fixtures.DetectionTests.cases
    details=fixtures.DetectionTests.details
    def test_scoped_review_revision_and_retained_catalog(self):
        t=int(time.time())
        self.poll([observation()],at=t)
        c=self.cases()[0]
        self.assertEqual(c["review"]["state"],"unreviewed")
        with self.s.db:
            d=self.s.detection_review(self.owner,{"id":c["id"],"verdict":"benign","revision":c["revision"]})
            self.assertEqual(d["review"]["state"],"current")
            self.assertEqual(d["status"],"open")
            self.assertEqual(d["risk"],c["risk"])
            with self.assertRaises(ValueError):
                self.s.detection_review(self.owner,{"id":c["id"],"verdict":"actionable","revision":c["revision"]})
        stats=self.s.detection_snapshot(self.owner)["rule_stats"]
        self.assertEqual(stats[0]["benign"],1)
        self.poll([observation()],at=t+60) # duplicate retained observation does not invalidate review
        self.assertEqual(self.details(c["id"])["review"]["state"],"current")
        self.poll([event("endpoint","file_change_burst",("mass_rename","unusual_extension"),count=40)],at=t+61)
        d=self.details(c["id"]);self.assertEqual(d["review"]["state"],"outdated")
        self.assertEqual(sum(r["benign"] for r in self.s.detection_snapshot(self.owner)["rule_stats"]),0)
        z=self.s.zone_create(OWNER,"root","Branch")["zone_id"]
        self.s.move_agent(OWNER,"b",z)
        self.poll([observation()],aid="b",at=t)
        with patch.object(self.s,"rights",side_effect=lambda p,zone,*a,**kw:{"view"} if zone==z else set()):
            snap=self.s.detection_snapshot(self.viewer)
            self.assertEqual(len(snap["cases"]),1);self.assertEqual(snap["cases"][0]["agent"],"b")
            self.assertTrue(all(r["zone_id"]==z for r in snap["rule_stats"]))
            with self.assertRaises(Denied):self.s.detection_review(self.viewer,{"id":snap["cases"][0]["id"],"verdict":"benign","revision":snap["cases"][0]["revision"]})
            with self.assertRaises(Denied):self.details(c["id"],self.viewer)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM audit WHERE action='detection_case_review'").fetchone()[0],1)
    def test_case_local_correlations_and_decisions(self):
        t=int(time.time())
        # Blocked attempt and separate endpoint/network signals do not imply an actual transfer.
        self.poll([observation(),event("endpoint","file_change_burst",("mass_rename","unusual_extension"),count=40)],at=t)
        self.poll([event("network","dlp",("exfiltration_alert",))],at=t+30)
        d=self.details(self.cases()[0]["id"])
        a=d["explanation"];self.assertEqual(a["gateway_decisions"],{"allow":0,"deny":1,"flag":0})
        self.assertEqual([x["pattern"] for x in a["links"]],["ai_endpoint"])
        self.assertEqual(a["links"][0]["gap_seconds"],0)
        self.poll([observation(operation="response",decision="allow",policy="none")],at=t+31)
        a=self.details(self.cases()[0]["id"])["explanation"]
        self.assertIn("ai_network_transfer",[x["pattern"] for x in a["links"]])
        self.assertEqual(a["gateway_decisions"]["allow"],1)
        self.poll([observation()],aid="b",at=t+32)
        b=next(c for c in self.cases() if c["agent"]=="b")
        self.assertFalse(self.details(b["id"])["explanation"]["links"])
        self.assertNotIn("DO NOT COPY",json.dumps(a))
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
    def test_no_link_same_event_or_distant_or_raw_decision(self):
        f={"risk":83,"source":"endpoint","rule_id":"VIG-EP-01","received":1000,"seq":1,"event_id":"a"}
        a={"risk":85,"source":"ai","rule_id":"VIG-AI-02","received":1000,"seq":2,"event_id":"a","gateway_decision":"flag"}
        self.assertEqual(explain_case([f,a])["links"],[])
        self.assertEqual(explain_case([f,{**a,"event_id":"b","received":1601}])["links"],[])
        self.assertEqual(explain_case([f,{**a,"event_id":"b","gateway_decision":"unknown"}])["links"],[])
        self.assertEqual(len(explain_case([f,{**a,"event_id":"b","received":1600}])["links"]),1)
        self.assertTrue(explain_case([{**f,"risk":30}])["lab_only"])
    def test_flag_is_not_denied(self):
        self.poll([observation(decision="flag")],at=int(time.time()))
        f=self.details(self.cases()[0]["id"])["findings"][0]
        self.assertEqual(f["gateway_decision"],"flag")
        self.assertEqual(f["title"],"Reported AI tool policy alert")

class ReadinessTests(unittest.TestCase):
    def test_freshness_and_limits(self):
        t=1800000000;a={"last_seen":t,"platform":"Linux"}
        value={"version":VERSION,"integrity":integrity_digest(),"sampled_at":t-10,"service_mode":True,"cpu_pct":10,"memory_pct":30,"disk_pct":50,"process_count":100}
        with patch("controller.now",return_value=t):d=sanitize_diagnostics(value,"pq-hybrid")
        self.assertEqual(readiness(a,d,t)["status"],"reported")
        self.assertEqual(readiness(a,{**d,"integrity":"mismatch"},t)["status"],"attention")
        self.assertEqual(readiness(a,{**d,"reported_sampled_at":t-100},t)["status"],"attention")
        self.assertEqual(readiness(a,{**d,"reported_sampled_at":None},t)["status"],"incomplete")
        self.assertEqual(readiness(a,d,t+91)["status"],"offline")
        self.assertEqual(readiness(a,{**d,"transport":"local-test"},t)["status"],"attention")
        self.assertEqual(readiness({**a,"platform":"Android"},d,t)["status"],"compatibility")
        self.assertEqual(readiness(a,None,t)["status"],"incomplete")
        with patch("controller.now",return_value=t):
            future=sanitize_diagnostics({**value,"sampled_at":t+300},"pq-hybrid")
        self.assertNotIn("reported_sampled_at",future)

if __name__=="__main__":unittest.main()
