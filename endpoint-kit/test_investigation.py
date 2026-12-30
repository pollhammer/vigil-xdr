"""Defensive synthetic observations, no real attacks or endpoint commands."""
import json,time,unittest
from unittest.mock import patch
import test_detection as fixtures
from test_detection import event
from investigation import analyze,HALF_LIFE_SECONDS,WINDOW_SECONDS
from ai_telemetry import normalize,SCHEMA
from access import OWNER,Denied

def observation(**changes):
    return dict(schema=SCHEMA,operation="tool_call",decision="deny",policy="tool_permission",destination="external",bytes=500000,count=1,**{})|changes

def finding(src="ai",risk=85,when=1800000000,id="event1",rule="rule1"):
    return {"source":src,"risk":risk,"received":when,"event_id":id,"rule_id":rule,"techniques":[]}

class PureTests(unittest.TestCase):
    def test_strict_gateway_schema(self):
        e=normalize(observation());self.assertEqual(e["indicators"],["unauthorized_tool"]);self.assertEqual(e["bytes"],0)
        e=normalize(observation(operation="response",decision="allow",policy="none"));self.assertEqual(e["indicators"],["external_destination"]);self.assertEqual(e["bytes"],500000)
        for x in (observation(prompt="private"),observation(count=True),observation(bytes=float("nan")),observation(policy="knowledge_integrity"),observation(decision="allow"),observation(schema="other"),observation(policy="none"),observation(destination="https://private")):
            self.assertIsNone(normalize(x))
    def test_score_decay_repeat_and_corroboration(self):
        at=1800000000
        a=finding()
        self.assertEqual(analyze([a]*100,at)["score"],85)
        b=finding("endpoint",82,id="event2")
        c=analyze([a,b],at);self.assertEqual(c["score"],92);self.assertEqual(c["base"],85)
        self.assertEqual(analyze([a],at+HALF_LIFE_SECONDS)["score"],42)
        self.assertIsNone(analyze([a],at+WINDOW_SECONDS)["score"])
        self.assertIsNone(analyze([a],at-1)["score"])
        self.assertIsNone(analyze([a],at,active=False)["score"])
        self.assertIsNone(analyze([finding(risk=30)],at)["score"])
        # Fresh low-risk observation must not refresh stale high-risk observations.
        low=finding(risk=60,when=at+HALF_LIFE_SECONDS,id="event3")
        self.assertEqual(analyze([a,low],at+HALF_LIFE_SECONDS)["score"],60)

class InvestigationTests(unittest.TestCase):
    setUp=fixtures.DetectionTests.setUp
    tearDown=fixtures.DetectionTests.tearDown
    poll=fixtures.DetectionTests.poll
    cases=fixtures.DetectionTests.cases
    details=fixtures.DetectionTests.details
    def test_gateway_poll_and_privacy(self):
        t=int(time.time())
        self.poll([observation()],transport="tls",at=t)
        self.assertEqual(self.cases(),[])
        self.poll([observation(prompt="private"),observation(decision="allow"),observation()],at=t)
        c=self.cases()[0];d=self.details(c["id"])
        self.assertEqual(c["total"],1);self.assertEqual(d["findings"][0]["gateway_decision"],"deny")
        self.assertEqual(d["investigation"]["score"],85)
        self.assertNotIn("private",json.dumps(d))
        self.poll([observation(operation="response",decision="allow",policy="none")],at=t+1)
        self.assertEqual(self.cases()[0]["total"],2)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
    def test_inventory_permissions_move_closed_offline_and_unknown(self):
        t=int(time.time());self.poll([event(),event("identity","login_failed",(),count=8)],at=t)
        with self.s.db:
            z=self.s.zone_create(OWNER,"root","Branch")["zone_id"]
            self.s.move_agent(OWNER,"b",z)
        rows=self.s.risk_inventory(self.owner,t);self.assertEqual(rows[0]["agent"],"a");self.assertEqual(rows[0]["score"],91)
        self.assertIsNone(rows[1]["score"]);self.assertFalse(rows[1]["online"])
        with patch.object(self.s,"rights",side_effect=lambda p,zone,*args,**kw:{"view"} if zone==z else set()):
            b=self.s.risk_inventory(self.viewer,t);self.assertEqual([x["agent"] for x in b],["b"]);self.assertIsNone(b[0]["score"])
        with self.assertRaises(Denied):self.s.risk_inventory(OWNER,t)
        c=self.cases()[0]
        with self.s.db:self.s.detection_status(self.owner,{"id":c["id"],"status":"closed","revision":c["revision"]})
        self.assertIsNone(self.s.risk_inventory(self.owner,t)[0]["score"])
        self.poll([event()],at=t+1)
        old=self.cases()[0]
        with self.s.db:self.s.move_agent(OWNER,"a",z)
        self.assertTrue(all(x["score"] is None for x in self.s.risk_inventory(self.owner,t+1)))
        self.assertFalse(self.details(old["id"])["can_respond"])
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
    def test_reviewed_model_explanation_reaches_case(self):
        t=int(time.time())//60*60-1200
        with self.s.lock,self.s.db,patch.object(self.s,"wipe_stepup"):
            for i in range(12):
                self.s.behavior_observe("a","root",{"cpu_pct":10,"memory_pct":30,"disk_pct":45,"process_count":100},[],"pq-hybrid",at=t+i*60)
            self.s.behavior_train(self.owner,{"agent":"a","source":"endpoint","minutes":30,"reviewed":True,"password":"x"},"local",at=t+12*60)
            self.s.behavior_observe("a","root",{"cpu_pct":98,"memory_pct":30,"disk_pct":45,"process_count":100},[],"pq-hybrid",at=t+13*60)
            self.s.behavior_finalize("a","root",t+14*60)
        findings=self.details(self.cases()[0]["id"])["findings"]
        context=findings[0]["model_context"]
        self.assertGreaterEqual(context["score"],60)
        self.assertEqual(context["reasons"][0]["feature"],"cpu_pct")
        self.assertEqual(context["reasons"][0]["reference"],10)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
    def test_forged_model_context_is_dropped(self):
        t=int(time.time())
        e=event(actor="vigilyn_behavior",behavior_evidence={"score":100,"reasons":["private"]},telemetry_schema=SCHEMA,gateway_decision="deny")
        self.poll([e],at=t)
        d=self.details(self.cases()[0]["id"])
        self.assertNotIn("model_context",d["findings"][0]);self.assertNotIn("gateway_decision",d["findings"][0])
        self.assertNotIn("private",json.dumps(d))

if __name__=="__main__":unittest.main()
