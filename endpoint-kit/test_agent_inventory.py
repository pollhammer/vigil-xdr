"""Automatic software inventory contracts, revocation, zone privacy and read-only reports."""
import pathlib,tempfile,time,unittest
from unittest.mock import patch
from controller import Store
from access import OWNER,Denied
from sensor_policy import sign
from agent import SoftwareRuntime
class AgentInventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=".")
        self.s=Store(pathlib.Path(self.tmp.name)/"db",{"a":{"label":"A","platform":"Linux","token":"a"*48},"b":{"label":"B","platform":"Windows","token":"b"*48}})
        self.p={"id":"owner","owner":True,"csrf":"session"}
        self.reader={"id":"reader","owner":False,"csrf":"session"}
        self.z=self.s.zone_create(OWNER,"root","Branch")["zone_id"]
        self.s.db.execute("UPDATE agents SET zone_id=? WHERE id='b'",(self.z,))
        self.t=int(time.time())
        self.step=patch.object(self.s,"wipe_stepup");self.step.start()
    def tearDown(self):
        self.step.stop();self.s.db.close();self.tmp.cleanup()
    def enable(self,z="root",enabled=True):
        self.s.agent_inventory_set(self.p,{"zone_id":z,"enabled":enabled,"password":"test"},"local")
    def offer(self,aid="a",transport="pq-hybrid",platform="Linux"):
        return self.s.agent_inventory_offer(aid,{"software_support":1},transport,platform,self.t)
    def report(self,offer,records=None):
        return {**offer,"sample_id":"f"*32,"sampled":self.t,"status":"ok","records":records if records is not None else [{"platform":"Debian","product":"lab","version":"1","available":"2"}]}
    def test_opt_in_and_revocation(self):
        self.assertIsNone(self.offer());self.enable()
        self.assertIsNone(self.offer(transport="local-test"));self.assertIsNone(self.offer("b",platform="Windows"))
        offer=self.offer();report=self.report(offer)
        self.assertFalse(self.s.agent_inventory_accept("a",report,"local-test","Linux",self.t))
        self.assertFalse(self.s.agent_inventory_accept("a",{**report,"signature":"0"*64},"pq-hybrid","Linux",self.t))
        self.assertFalse(self.s.agent_inventory_accept("a",report,"pq-hybrid","Windows",self.t))
        self.assertFalse(self.s.agent_inventory_accept("a",report,"pq-hybrid","Linux",self.t+901))
        self.assertTrue(self.s.agent_inventory_accept("a",report,"pq-hybrid","Linux",self.t))
        self.assertFalse(self.s.agent_inventory_accept("a",report,"pq-hybrid","Linux",self.t+1))
        snap=self.s.security_snapshot(self.p,self.t+1)
        self.assertEqual(snap["software"][0]["origin"],"agent")
        self.assertEqual(snap["software"][0]["available"],["2"])
        with patch.object(self.s,"rights",side_effect=lambda p,z,*a,**kw:{"view"} if z==self.z else set()):
            self.assertEqual(self.s.security_snapshot(self.reader,self.t+1)["software"],[])
            with self.assertRaises(Denied):self.s.agent_inventory_set(self.reader,{"zone_id":self.z,"enabled":True,"password":"test"},"local")
        self.s.db.execute("UPDATE agents SET zone_id=? WHERE id='a'",(self.z,))
        self.assertEqual(self.s.security_snapshot(self.p,self.t+1)["software"],[])
        self.assertFalse(self.s.agent_inventory_accept("a",report,"pq-hybrid","Linux",self.t+1))
        self.enable(enabled=False)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM agent_inventory_reports").fetchone()[0],0)
        self.assertEqual(self.s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
    def test_runtime_requires_local_opt_in_and_valid_lease(self):
        self.enable();offer=self.offer()
        for config,expected in (({"pq_required":True},False),({"software_allowlist":["lab"]},False),({"pq_required":True,"software_allowlist":["lab"]},True)):
            rt=SoftwareRuntime(config,"a","a"*48)
            try:
                self.assertEqual(rt.enabled,expected);rt.configure(offer);self.assertEqual(rt.offer is not None,expected)
                rt.configure({**offer,"signature":"0"*64});self.assertIsNone(rt.offer)
            finally:rt.close()
    def test_mail_threshold(self):
        payload={"zone_id":"root","kind":"mail","enabled":True,"interval_hours":6,"password":"test","severity":"critical"}
        with patch("security_automation.mail_configured",return_value=True):self.s.security_job_set(self.p,payload,"local",self.t)
        with patch("security_automation.send_notice") as mail:
            self.assertTrue(self.s.security_tick(at=self.t,mail=mail));mail.assert_not_called()
        result=self.s.security_snapshot(self.p,self.t)
        self.assertEqual(next(j for j in result["jobs"] if j["zone_id"]=="root" and j["kind"]=="mail")["severity"],"critical")
        self.assertEqual(result["history"][0]["data"]["reason"],"threshold_not_met")
if __name__=="__main__":unittest.main()
