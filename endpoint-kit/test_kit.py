import json, tempfile, pathlib, unittest, secrets, time
from datetime import datetime, timezone, timedelta
from controller import Store, signature
from agent import Agent, ipv4_blocks
class TestKit(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=".")
        self.root=pathlib.Path(self.tmp.name).resolve()
        self.token=secrets.token_urlsafe(48)
        self.store=Store(self.root/"x.db",{"pc":{"token":self.token,"auto_allowed":True},"other":{"token":secrets.token_urlsafe(48),"auto_allowed":False}})
        cfg={"agent_id":"pc","token":self.token,"controller":"http://127.0.0.1:8443","dev_http":True,"enforce":False,"auto_allowed":True}
        self.agent=Agent(cfg,self.root/"agent.json")
        self.body={"mode":"dry_run","isolation":"normal","platform":"Linux","auto_local":True,"events":[]}
        self.store.poll("pc",self.body)
    def tearDown(self):
        self.store.db.close();self.tmp.cleanup()
    def test_roundtrip(self):
        with self.store.lock,self.store.db:cid=self.store.queue("pc","isolate",300,"admin")
        msg=self.store.poll("pc",self.body)
        self.assertEqual(cid,msg["command"]["id"])
        with self.assertRaises(ValueError):self.agent.command(msg["command"],"wrong")
        result=self.agent.command(msg["command"],msg["signature"])
        self.assertEqual(result["status"],"simulated")
        self.assertEqual(self.agent.command(msg["command"],msg["signature"]),result)
        self.assertEqual(self.agent.state["isolation"],"simulated")
        self.store.poll("pc",{**self.body,"isolation":"simulated","result":result})
        self.assertEqual(self.store.state()["commands"][0]["status"],"simulated")
        with self.store.lock,self.store.db:self.store.queue("pc","release",300,"admin")
        m=self.store.poll("pc",{**self.body,"isolation":"simulated"})
        self.agent.command(m["command"],m["signature"])
        self.assertEqual(self.agent.state["isolation"],"normal")
    def test_automatic_policy(self):
        self.store.set_auto("pc",True)
        def event(s,i,t=None):return {"source":s,"action":"alert","timestamp":t or datetime.now(timezone.utc).isoformat(),"indicators":[i]}
        old=(datetime.now(timezone.utc)-timedelta(days=1)).isoformat()
        self.assertIsNone(self.store.poll("pc",{**self.body,"events":[event("endpoint","malware_detected",old),event("network","exfiltration_alert")]})["command"])
        cmd=self.store.poll("pc",{**self.body,"events":[event("endpoint","malware_detected")]})
        self.assertEqual(cmd["command"]["origin"],"auto")
        self.assertEqual(cmd["command"]["action"],"isolate")
        self.assertEqual(self.agent.command(cmd["command"],cmd["signature"])["status"],"simulated")
    def test_allowlist_and_offline(self):
        with self.assertRaises(ValueError):self.store.queue("pc","shell",300,"admin")
        with self.assertRaises(ValueError):self.store.queue("other","isolate",300,"admin")
        with self.assertRaises(ValueError):self.store.set_auto("other",True)
    def test_local_expiry(self):
        cmd={"id":"1"*32,"agent":"pc","action":"isolate","issued":int(time.time()),"expires":int(time.time())+90,"duration":60,"origin":"admin"}
        self.agent.command(cmd,signature(self.token,cmd));self.agent.state["deadline"]=0;self.agent.expiry()
        self.assertEqual(self.agent.state["isolation"],"normal")
    def test_management_exception(self):
        import ipaddress
        ip=ipaddress.ip_address("192.0.2.10")
        ranges=[ipaddress.ip_network(x) for x in ipv4_blocks(ip) if ":" not in x]
        self.assertFalse(any(ip in r for r in ranges))
        self.assertFalse(any(ipaddress.ip_address("127.0.0.1") in r for r in ranges))
        self.assertTrue(any(ipaddress.ip_address("8.8.8.8") in r for r in ranges))
if __name__=="__main__":unittest.main()
