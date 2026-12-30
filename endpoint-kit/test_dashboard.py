"""Personal layout, scope privacy and measured minute history."""
import pathlib,tempfile,time,unittest
from unittest.mock import patch
from controller import Store
from access import OWNER,Denied
from dashboard import DEFAULT_LAYOUT
class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=".")
        self.s=Store(pathlib.Path(self.tmp.name)/"db",{"a":{"label":"A","platform":"Linux","token":"a"*48},"b":{"label":"B","platform":"Linux","token":"b"*48}})
        self.p={"id":"owner","owner":True,"csrf":"session"}
        self.reader={"id":"reader","owner":False,"csrf":"session"}
        self.t=int(time.time())//60*60
        self.z=self.s.zone_create(OWNER,"root","Branch")["zone_id"]
        self.s.db.execute("UPDATE agents SET zone_id=? WHERE id='b'",(self.z,))
        self.s.db.execute("UPDATE agents SET last_seen=?",(self.t,))
    def tearDown(self):
        self.s.db.close();self.tmp.cleanup()
    def test_personal_layout_strict(self):
        self.assertEqual(self.s.dashboard_layout(self.p),DEFAULT_LAYOUT)
        self.s.dashboard_set(self.p,{"modules":["risk","monitor"]})
        self.assertEqual(self.s.dashboard_layout(self.reader),DEFAULT_LAYOUT)
        self.s.dashboard_set(self.reader,{"modules":[]})
        self.assertEqual(self.s.dashboard_layout(self.p),["risk","monitor"])
        self.assertEqual(self.s.dashboard_layout(self.reader),[])
        for bad in ({"modules":["monitor","monitor"]},{"modules":["other"]},{"modules":["monitor"],"user_id":"owner"}):
            with self.assertRaises(ValueError):self.s.dashboard_set(self.reader,bad)
        with self.assertRaises(Denied):self.s.dashboard_set(OWNER,{"modules":[]})
    def test_real_aggregates_gaps_scope_move(self):
        for aid,z,cpu in (("a","root",20),("b",self.z,80)):
            self.s.behavior_observe(aid,z,{"cpu_pct":cpu,"memory_pct":40,"disk_pct":50,"process_count":10},[],"pq-hybrid",at=self.t-60)
        snap=self.s.dashboard_snapshot(self.p,at=self.t)
        self.assertEqual(snap["devices"],2);self.assertEqual(snap["series"][-2]["cpu_pct"],50)
        self.assertIsNone(snap["series"][-1]["cpu_pct"])
        self.assertIsNone(snap["max_risk"])
        self.assertEqual(self.s.dashboard_snapshot(self.p,"root",False,self.t)["series"][-2]["cpu_pct"],20)
        self.assertEqual(self.s.dashboard_snapshot(self.p,"root",True,self.t)["series"][-2]["cpu_pct"],50)
        with patch.object(self.s,"rights",side_effect=lambda p,z,*a,**kw:{"view"} if z==self.z else set()):
            snap=self.s.dashboard_snapshot(self.reader,at=self.t)
            self.assertEqual(snap["devices"],1);self.assertEqual(snap["series"][-2]["cpu_pct"],80)
            with self.assertRaises(Denied):self.s.dashboard_snapshot(self.reader,"root",True,self.t)
        self.s.db.execute("UPDATE agents SET zone_id='root' WHERE id='b'")
        self.assertEqual(self.s.dashboard_snapshot(self.p,"root",True,self.t)["series"][-2]["cpu_pct"],20)
        self.assertEqual(len(snap["series"]),30)
    def test_hourly_history_filter_and_scope(self):
        for aid,z,cpu,when in (("a","root",20,self.t-3600),("a","root",99,self.t-3600),("a","root",40,self.t-3540),("b",self.z,80,self.t-3600)):
            self.s.behavior_observe(aid,z,{"cpu_pct":cpu,"memory_pct":40,"disk_pct":50,"process_count":10},[],"pq-hybrid",at=when)
        snap=self.s.dashboard_snapshot(self.p,at=self.t,period="24h")
        self.assertEqual(len(snap["series"]),24)
        self.assertEqual(sum(r["samples"] for r in snap["series"]),3)
        self.assertAlmostEqual(sum(r["cpu_pct"]*r["samples"] for r in snap["series"] if r["samples"])/3,140/3,places=1)
        self.assertEqual(sum(r["samples"] for r in self.s.dashboard_snapshot(self.p,at=self.t,period="7d",agent="a")["series"]),2)
        self.assertEqual(len(self.s.dashboard_snapshot(self.p,at=self.t,period="30d")["series"]),30)
        with patch.object(self.s,"rights",side_effect=lambda p,z,*a,**kw:{"view"} if z==self.z else set()):
            snapshot=self.s.dashboard_snapshot(self.reader,at=self.t,period="24h")
            self.assertEqual([x["id"] for x in snapshot["device_options"]],["b"])
            self.assertEqual([x["id"] for x in snapshot["sites"]],[self.z])
            with self.assertRaises(Denied):self.s.dashboard_snapshot(self.reader,at=self.t,period="24h",agent="a")
        self.s.db.execute("UPDATE agents SET zone_id='root' WHERE id='b'")
        self.assertEqual(sum(r["samples"] for r in self.s.dashboard_snapshot(self.p,at=self.t,period="24h")["series"]),2)
if __name__=="__main__":unittest.main()
