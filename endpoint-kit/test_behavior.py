"""Deterministic, synthetic telemetry tests. No real malware or endpoint operations."""
import json,pathlib,tempfile,time,unittest
from unittest.mock import patch
from controller import Store
from behavior import fit,score
from access import Denied,OWNER

class BehaviorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=".")
        self.store=Store(pathlib.Path(self.tmp.name)/"db",{"a":{"label":"A","platform":"Linux","token":"a"*48},"b":{"label":"B","platform":"Linux","token":"b"*48}})
        self.owner={"id":"owner","name":"Admin","owner":True,"csrf":"session"}
        self.t=1800000000
    def tearDown(self):
        self.store.db.close();self.tmp.cleanup()
    def feed(self,t,aid="a",cpu=10,transport="pq-hybrid",events=(),signal=False):
        zone=self.store.agent_zone(aid)
        self.store.behavior_observe(aid,zone,{"cpu_pct":cpu,"memory_pct":30,"disk_pct":45,"process_count":100,"integrity":"mismatch" if signal else "match"},list(events),transport,at=t)
    def test_reference_scoring_no_self_training_no_response(self):
        s=self.store
        with s.lock,s.db,patch.object(s,"wipe_stepup"):
            for i in range(12):
                self.feed(self.t+i*60,cpu=10+i%3)
                self.feed(self.t+i*60,aid="b",cpu=70)
                self.feed(self.t+i*60,transport="tls",cpu=99)
            self.feed(self.t+12*60,cpu=100,signal=True)
            self.feed(self.t+13*60,cpu=11)
            body={"agent":"a","source":"endpoint","minutes":30,"reviewed":True,"password":"x"}
            with self.assertRaises(Denied):s.behavior_train(OWNER,body,"local",self.t+14*60)
            with self.assertRaises(ValueError):s.behavior_train(self.owner,dict(body,reviewed=False),"local",self.t+14*60)
            self.assertEqual(s.behavior_train(self.owner,body,"local",self.t+14*60)["samples"],13)
            for i in range(15,18):self.feed(self.t+i*60,cpu=98)
            s.behavior_finalize("a","root",self.t+18*60)
            detail=s.behavior_detail(self.owner,"a",self.t+18*60)["sources"]["endpoint"]
            recent=[r for r in detail["history"] if r["score"] is not None]
            self.assertEqual(len(recent),3)
            self.assertTrue(all(r["score"]>=60 and r["reasons"][0]["feature"]=="cpu_pct" for r in recent))
            self.assertEqual(s.db.execute("SELECT count(*) FROM behavior_models").fetchone()[0],1)
            self.assertEqual(s.db.execute("SELECT count(*) FROM events").fetchone()[0],1)
            self.assertEqual(s.db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
            self.assertIsNone(s.behavior_detail(self.owner,"b",self.t+18*60)["sources"]["endpoint"]["model"])
    def test_AI_batch_signals_and_scope(self):
        s=self.store
        with s.lock,s.db,patch.object(s,"wipe_stepup"):
            z=s.zone_create(OWNER,"root","Branch")["zone_id"]
            s.db.execute("UPDATE agents SET zone_id=? WHERE id='b'",(z,))
            seen={"source":"ai","indicators":[],"bytes":100,"count":3}
            for i in range(12):self.feed(self.t+i*60,events=[seen])
            self.feed(self.t+12*60,events=[dict(seen,indicators=["unauthorized_tool"],count=1000)])
            self.feed(self.t+12*60,events=[seen])
            s.behavior_finalize("a","root",self.t+13*60)
            data=s.behavior_detail(self.owner,"a",self.t+13*60)["sources"]["ai"]["history"]
            self.assertEqual(data[-1]["metrics"]["events"],2)
            self.assertEqual(data[-1]["signals"],["unauthorized_tool"])
            self.assertEqual(s.behavior_train(self.owner,{"agent":"a","source":"ai","minutes":30,"reviewed":True,"password":"x"},"local",self.t+13*60)["samples"],12)
            self.feed(self.t+14*60,events=[dict(seen,bytes=10000000,count=3000)])
            s.behavior_finalize("a","root",self.t+15*60)
            self.assertGreaterEqual(s.behavior_detail(self.owner,"a",self.t+15*60)["sources"]["ai"]["history"][-1]["score"],60)
            viewer={"id":"v","owner":False,"csrf":"v"}
            with patch.object(s,"rights",side_effect=lambda p,zone,*args,**kw:{"view"} if zone==z else set()):
                self.assertEqual([x["id"] for x in s.behavior_snapshot(viewer,self.t+15*60)["devices"]],["b"])
                with self.assertRaises(Denied):s.behavior_detail(viewer,"a",self.t+15*60)
                with self.assertRaises(Denied):s.behavior_train(viewer,{"agent":"b","source":"ai","minutes":30,"reviewed":True,"password":"x"},"local",self.t+15*60)
    def test_model_math(self):
        m=fit("endpoint",[{"cpu_pct":10,"memory_pct":30,"disk_pct":40,"process_count":100}]*12)
        self.assertEqual(score("endpoint",{"cpu_pct":11,"memory_pct":30,"disk_pct":40,"process_count":101},m)[0],0)
        self.assertEqual(score("endpoint",{"cpu_pct":100,"memory_pct":30,"disk_pct":40,"process_count":100},m)[0],100)
        with self.assertRaises(ValueError):fit("endpoint",[])
if __name__=="__main__":unittest.main()
