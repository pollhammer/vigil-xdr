"""UTC boundary, inheritance and permission tests."""
import pathlib,tempfile,unittest
from datetime import datetime,timezone
from unittest.mock import patch
from access import OWNER,Denied
from controller import Store
from update_schedule import normalize_window,window_deadline,earliest_allowed
def epoch(t):return int(datetime.fromisoformat(t).replace(tzinfo=timezone.utc).timestamp())
def window(days,start,duration):return normalize_window({"enabled":True,"weekdays":days,"start":start,"duration":duration})
class ScheduleTests(unittest.TestCase):
    def test_utc_intersection_boundaries(self):
        a=window([0],"10:00",120);b=window([0],"11:00",30)
        t=epoch("2026-12-28T10:00:00");expiry=t+86400
        self.assertEqual(earliest_allowed([a,b],t,expiry),t+3600)
        self.assertEqual(window_deadline([a,b],t+3600,expiry),t+5400)
        self.assertIsNone(window_deadline([a,b],t+5400-179,expiry))
        self.assertIsNone(window_deadline([a,b],t+5400,expiry))
        self.assertIsNone(earliest_allowed([a,window([1],"10:00",30)],t,expiry))
        for bad in [{"enabled":True,"weekdays":[True],"start":"00:00","duration":30},{"enabled":True,"weekdays":[0],"start":"23:30","duration":60}]:
            with self.assertRaises(ValueError):normalize_window(bad)
    def test_delegation_inheritance_no_hidden_name(self):
        with tempfile.TemporaryDirectory(dir=".") as d:
            s=Store(pathlib.Path(d)/"db",{})
            p={"id":"owner","owner":True,"csrf":"x"}
            try:
                with s.lock,s.db,patch.object(s,"wipe_stepup"):
                    z=s.zone_create(OWNER,"root","Child")["zone_id"]
                    body={"zone_id":"root","enabled":True,"weekdays":[0],"start":"10:00","duration":120,"password":"x"}
                    s.set_update_window(p,body,"local")
                    s.set_update_window(p,dict(body,zone_id=z,start="11:00",duration=30),"local")
                    self.assertEqual(len(s.current_windows(z)),2)
                    viewer={"id":"viewer","owner":False,"csrf":"v"}
                    with patch.object(s,"rights",side_effect=lambda p,zone,*args,**kw:{"view","manage","update"} if zone==z and not kw.get("inherited") else set()):
                        with self.assertRaises(Denied):s.set_update_window(viewer,dict(body,zone_id=z,enabled=False),"local")
                        out=s.schedule_snapshot(viewer,{x["id"]:x for x in s.zone_tree(viewer)})
                        self.assertEqual(len(out),1);self.assertEqual(out[0]["zone_id"],z);self.assertEqual(out[0]["restrictions"],2);self.assertFalse(out[0]["can_edit"])
                    s.set_update_window(p,dict(body,zone_id=z,enabled=False),"local")
                    self.assertEqual(len(s.current_windows(z)),1)
            finally:s.db.close()
if __name__=="__main__":unittest.main()
