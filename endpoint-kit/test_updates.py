"""Real ML-DSA signatures and bounded lab rollout/switch tests (no real service changes)."""
import importlib.util,json,os,pathlib,shutil,ssl,subprocess,tempfile,time,unittest
from unittest.mock import patch
from agent_update import FILES,build_bundle,sign_bundle,verify_bundle,release_id,canonical,version_tuple,check_candidate
from controller import Store
from access import Denied,OWNER
SRC=pathlib.Path(__file__).resolve().parent
def load_helper():
    spec=importlib.util.spec_from_file_location("agent_updater",SRC.parent/"deploy/agent-updater.py")
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
class FakeService:
    def __init__(self,ready):self.ready=ready;self.restarts=0
    def active(self):return True
    def restart(self):self.restarts+=1
    def wait(self,*args):return self.ready
@unittest.skipUnless(ssl.OPENSSL_VERSION_INFO[:2]>=(3,5),"OpenSSL 3.5 required")
class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=".");self.d=pathlib.Path(self.temp.name).resolve()
        self.key=self.d/"test.key";self.pub=self.d/"test.pub"
        subprocess.run(["openssl","genpkey","-algorithm","ML-DSA-65","-out",str(self.key)],check=True,capture_output=True)
        subprocess.run(["openssl","pkey","-in",str(self.key),"-pubout","-out",str(self.pub)],check=True,capture_output=True)
        self.new=self.d/"new";self.new.mkdir()
        for n in FILES:shutil.copyfile(SRC/n,self.new/n)
        (self.new/"monitor.py").write_text((self.new/"monitor.py").read_text().replace('VERSION="0.23.0"','VERSION="0.23.1"'))
        self.raw=build_bundle(self.new,"0.23.1","1"*40)
        self.signed=sign_bundle(self.raw,self.key)
        self.m,_,self.fp=verify_bundle(self.signed,self.pub)
    def tearDown(self):self.temp.cleanup()
    def test_candidate_exact_source_binding(self):
        self.assertEqual(check_candidate(self.raw,self.new,"0.23.1","1"*40)["commit"],"1"*40)
        for version,commit in (("9.0.0","1"*40),("0.23.1","2"*40)):
            with self.assertRaises(ValueError):check_candidate(self.raw,self.new,version,commit)
        with self.assertRaises(ValueError):check_candidate(self.signed,self.new,"0.23.1","1"*40)
        (self.new/"agent.py").write_text((self.new/"agent.py").read_text()+"\n# different reviewed source\n")
        with self.assertRaises(ValueError):check_candidate(self.raw,self.new,"0.23.1","1"*40)
    def test_signature_tamper_unsigned_and_wrong_key(self):
        with self.assertRaises((ValueError,TypeError)):verify_bundle(self.raw,self.pub)
        x=json.loads(self.signed);x["manifest"]["commit"]="2"*40
        with self.assertRaises(ValueError):verify_bundle(canonical(x),self.pub)
        x=json.loads(self.signed);x["files"]["../../bad"]="AAAA"
        with self.assertRaises(ValueError):verify_bundle(canonical(x),self.pub)
        other=self.d/"other.key";op=self.d/"other.pub"
        subprocess.run(["openssl","genpkey","-algorithm","ML-DSA-65","-out",str(other)],check=True,capture_output=True)
        subprocess.run(["openssl","pkey","-in",str(other),"-pubout","-out",str(op)],check=True,capture_output=True)
        with self.assertRaises(ValueError):verify_bundle(self.signed,op)
    def test_catalog_scoped_rollout_and_agent_report(self):
        store=Store(self.d/"db",{"a":{"label":"A","platform":"Linux","token":"a"*48},"b":{"label":"B","platform":"Linux","token":"b"*48}},self.pub)
        owner={"id":"owner","owner":True,"csrf":"session"}
        try:
            with store.lock,store.db,patch.object(store,"wipe_stepup"):
                with self.assertRaises(Denied):store.import_release(OWNER,{"bundle":self.signed.decode(),"password":"x"},"local")
                with self.assertRaises(ValueError):store.import_release(owner,{"bundle":self.raw.decode(),"password":"x"},"local")
                rid=store.import_release(owner,{"bundle":self.signed.decode(),"password":"x"},"local")["id"]
                store.db.execute("UPDATE agents SET isolation='normal',last_seen=?",(int(time.time()),))
                for aid in ("a","b"):
                    store.update_report(aid,{"version":"0.23.0","mode":"automatic"},"pq-hybrid","Linux")
                req={"release_id":rid,"agents":["a"],"password":"x"}
                with self.assertRaises(Denied):store.create_rollout(OWNER,req,"local")
                viewer={"id":"viewer","owner":False,"csrf":"session"}
                with self.assertRaises(Denied):store.create_rollout(viewer,req,"local")
                self.assertEqual(store.create_rollout(owner,req,"local")["queued"],1)
                offer=store.offer_update("a","pq-hybrid");self.assertIsNotNone(offer)
                self.assertIsNone(store.offer_update("b","pq-hybrid"));self.assertIsNone(store.offer_update("a","tls"))
                with self.assertRaises(Denied):store.download_update("b",{"assignment":offer["assignment"]},"pq-hybrid")
                self.assertEqual(store.download_update("a",{"assignment":offer["assignment"]},"pq-hybrid")["bundle"],self.signed.decode())
                with self.assertRaises(ValueError):store.cancel_rollout(owner,{"id":offer["assignment"]})
                store.update_report("a",{"version":"0.23.0","mode":"automatic","assignment":offer["assignment"],"status":"applied"},"pq-hybrid","Linux")
                self.assertEqual(store.update_snapshot(owner)["rollouts"][0]["status"],"downloaded")
                store.update_report("a",{"version":"0.23.1","mode":"automatic","assignment":offer["assignment"],"status":"applied"},"pq-hybrid","Linux")
                self.assertEqual(store.update_snapshot(owner)["rollouts"][0]["status"],"applied")
                with self.assertRaises(ValueError):store.create_rollout(owner,req,"local")
        finally:store.db.close()
    def test_scheduled_rollout_and_restrictive_window(self):
        store=Store(self.d/"schedule.db",{"a":{"label":"A","platform":"Linux","token":"a"*48}},self.pub)
        owner={"id":"owner","owner":True,"csrf":"session"}
        start=1800000000
        # The scheduled release may only be offered within its validity interval and all active windows.
        try:
            with store.lock,store.db,patch.object(store,"wipe_stepup"),patch("updates.time.time",return_value=start):
                rid=store.import_release(owner,{"bundle":self.signed.decode(),"password":"x"},"local")["id"]
                store.db.execute("UPDATE agents SET isolation='normal',last_seen=?",(start,))
                store.update_report("a",{"version":"0.23.0","mode":"automatic"},"pq-hybrid","Linux")
                plan=store.create_rollout(owner,{"release_id":rid,"agents":["a"],"password":"x","not_before":start+3600},"local")
                self.assertEqual(plan["not_before"],start+3600)
                self.assertIsNone(store.offer_update("a","pq-hybrid"))
            with store.lock,store.db,patch.object(store,"wipe_stepup"),patch("updates.time.time",return_value=start+3600):
                store.update_report("a",{"version":"0.23.0","mode":"automatic"},"pq-hybrid","Linux")
                self.assertIsNotNone(store.offer_update("a","pq-hybrid"))
                from datetime import datetime,timezone
                day=(datetime.fromtimestamp(start+3600,timezone.utc).weekday()+1)%7
                store.set_update_window(owner,{"zone_id":"root","enabled":True,"weekdays":[day],"start":"00:00","duration":30,"password":"x"},"local")
                self.assertIsNone(store.offer_update("a","pq-hybrid"))
                store.set_update_window(owner,{"zone_id":"root","enabled":False,"weekdays":[],"start":"00:00","duration":30,"password":"x"},"local")
                self.assertIsNotNone(store.offer_update("a","pq-hybrid"))
        finally:store.db.close()
    def test_atomic_apply_rollback_and_symlink_refusal(self):
        helper=load_helper()
        for good in (True,False):
            case=self.d/("yes" if good else "no");case.mkdir()
            app=case/"app";app.mkdir();(app/"releases").mkdir()
            base=case/"base";base.mkdir();policy=case/"policy";policy.mkdir();spool=case/"spool";spool.mkdir()
            for n in FILES:shutil.copyfile(SRC/n,base/n)
            (app/"current").symlink_to(base)
            shutil.copyfile(self.pub,policy/"public.pem")
            (policy/"policy.json").write_text('{"mode":"automatic"}')
            now=int(time.time())
            stage={"assignment":"a"*32,"release_id":release_id(self.m),"version":"0.23.1","expires":now+300,"authorized_until":now+70}
            (spool/"update-stage.json").write_bytes(canonical(stage))
            (spool/"update-bundle.json").write_bytes(self.signed)
            (spool/"update-heartbeat.json").write_bytes(canonical({"version":"0.23.0","at":now,"safe":True}))
            (spool/"manpoll-agent-state.json").write_text('{"isolation":"normal","pending":null}')
            service=FakeService(good);i=helper.Installer(app,base,policy,spool,os.getuid(),os.getgid(),service,admin_uid=os.getuid())
            self.assertEqual(i.apply(),"applied" if good else "rolled_back")
            self.assertEqual(service.restarts,1 if good else 2)
            self.assertEqual(json.loads((policy/"status.json").read_text())["status"],"applied" if good else "rolled_back")
            self.assertEqual((app/"current").resolve()==base,not good)
            self.assertFalse((policy/"pending.json").exists())
            if not good:self.assertEqual(i.apply(),"previous_failure")
            (spool/"update-bundle.json").unlink();(spool/"update-bundle.json").symlink_to(self.d/"test.key")
            with self.assertRaises(OSError):i.read("update-bundle.json",350000)
if __name__=="__main__":unittest.main()
