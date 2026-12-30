"""Loopback integration: actual ML-DSA/hybrid TLS endpoint, no real devices."""
import json, os, pathlib, secrets, socket, ssl, subprocess, sys, tempfile, time, unittest, urllib.request, urllib.error
from pq_provision import make
from controller import Store
class PQTests(unittest.TestCase):
    @unittest.skipUnless(ssl.OPENSSL_VERSION_INFO[:2]>=(3,5),"OpenSSL 3.5+ required")
    def test_strict_separate_endpoint(self):
        def port():
            with socket.socket() as s:
                s.bind(("127.0.0.1",0));return s.getsockname()[1]
        with tempfile.TemporaryDirectory(dir=".") as t:
            d=pathlib.Path(t).resolve();dp,ap=port(),port()
            while ap==dp:ap=port()
            ca=make(d/"pq","localhost",dp,ap)
            admin=secrets.token_urlsafe(48);cfg=d/"controller.json";cfg.write_text(json.dumps({"admin_token":admin,"agents":{}}))
            # Only this temporary loopback fixture authorizes process counts.
            seed=Store(d/"test.db",{})
            with seed.db:
                seed.db.execute("INSERT INTO sensor_policies(zone_id,features,revision) VALUES(?,?,?)",("root",'["processes"]',"fixture"))
                password="Test-only-collector-password-123!"
                session,_=seed.setup_owner("pq-collector-lab",password)
                source=seed.integration_create(seed.session_principal(session),{"zone_id":"root","label":"Firewall lab","kind":"syslog","password":password},"local")
            seed.db.close()
            env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1")
            with subprocess.Popen([sys.executable,"controller.py","--config",str(cfg),"--db",str(d/"test.db"),"--pq-dir",str(ca),"--dev-http","--web","../dist"],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as proc:
                try:
                    url=f"http://127.0.0.1:{dp}"
                    def request(path,body=None,token=admin,expect=200):
                        r=urllib.request.Request(url+path,data=None if body is None else json.dumps(body).encode(),headers={"Content-Type":"application/json","Authorization":"Bearer "+token})
                        try:
                            with urllib.request.urlopen(r,timeout=2) as res:return json.loads(res.read())
                        except urllib.error.HTTPError as ex:self.assertEqual(ex.code,expect);return None
                    for _ in range(60):
                        try:mode=request("/api/mode");break
                        except OSError:
                            if proc.poll() is not None:self.fail("PQ server startup failed")
                            time.sleep(.15)
                    else:self.fail("PQ server not ready")
                    self.assertTrue(mode["agent_setup"]["pq_required"])
                    self.assertEqual(mode["agent_setup"]["origin"],f"https://localhost:{ap}")
                    token=request("/api/admin/enrollment",{"zone_id":"root","label":"test","platform":"Linux","ttl":15})["token"]
                    request("/api/agent/enroll",{"platform":"Linux","hostname":"test"},token,403)
                    request("/api/admin/enrollment",{"zone_id":"root","label":"test","platform":"Android","ttl":15},expect=400)
                    child=r"""
import json,ssl,sys,urllib.request,urllib.error,pathlib,tempfile
from agent import Agent
origin,ca,token=sys.argv[1:]
context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.load_verify_locations(cafile=ca);context.minimum_version=ssl.TLSVersion.TLSv1_3
def req(p,b=None,token=token,aid=""):
    r=urllib.request.Request(origin+p,data=None if b is None else json.dumps(b).encode(),headers={"Content-Type":"application/json","Authorization":"Bearer "+token,"X-Agent-ID":aid})
    with urllib.request.urlopen(r,context=context,timeout=4) as res:return json.loads(res.read())
a=req("/api/agent/enroll",{"platform":"Linux","hostname":"test"})
req("/api/agent/poll",{"platform":"Linux","diagnostics":{"cpu_pct":20,"service_mode":True}},a["token"],a["agent_id"])
with tempfile.TemporaryDirectory(dir=".") as name:
    cfg={"controller":origin,"ca_pem":pathlib.Path(ca).read_text(),"pq_required":True,"agent_id":a["agent_id"],"token":a["token"],"sensor_profile":{"processes":True}}
    spool=pathlib.Path(name)/"gateway.jsonl"
    spool.write_text(json.dumps({"schema":"vigilyn.ai.observation.v1","operation":"tool_call","decision":"deny","policy":"tool_permission","destination":"external","bytes":12345,"count":1})+"\n")
    cfg["event_file"]=str(spool)
    agent=Agent(cfg,pathlib.Path(name)/"agent.json")
    try:
        agent.poll() # receive signed policy over real PQ connection
        assert agent.sensors.policy["lease"]["features"]==["processes"]
        agent.poll() # schedule background sample
        agent.sensors.future.result(timeout=15)
        agent.poll() # send actual worker output over real PQ connection
    finally:agent.stop_background()
try:req("/api/mode")
except urllib.error.HTTPError as e:assert e.code==404
else:raise AssertionError("Dashboard exposed at agent listener")
context.set_ecdh_curve("X25519")
try:req("/api/mode")
except urllib.error.URLError as e:assert isinstance(e.reason,ssl.SSLError)
else:raise AssertionError("Classical TLS accepted")
"""
                    subprocess.run([sys.executable,"-c",child,mode["agent_setup"]["origin"],str(ca/"agent-ca.pem"),token],env=dict(env,OPENSSL_CONF=str(pathlib.Path("pq-openssl.cnf").resolve())),check=True,timeout=35)
                    profile=d/"collector.json";profile.write_text(json.dumps({**source,"origin":mode["agent_setup"]["origin"],"ca_pem":mode["agent_setup"]["ca_pem"]}));profile.chmod(0o600)
                    batch=d/"batch.json";batch.write_text(json.dumps({"batch_id":"b"*32,"records":[{"facility":1,"severity":2,"count":3}]}))
                    request("/api/collector/ingest",json.loads(batch.read_text()),source["token"],403)
                    result=subprocess.run([sys.executable,"collector.py","send","--profile",str(profile),"--batch",str(batch)],env=dict(env,OPENSSL_CONF=str(pathlib.Path("pq-openssl.cnf").resolve())),check=True,capture_output=True,text=True,timeout=20)
                    self.assertEqual(json.loads(result.stdout)["findings"],1)
                    state=request("/api/admin/state");self.assertEqual(state["agents"][0]["diagnostics"]["transport"],"pq-hybrid")
                    import sqlite3
                    with sqlite3.connect(d/"test.db") as db:
                        result=json.loads(db.execute("SELECT results FROM sensor_reports").fetchone()[0])
                        self.assertEqual(result["processes"]["status"],"warming_up")
                        self.assertGreater(result["processes"]["visible"],0)
                        finding=json.loads(db.execute("SELECT data FROM detection_findings WHERE rule_id='VIG-AI-02'").fetchone()[0])
                        self.assertEqual(finding["gateway_decision"],"deny")
                        self.assertEqual(json.loads(db.execute("SELECT data FROM integration_findings").fetchone()[0])["code"],"syslog_critical")
                        self.assertEqual(db.execute("SELECT count(*) FROM commands").fetchone()[0],0)
                finally:proc.terminate();proc.wait(timeout=10)
if __name__=="__main__":unittest.main()
