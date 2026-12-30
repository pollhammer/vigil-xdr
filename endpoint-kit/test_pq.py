"""Loopback integration: actual ML-DSA/hybrid TLS endpoint, no real devices."""
import json, os, pathlib, secrets, socket, ssl, subprocess, sys, tempfile, time, unittest, urllib.request, urllib.error
from pq_provision import make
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
import json,ssl,sys,urllib.request,urllib.error
origin,ca,token=sys.argv[1:]
context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.load_verify_locations(cafile=ca);context.minimum_version=ssl.TLSVersion.TLSv1_3
def req(p,b=None,token=token,aid=""):
    r=urllib.request.Request(origin+p,data=None if b is None else json.dumps(b).encode(),headers={"Content-Type":"application/json","Authorization":"Bearer "+token,"X-Agent-ID":aid})
    with urllib.request.urlopen(r,context=context,timeout=4) as res:return json.loads(res.read())
a=req("/api/agent/enroll",{"platform":"Linux","hostname":"test"})
req("/api/agent/poll",{"platform":"Linux","diagnostics":{"cpu_pct":20,"service_mode":True}},a["token"],a["agent_id"])
try:req("/api/mode")
except urllib.error.HTTPError as e:assert e.code==404
else:raise AssertionError("Dashboard exposed at agent listener")
context.set_ecdh_curve("X25519")
try:req("/api/mode")
except urllib.error.URLError as e:assert isinstance(e.reason,ssl.SSLError)
else:raise AssertionError("Classical TLS accepted")
"""
                    subprocess.run([sys.executable,"-c",child,mode["agent_setup"]["origin"],str(ca/"agent-ca.pem"),token],env=dict(env,OPENSSL_CONF=str(ca/"pq-openssl.cnf")),check=True,timeout=20)
                    state=request("/api/admin/state");self.assertEqual(state["agents"][0]["diagnostics"]["transport"],"pq-hybrid")
                finally:proc.terminate();proc.wait(timeout=10)
if __name__=="__main__":unittest.main()
