"""Integration tests for regional settings, network staging and certificate continuity."""
import unittest,tempfile,pathlib,threading,secrets,json,urllib.request,urllib.error,ssl,hashlib,importlib.util,subprocess
from http.server import ThreadingHTTPServer
from controller import Store,Handler
from settings import DEFAULT_REGION,active_network,endpoint_origin,network_config,region_config
from pq_provision import make

class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=".")
        self.db=pathlib.Path(self.temp.name)/"test.db"
        self.admin=secrets.token_urlsafe(48)
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.server.admin=self.admin;self.server.store=Store(self.db,{})
        self.server.web=pathlib.Path("../dist").resolve()
        self.network=network_config({"hostname":"xdr.old.example","bind":"127.0.0.1","public_dashboard_port":9443,"public_agent_port":9444})
        self.server.network=self.network
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
        self.url=f"http://127.0.0.1:{self.server.server_port}"
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.server.store.db.close();self.temp.cleanup()
    def request(self,path,body=None,session=None,admin=False,expect=200,csrf=True):
        h={"Content-Type":"application/json","X-Vigilyn-Request":"1","Origin":self.url}
        if admin:h["Authorization"]="Bearer "+self.admin
        if session:
            h["Cookie"]=session["cookie"]
            if csrf:h["X-Vigilyn-CSRF"]=session["csrf"]
        r=urllib.request.Request(self.url+path,data=None if body is None else json.dumps(body).encode(),headers=h)
        try:
            with urllib.request.urlopen(r,timeout=10) as res:
                self.assertEqual(res.status,expect);result=json.loads(res.read())
                if result.get("session") and "csrf" in result["session"]:
                    result["session"]["cookie"]=(res.headers.get("Set-Cookie") or (session or {}).get("cookie","")).split(";")[0]
                return result
        except urllib.error.HTTPError as ex:self.assertEqual(ex.code,expect,ex.read())
    def test_owner_region_and_staged_network(self):
        self.assertEqual(self.request("/api/mode")["region"],DEFAULT_REGION)
        self.request("/api/admin/settings",expect=401)
        self.request("/api/admin/settings",admin=True,expect=401)
        pw=secrets.token_urlsafe(24)
        owner=self.request("/api/auth/setup",{"username":"test-owner","password":pw},admin=True)["session"]
        initial=self.request("/api/admin/settings",session=owner)
        self.assertEqual(initial["active_network"],self.network)
        self.assertIsNone(initial["desired_network"])
        r={**DEFAULT_REGION,"language":"tr","country":"TR","timezone":"Europe/Istanbul","date_style":"long","hour_cycle":"h12"}
        self.request("/api/admin/settings/region",r,session=owner,csrf=False,expect=403)
        self.request("/api/admin/settings/region",{**r,"timezone":"../../etc/passwd"},session=owner,expect=400)
        self.assertEqual(self.request("/api/admin/settings/region",r,session=owner),r)
        self.assertEqual(self.request("/api/mode")["region"],r)
        self.assertEqual(self.request("/api/auth/session",session=owner)["region"],r)
        self.assertEqual(self.request("/api/admin/state",session=owner)["region"],r)
        self.request("/api/admin/settings/region",DEFAULT_REGION,admin=True,expect=403)
        created=self.request("/api/admin/user/create",{"zone_id":"root","name":"Reader","username":"reader","perms":["view"],"inherit":False},session=owner)
        temp=self.request("/api/auth/login",{"username":"reader","password":created["temporary_password"]})["session"]
        self.request("/api/admin/settings",session=temp,expect=403)
        reader=self.request("/api/auth/password",{"current_password":created["temporary_password"],"new_password":secrets.token_urlsafe(25)},session=temp)["session"]
        self.request("/api/admin/settings",session=reader,expect=403)
        self.request("/api/admin/settings/region",DEFAULT_REGION,session=reader,expect=403)
        proposed={**self.network,"hostname":"xdr.new.example","bind":"192.168.10.5","public_dashboard_port":10443,"public_agent_port":10444}
        self.request("/api/admin/settings/network",{**proposed,"password":pw},session=reader,expect=403)
        self.request("/api/admin/settings/network",{**proposed,"password":"wrong"},session=owner,expect=403)
        self.request("/api/admin/settings/network",{**proposed,"hostname":"a;bad","password":pw},session=owner,expect=400)
        self.request("/api/admin/settings/network",{**proposed,"public_agent_port":10443,"password":pw},session=owner,expect=400)
        pending=self.request("/api/admin/settings/network",{**proposed,"password":pw},session=owner)
        self.assertEqual(pending["desired_network"],proposed);self.assertEqual(pending["active_network"],self.network)
        self.assertEqual(self.request("/api/admin/settings",session=owner)["desired_network"],proposed)
        # Simulate the separately authorized local reconfiguration having succeeded.
        self.server.network=proposed
        self.assertIsNone(self.request("/api/admin/settings",session=owner)["desired_network"])
        with self.server.store.lock:
            self.assertEqual(self.server.store.region(),r)
            self.assertTrue(self.server.store.db.execute("SELECT 1 FROM audit WHERE action='server_network_requested'").fetchone())

class CertificateSettingsTests(unittest.TestCase):
    @unittest.skipUnless(ssl.OPENSSL_VERSION_INFO[:2]>=(3,5),"OpenSSL 3.5+ required")
    def test_proxy_ports_and_ca_continuity(self):
        spec=importlib.util.spec_from_file_location("reconfigure",pathlib.Path("../deploy/reconfigure.py").resolve())
        cfg=importlib.util.module_from_spec(spec);spec.loader.exec_module(cfg)
        with tempfile.TemporaryDirectory(dir=".") as t:
            p=make(pathlib.Path(t)/"pki","old.example",8443,8444,9443,9444)
            m=json.loads((p/"manifest.json").read_text())
            self.assertEqual(m["agent_origin"],"https://old.example:9444")
            self.assertEqual(m["dashboard_port"],8443)
            ca={n:hashlib.sha256((p/(n+"-ca.pem")).read_bytes()).digest() for n in ("agent","dashboard")}
            new,bind=cfg.plan(m,"127.0.0.1","new.example","192.168.1.20",10443,10444)
            self.assertEqual(new["certificate_hosts"],["new.example","old.example"]);self.assertEqual(bind,"192.168.1.20")
            self.assertEqual(new["agent_origin"],"https://new.example:10444");self.assertEqual(new["agent_port"],8444)
            cfg.renew(p,new["certificate_hosts"])
            for n in ca:
                self.assertEqual(hashlib.sha256((p/(n+"-ca.pem")).read_bytes()).digest(),ca[n])
                for name in new["certificate_hosts"]:
                    subprocess.run(["openssl","verify","-CAfile",str(p/(n+"-ca.pem")),"-verify_hostname",name,str(p/(n+"-server.pem"))],check=True,capture_output=True)
            self.assertEqual(active_network(new,bind)["public_agent_port"],10444)
            self.assertEqual(endpoint_origin("new.example",443),"https://new.example")
            with self.assertRaises(ValueError):cfg.plan(m,"127.0.0.1","bad;name",None,None,None)

if __name__=="__main__":unittest.main()
