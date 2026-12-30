"""Loopback integration tests; no connection to real external hosts."""
import http.cookiejar
import json
import os
import pathlib
import secrets
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from connection_diagnostics import ConnectionDiagnostics, agent_summary, result, probe
from controller import Store
from pq_provision import make


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with socket.create_connection(("127.0.0.1", self.server.target), timeout=3) as upstream:
                sockets=[self.request,upstream]
                while True:
                    readable,_,_=select.select(sockets,[],[],4)
                    if not readable:return
                    for src in readable:
                        data=src.recv(65536)
                        if not data:return
                        (upstream if src is self.request else self.request).sendall(data)
        except OSError:
            return

class RelayServer(socketserver.ThreadingTCPServer):
    daemon_threads=True
    allow_reuse_address=True

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

class DiagnosticUnitTests(unittest.TestCase):
    def test_single_worker_and_dns_failure(self):
        with tempfile.TemporaryDirectory(dir=".") as d:
            p=pathlib.Path(d)
            from pq_tls import PQ_CONFIG
            (p/"pq-openssl.cnf").write_text(PQ_CONFIG)
            runner=ConnectionDiagnostics(
                {"hostname":"not-used.example","bind":"0.0.0.0","public_dashboard_port":9443,"public_agent_port":9444},
                {"dashboard_port":8443,"agent_port":8444},p)
            calls=[]
            def probe(key,host,ip,port,*args):
                calls.append((key,host,ip,port))
                return result(key,"pass","ok")
            with patch("connection_diagnostics.probe",side_effect=probe),patch("connection_diagnostics.resolve_name",side_effect=OSError),patch("connection_diagnostics.certificate_lifetime",side_effect=lambda key,path:result(key,"pass","certificate_valid")):
                self.assertTrue(runner.start({"registered":0,"online":0,"pq_recent":0}))
                self.assertFalse(runner.start({"registered":9,"online":9,"pq_recent":9}))
                for _ in range(50):
                    if runner.snapshot()["state"]!="running":break
                    time.sleep(.05)
                snap=runner.snapshot()
                self.assertEqual(snap["state"],"complete")
                self.assertEqual(snap["agents"]["registered"],0)
                self.assertGreater(snap["retry_after"],0)
                self.assertEqual([x["status"] for x in snap["checks"]],["pass","pass","pass","pass","pass","pass","pass","fail","skip","skip"])
                self.assertEqual([x[2] for x in calls],["127.0.0.1","127.0.0.1"])
                self.assertEqual(len(calls),2,"No proxy connections after DNS failure")
                snap["checks"].clear()
                self.assertTrue(runner.snapshot()["checks"])

    def test_recent_agent_summary(self):
        with tempfile.TemporaryDirectory(dir=".") as d:
            reg={k:{"token":secrets.token_urlsafe(32),"platform":"Linux"} for k in ("recent","stale","offline")}
            store=Store(pathlib.Path(d)/"db",reg)
            now=int(time.time())
            with store.lock,store.db:
                store.db.execute("UPDATE agents SET last_seen=? WHERE id IN ('recent','stale')",(now,))
                for name,age in (("recent",0),("stale",200),("offline",0)):
                    store.db.execute("INSERT INTO agent_diagnostics(agent,data) VALUES(?,?)",(name,json.dumps({"transport":"pq-hybrid","sampled_at":now-age})))
                self.assertEqual(agent_summary(store),{"registered":3,"online":2,"pq_recent":1})
            store.db.close()


class DiagnosticIntegration(unittest.TestCase):
    @unittest.skipUnless(ssl.OPENSSL_VERSION_INFO[:2]>=(3,5),"OpenSSL 3.5+ required")
    def test_real_tls_and_passthrough_with_auth(self):
        with tempfile.TemporaryDirectory(dir=".") as d:
            root=pathlib.Path(d).resolve()
            dp,ap=free_port(),free_port()
            while ap==dp:ap=free_port()
            relays=[]
            try:
                for target in (dp,ap):
                    relay=RelayServer(("127.0.0.1",0),Relay)
                    relay.target=target
                    relays.append(relay)
                    threading.Thread(target=relay.serve_forever,daemon=True).start()
                pd,pa=[r.server_address[1] for r in relays]
                # Literal IP makes all DNS results deterministic on loopback.
                pki=make(root/"pki","127.0.0.1",dp,ap,pd,pa)
                admin=secrets.token_urlsafe(48)
                cfg=root/"controller.json";cfg.write_text(json.dumps({"admin_token":admin,"agents":{}}))
                env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1")
                with subprocess.Popen([sys.executable,"controller.py","--config",str(cfg),"--db",str(root/"db"),"--pq-dir",str(pki),"--web","../dist"],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as proc:
                    try:
                        base=f"https://127.0.0.1:{pd}"
                        ctx=ssl.create_default_context(cafile=str(pki/"dashboard-ca.pem"))
                        # HTTP session cookies are Secure and tested over real TLS.
                        jar=http.cookiejar.CookieJar()
                        opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar),urllib.request.HTTPSHandler(context=ctx),urllib.request.ProxyHandler({}))
                        def req(path,body=None,token=None,csrf=None,expected=200,client=None):
                            headers={"Content-Type":"application/json","X-Vigilyn-Request":"1","Origin":base}
                            if token:headers["Authorization"]="Bearer "+token
                            if csrf:headers["X-Vigilyn-CSRF"]=csrf
                            r=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
                            try:
                                with (client or opener).open(r,timeout=4) as res:
                                    self.assertEqual(res.status,expected)
                                    return json.loads(res.read())
                            except urllib.error.HTTPError as ex:self.assertEqual(ex.code,expected,ex.read())
                        for _ in range(60):
                            try:
                                if req("/api/mode")["live"]:break
                            except OSError:
                                if proc.poll() is not None:self.fail("Controller startup failed")
                                time.sleep(.15)
                        else:self.fail("Controller unavailable")
                        path="/api/admin/settings/diagnostics"
                        req(path,expected=401);req(path,{},token=admin,expected=401)
                        owner=req("/api/auth/setup",{"username":"diag-owner","password":secrets.token_urlsafe(24)},token=admin)["session"]
                        csrf=owner["csrf"]
                        health="/api/admin/settings/health"
                        self.assertTrue(req(health)["enabled"])
                        req(health,{"enabled":False,"interval_seconds":300},expected=403)
                        # Disable scheduler during manual diagnostics test.
                        self.assertFalse(req(health,{"enabled":False,"interval_seconds":300},csrf=csrf)["enabled"])

                        self.assertEqual(req(path)["state"],"idle")
                        req(path,{},expected=403)
                        req(path,{"host":"arbitrary.example","port":9999},csrf=csrf,expected=400)
                        self.assertEqual(req(path)["state"],"idle")
                        reader=req("/api/admin/user/create",{"zone_id":"root","name":"Reader","username":"reader","perms":["view"],"inherit":False},csrf=csrf)
                        other=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),urllib.request.HTTPSHandler(context=ctx),urllib.request.ProxyHandler({}))
                        r=req("/api/auth/login",{"username":"reader","password":reader["temporary_password"]},client=other)["session"]
                        req(path,client=other,expected=403)
                        r=req("/api/auth/password",{"current_password":reader["temporary_password"],"new_password":secrets.token_urlsafe(24)},csrf=r["csrf"],client=other)["session"]
                        req(path,client=other,expected=403);req(path,{},csrf=r["csrf"],client=other,expected=403)
                        req(health,client=other,expected=403);req(health,{"enabled":True,"interval_seconds":300},csrf=r["csrf"],client=other,expected=403)
                        start=req(path,{},csrf=csrf)
                        self.assertIn(start["state"],("running","complete"))
                        repeated=req(path,{},csrf=csrf);self.assertEqual(start["started_at"],repeated["started_at"])
                        for _ in range(100):
                            end=req(path)
                            if end["state"]!="running":break
                            time.sleep(.2)
                        self.assertEqual(end["state"],"complete",end)
                        checks={c["key"]:c for c in end["checks"]}
                        self.assertEqual(set(checks),{"policy","cert_dashboard_server","cert_dashboard_ca","cert_agent_server","cert_agent_ca","local_dashboard","local_agent","dns","proxy_dashboard","proxy_agent"})
                        self.assertTrue(all(c["status"]=="pass" for c in checks.values()),end)
                        self.assertEqual(checks["proxy_dashboard"]["port"],pd)
                        self.assertEqual(checks["proxy_agent"]["port"],pa)
                        self.assertTrue(checks["proxy_agent"]["certificate_match"])
                        self.assertEqual(checks["proxy_agent"]["classical_only"],"rejected")
                        self.assertEqual(checks["local_agent"]["group_policy"],"X25519MLKEM768")
                        self.assertGreater(checks["proxy_agent"]["days_left"],30)
                        self.assertEqual(end["scope"],"server")
                        self.assertEqual(end["agents"],{"registered":0,"online":0,"pq_recent":0})
                        for _ in range(20):
                            h=req(health)
                            if h["last_finished"]:break
                            time.sleep(.1)
                        self.assertEqual(h["last_state"],"complete")
                        self.assertEqual(h["active"],0)
                        self.assertEqual(req("/api/admin/state")["health_badge"]["active"],0)

                        # Swapped NPM targets must not be reported as a good connection.
                        swapped=probe("proxy_agent","127.0.0.1","127.0.0.1",pd,"agent",pki)
                        self.assertEqual(swapped["status"],"fail")
                        self.assertIn(swapped["code"],("certificate_invalid","tls_failed","certificate_changed"))

                        self.assertNotIn(admin,json.dumps(end));self.assertNotIn("PRIVATE KEY",json.dumps(end))
                    finally:
                        proc.terminate();proc.wait(timeout=10)
            finally:
                for relay in relays:relay.shutdown();relay.server_close()

if __name__=="__main__":unittest.main()
