"""Loopback-only test server with synthetic measurements. No real endpoint or secret."""
import pathlib,sys,tempfile,time,subprocess,os,threading
from http.server import ThreadingHTTPServer
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"endpoint-kit"))
from controller import Store,Handler
def main():
    with tempfile.TemporaryDirectory(dir=".") as name:
        s=Store(pathlib.Path(name)/"db",{"lab":{"label":"Laborgerät","platform":"Linux","token":"a"*48}})
        server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        try:
            pw="Test-only-password-456!"
            with s.lock,s.db:
                token,_=s.setup_owner("vigilyn-lab",pw)
                p=s.session_principal(token)
                now=int(time.time())//60*60
                before=now-20*60
                def feed(t,cpu):
                    s.behavior_observe("lab","root",{"cpu_pct":cpu,"memory_pct":30,"disk_pct":45,"process_count":100},[],"pq-hybrid",at=t)
                for i in range(14):feed(before+i*60,10+i%3)
                trained=before+14*60
                s.behavior_train(p,{"agent":"lab","source":"endpoint","minutes":30,"reviewed":True,"password":pw},"local",at=trained)
                for t in (now-180,now-120,now-60):feed(t,95)
                s.behavior_finalize("lab","root",now)
                s.poll("lab",{"platform":"Linux","mode":"dry_run","isolation":"normal","events":[{"schema":"vigilyn.ai.observation.v1","operation":"tool_call","decision":"deny","policy":"tool_permission","destination":"external","bytes":12345,"count":1},{"source":"endpoint","action":"file_change_burst","count":42,"indicators":["mass_rename","unusual_extension"]}]},"pq-hybrid")
                s.sensor_set_policy(p,{"zone_id":"root","mode":"explicit","features":["processes"],"revision":"","password":pw},"local")
                lease=s.sensor_offer("lab",{"sensor_support":1},"pq-hybrid","Linux")
                s.poll("lab",{"platform":"Linux","sensor_support":1,"sensor_report":{**lease,"sample_id":"a"*32,"sampled":int(time.time()),"results":{"processes":{"status":"ok","visible":42,"new":2}}}},"pq-hybrid")
                source=s.integration_create(p,{"zone_id":"root","label":"Firewall Labor","kind":"syslog","password":pw},"local")
                s.integration_ingest(source["token"],{"batch_id":"a"*32,"records":[{"facility":1,"severity":2,"count":3}]},"pq-hybrid")
                source=s.integration_create(p,{"zone_id":"root","label":"Debian Labor","kind":"debian","password":pw},"local")
                s.integration_feed(p,{"zone_id":"root","password":pw,"feed":{"hashes":[],"kev":[],"advisories":[{"suite":"trixie","package":"lab","fixed":"2.0","cve":"CVE-2099-12345"}]}},"local")
                s.integration_ingest(source["token"],{"batch_id":"b"*32,"records":[{"suite":"trixie","package":"lab","version":"1.0"}]},"pq-hybrid")
                source=s.integration_create(p,{"zone_id":"root","label":"Windows Software Labor","kind":"software","password":pw},"local")
                s.integration_ingest(source["token"],{"batch_id":"c"*32,"records":[{"platform":"Windows","product":"Example Application","version":"1.0","available":None}]},"pq-hybrid")
                s.db.execute("UPDATE agents SET last_seen=?,isolation='normal',mode='dry_run'",(now,))
            server.security_runner=True;server.store=s;server.admin="test-only-fixture-token-"+"x"*48;server.web=ROOT/"dist";server.agent_setup={"origin":"http://127.0.0.1:"+str(server.server_port),"pq_required":False,"dev_http":True}
            threading.Thread(target=server.serve_forever,daemon=True).start()
            tmp=pathlib.Path(name).resolve()/"browser-tmp";tmp.mkdir()
            env=dict(os.environ,TMPDIR=str(tmp),TEST_URL="http://127.0.0.1:"+str(server.server_port))
            subprocess.run(["node",str(ROOT/"tests/behavior-browser.cjs")],env=env,check=True,timeout=90)
        finally:server.shutdown();server.server_close();s.db.close()
if __name__=="__main__":main()
