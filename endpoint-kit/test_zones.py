"""Integration tests: real HTTP endpoints, no firewall changes."""
import unittest, tempfile, pathlib, threading, secrets, json, urllib.request, urllib.error
from http.server import ThreadingHTTPServer
from controller import Store, Handler
from access import OWNER, RIGHTS
class ZoneTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=".")
        self.db=pathlib.Path(self.temp.name)/"test.db"
        self.owner=secrets.token_urlsafe(48)
        self.s=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.s.admin=self.owner;self.s.store=Store(self.db,{})
        self.s.web=pathlib.Path("../dist").resolve()
        threading.Thread(target=self.s.serve_forever,daemon=True).start()
        self.url=f"http://127.0.0.1:{self.s.server_port}"
        self.a=self.post("zone/create",dict(parent="root",name="A"))
        self.b=self.post("zone/create",dict(parent="root",name="B"))
        self.child=self.post("zone/create",dict(parent=self.a["zone_id"],name="A1"))
    def tearDown(self):
        self.s.shutdown();self.s.server_close();self.s.store.db.close();self.temp.cleanup()
    def req(self,path,body=None,token=None,expect=200,agent=None):
        headers={"Content-Type":"application/json"}
        if isinstance(token,dict):headers.update({"Cookie":token["cookie"],"X-ManPoll-Request":"1","X-ManPoll-CSRF":token["csrf"]})
        else:headers["Authorization"]="Bearer "+(self.owner if token is None else token)
        if agent:headers["X-Agent-ID"]=agent
        r=urllib.request.Request(self.url+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
        try:
            with urllib.request.urlopen(r,timeout=10) as res:
                self.assertEqual(res.status,expect);return json.loads(res.read())
        except urllib.error.HTTPError as ex:self.assertEqual(ex.code,expect,ex.read());return None
    def post(self,op,b,token=None,expect=200):return self.req("/api/admin/"+op,b,token,expect)
    def auth(self,op,body=None,session=None,expect=200,admin=False,csrf=True,origin=None):
        headers={"Content-Type":"application/json","X-ManPoll-Request":"1"}
        if admin:headers["Authorization"]="Bearer "+self.owner
        if session:
            headers["Cookie"]=session["cookie"]
            if csrf:headers["X-ManPoll-CSRF"]=session["csrf"]
        if origin:headers["Origin"]=origin
        r=urllib.request.Request(self.url+"/api/auth/"+op,data=None if body is None else json.dumps(body).encode(),headers=headers)
        try:
            with urllib.request.urlopen(r,timeout=10) as res:
                self.assertEqual(res.status,expect);out=json.loads(res.read())
                if out.get("session"):
                    out["session"]["cookie"]=(res.headers.get("Set-Cookie") or (session or {}).get("cookie","")).split(";")[0]
                    self.last_cookie_header=res.headers.get("Set-Cookie")
                return out
        except urllib.error.HTTPError as ex:self.assertEqual(ex.code,expect,ex.read());return None
    def user(self,z,perms,inherit=False,token=None,name="Operator"):
        out=self.post("user/create",dict(zone_id=z,name=name,username="u-"+secrets.token_hex(6),perms=perms,inherit=inherit),token)
        first=self.auth("login",{"username":out["username"],"password":out["temporary_password"]})["session"]
        sess=self.auth("password",{"current_password":out["temporary_password"],"new_password":secrets.token_urlsafe(24)},first)["session"]
        return dict(out,session=sess)
    def agent(self,z):
        e=self.post("enrollment",dict(zone_id=z,label="test",platform="Linux",ttl=15))
        a=self.req("/api/agent/enroll",{"platform":"Linux","hostname":"test","zone_id":self.b["zone_id"]},e["token"])
        self.req("/api/agent/poll",{"platform":"Linux","mode":"dry_run","isolation":"normal","events":[{"source":"endpoint","action":"heartbeat"}]},a["token"],agent=a["agent_id"]);return a
    def state(self,t):return self.req("/api/admin/state",token=t)
    def test_behavior_scope_and_schedule_personal_routes(self):
        a,b=self.a["zone_id"],self.b["zone_id"]
        aid=self.agent(a)["agent_id"];other=self.agent(b)["agent_id"]
        viewer=self.user(a,["view"])["session"]
        self.req("/api/admin/behavior",expect=401)
        self.assertEqual([x["id"] for x in self.req("/api/admin/behavior",token=viewer)["devices"]],[aid])
        self.assertEqual(self.post("behavior/detail",{"agent":aid},viewer)["agent"],aid)
        self.post("behavior/detail",{"agent":other},viewer,403)
        self.post("behavior/train",{"agent":aid,"source":"endpoint","minutes":30,"reviewed":True,"password":"x"},viewer,403)
        self.post("updates/window",{"zone_id":a,"enabled":True,"weekdays":[0],"start":"09:00","duration":60,"password":"x"},viewer,403)
        self.post("behavior/detail",{"agent":aid},dict(viewer,csrf="invalid"),403)
    def test_wipe_permission_and_doubly_authorized_handoff(self):
        a,b=self.a["zone_id"],self.b["zone_id"]
        agent=self.agent(a);aid=agent["agent_id"]
        elsewhere=self.agent(b)
        def account(zone,perms):
            out=self.post("user/create",dict(zone_id=zone,name="Wipe tester",username="test-"+secrets.token_hex(4),perms=perms,inherit=False))
            first=self.auth("login",{"username":out["username"],"password":out["temporary_password"]})["session"]
            password=secrets.token_urlsafe(24)
            sess=self.auth("password",{"current_password":out["temporary_password"],"new_password":password},first)["session"]
            return sess,password
        operator,pw=account(a,["wipe"])
        approver,pw2=account(a,["wipe","manage"])
        read,rpw=account(a,["view","respond"])
        outsider,opw=account(b,["wipe","manage"])
        payload=dict(agent=aid,confirm=aid,reason="Lost authorized managed device",authorized=True,password=pw)
        self.post("wipe/request",payload,read,403)
        self.post("wipe/request",dict(payload,agent=elsewhere["agent_id"],confirm=elsewhere["agent_id"]),operator,403)
        self.post("wipe/request",payload,expect=403) # no personal session
        self.post("wipe/request",dict(payload,password="wrong"),operator,403)
        self.post("wipe/request",dict(payload,confirm="different"),operator,400)
        request=self.post("wipe/request",payload,operator);rid=request["id"]
        self.assertEqual(request["status"],"pending")
        self.assertEqual(self.state(read)["wipe_requests"],[])
        self.assertEqual(self.state(outsider)["wipe_requests"],[])
        self.assertEqual(self.state(operator)["wipe_requests"][0]["id"],rid)
        self.post("wipe/request",payload,operator,400)
        self.post("wipe/approve",dict(id=rid,confirm=aid,password=pw),operator,403)
        self.post("wipe/approve",dict(id=rid,confirm=aid,password=opw),outsider,403)
        self.post("wipe/approve",dict(id=rid,confirm=aid,password="bad"),approver,403)
        result=self.post("wipe/approve",dict(id=rid,confirm=aid,password=pw2),approver)
        self.assertEqual(result["execution"],"external_mdm_required")
        self.assertEqual(self.state(operator)["wipe_requests"][0]["status"],"approved")
        # No destructive command is ever queued, even after approval.
        heartbeat=self.req("/api/agent/poll",{"platform":"Linux","mode":"dry_run","isolation":"normal"},agent["token"],agent=aid)
        self.assertIsNone(heartbeat["command"])
        self.post("command",dict(agent=aid,action="wipe"),expect=400)
        self.post("wipe/cancel",dict(id=rid,password=pw),operator)
        self.assertEqual(self.state(operator)["wipe_requests"][0]["status"],"cancelled")
        rid2=self.post("wipe/request",payload,operator)["id"]
        self.post("agent/move",dict(agent=aid,zone_id=b))
        self.assertEqual(next(w for w in self.state(operator)["wipe_requests"] if w["id"]==rid2)["status"],"invalidated")
        self.assertEqual(self.state(outsider)["wipe_requests"],[])
        owner_pw="owner-password-for-wipe-test"
        owner=self.auth("setup",{"username":"admin","password":owner_pw},admin=True)["session"]
        self.post("wipe/policy",{"mode":"single","password":pw},operator,403)
        self.post("wipe/policy",{"mode":"single","password":owner_pw},expect=403)
        self.post("wipe/policy",{"mode":"single","password":owner_pw},owner)
        self.assertEqual(self.state(outsider)["wipe_policy"],"single")
        result=self.post("wipe/request",dict(agent=elsewhere["agent_id"],confirm=elsewhere["agent_id"],authorized=True,reason="Lost authorized managed device",password=opw),outsider)
        self.assertEqual(result["status"],"approved")
        self.assertEqual(result["execution"],"external_mdm_required")
        self.assertEqual(self.state(outsider)["wipe_requests"][0]["status"],"approved")
        self.post("wipe/policy",{"mode":"dual","password":owner_pw},owner)
        self.assertEqual(self.state(outsider)["wipe_requests"][0]["status"],"approved")
    def test_auto_quarantine_requires_fresh_scan_and_local_capability(self):
        a,b=self.a["zone_id"],self.b["zone_id"];agent=self.agent(a);aid,key=agent["agent_id"],agent["token"]
        responder=self.user(a,["respond"])["session"];other=self.user(b,["respond"])["session"]
        diag={"version":"0.9","scanner":"ClamAV","remediation_ready":True,"remediation_auto_allowed":True,"inventory":{"hostname":"lab","services":[{"name":"agent","status":"running"}],"cores":4}}
        def poll(**extra):return self.req("/api/agent/poll",dict({"platform":"Linux","mode":"dry_run","isolation":"normal","diagnostics":diag},**extra),key,agent=aid)
        poll()
        self.assertEqual(self.state(responder)["agents"][0]["diagnostics"]["inventory"]["hostname"],"lab")
        self.post("command",dict(agent=aid,action="quarantine",confirm=aid),responder,400)
        self.post("remediation/auto",dict(agent=aid,enabled=True),other,403)
        self.post("command",dict(agent=aid,action="inventory"),responder)
        cmd=poll()["command"];self.assertEqual(cmd["action"],"inventory")
        poll(result={"id":cmd["id"],"status":"healthy"})
        self.post("remediation/auto",dict(agent=aid,enabled=True),responder)
        scan=poll()["command"];self.assertEqual((scan["action"],scan["origin"]),("scan_quick","auto"))
        poll(result={"id":scan["id"],"status":"running"})
        self.post("agent/move",dict(agent=aid,zone_id=b),expect=400)
        q=poll(result={"id":scan["id"],"status":"scan_detected","detail":"local test finding"})["command"]
        self.assertEqual((q["action"],q["origin"]),("quarantine","auto"))
        self.assertNotIn("path",q)
        poll(result={"id":q["id"],"status":"running"})
        self.assertIsNone(poll(result={"id":q["id"],"status":"quarantine_reported","detail":"test confirmed move"})["command"])
        st=self.state(responder)
        self.assertTrue(any(x["status"]=="quarantine_reported" for x in st["commands"]))
        self.assertTrue(any(x["action"]=="scan_detected" for x in st["events"]))
        self.assertEqual(self.state(other)["commands"],[])
        self.post("remediation/auto",dict(agent=aid,enabled=False),responder)
        self.post("command",dict(agent=aid,action="scan_quick"),responder)
        scan=poll()["command"];poll(result={"id":scan["id"],"status":"running"})
        self.post("command",dict(agent=aid,action="scan_cancel"),responder)
        cancel=poll()["command"];self.assertEqual(cancel["action"],"scan_cancel")
        poll(result={"id":cancel["id"],"status":"healthy"})
        poll(result={"id":scan["id"],"status":"scan_cancelled"})
    def test_device_diagnostics_scan_and_permissions(self):
        from monitor import VERSION, integrity_digest
        a,b=self.a["zone_id"],self.b["zone_id"]
        e=self.post("enrollment",dict(zone_id=a,label="Mac test",platform="macOS",ttl=15))
        agent=self.req("/api/agent/enroll",{"platform":"macOS","hostname":"mac"},e["token"])
        aid,key=agent["agent_id"],agent["token"]
        body={"platform":"macOS","mode":"dry_run","isolation":"normal","diagnostics":{"version":VERSION,"integrity":integrity_digest(),"cpu_pct":105,"memory_pct":45.3,"processes":[{"pid":34,"name":"test","cpu_pct":0.5,"cmdline":"secret"}],"scanner":"ClamAV","service_mode":True,"transport":"pq-hybrid"}}
        def poll(**extra):return self.req("/api/agent/poll",dict(body,**extra),key,agent=aid)
        poll()
        reader=self.user(a,["view"])["session"]
        responder=self.user(a,["view","respond"])["session"]
        outsider=self.user(b,["view","respond"])["session"]
        self.assertEqual(self.state(outsider)["agents"],[])
        d=self.state(reader)["agents"][0]["diagnostics"]
        self.assertEqual(d["cpu_pct"],100);self.assertEqual(d["integrity"],"match");self.assertNotIn("cmdline",d["processes"][0]);self.assertNotEqual(d["transport"],"pq-hybrid")
        self.post("command",dict(agent=aid,action="scan_quick"),reader,403)
        self.post("command",dict(agent=aid,action="scan_quick"),outsider,403)
        self.post("command",dict(agent=aid,action="isolate"),responder,400)
        self.post("command",dict(agent=aid,action="scan_quick"),responder)
        cmd=poll()["command"];self.assertEqual(cmd["action"],"scan_quick")
        poll(result={"id":cmd["id"],"status":"running"})
        self.assertEqual(self.state(reader)["commands"][0]["status"],"running")
        poll(result={"id":cmd["id"],"status":"scan_clean","detail":"limited scan"})
        self.assertEqual(self.state(reader)["commands"][0]["status"],"scan_clean")
        self.post("agent/move",dict(agent=aid,zone_id=b))
        self.assertEqual(self.state(reader)["agents"],[])
        self.assertIsNone(self.state(outsider)["agents"][0]["diagnostics"])
    def test_scoped_visibility_and_actions(self):
        a,b,c=self.a["zone_id"],self.b["zone_id"],self.child["zone_id"]
        aa,bb,cc=self.agent(a),self.agent(b),self.agent(c)
        reader=self.user(a,["view"])["session"]
        branch=self.user(a,["view","respond","enroll"],True)["session"]
        rs=self.state(reader)
        self.assertEqual({z["id"] for z in rs["zones"]},{a})
        self.assertEqual({v["id"] for v in rs["agents"]},{aa["agent_id"]})
        self.assertEqual({v["zone_id"] for v in rs["events"]},{a})
        self.assertEqual(self.req("/api/admin/enrollments",token=reader)["enrollments"],[])
        self.post("enrollment",dict(zone_id=a,platform="Linux",ttl=15),reader,403)
        self.post("command",dict(agent=aa["agent_id"],action="health"),reader,403)
        self.post("command",dict(agent=bb["agent_id"],action="health"),branch,403)
        self.post("auto",dict(agent=bb["agent_id"],enabled=False),branch,403)
        self.post("enrollment",dict(zone_id=b,platform="Linux",ttl=15),branch,403)
        self.post("zone/create",dict(parent=a,name="bad"),branch,403)
        br=self.state(branch)
        self.assertEqual({z["id"] for z in br["zones"]},{a,c})
        self.assertEqual({v["id"] for v in br["agents"]},{aa["agent_id"],cc["agent_id"]})
        self.post("command",dict(agent=cc["agent_id"],action="health"),branch)
        self.post("enrollment",dict(zone_id=c,platform="Linux",ttl=15),branch)
        self.assertTrue(all(x["zone_id"] in (a,c) for x in self.req("/api/admin/enrollments",token=branch)["enrollments"]))
    def test_delegation_and_revocation(self):
        a,b,c=self.a["zone_id"],self.b["zone_id"],self.child["zone_id"]
        manager=self.user(a,["manage","enroll"],True)["session"]
        exact=self.user(a,["manage","enroll"],False)["session"]
        self.post("user/create",dict(zone_id=b,name="bad",username="test-bad",perms=["view"],inherit=False),manager,403)
        self.post("user/create",dict(zone_id=c,name="bad",username="test-bad",perms=["respond"],inherit=False),manager,403)
        self.post("user/create",dict(zone_id=a,name="bad",username="test-bad",perms=["view"],inherit=True),exact,403)
        self.post("zone/create",dict(parent=a,name="bad"),exact,403)
        u=self.user(c,["view","enroll"],False,manager)
        st=self.state(manager);g=next(x for x in st["grants"] if x["user_id"]==u["user_id"])
        self.assertTrue(g["editable"])
        self.post("user/grant/revoke",dict(id=g["id"]),manager)
        self.assertEqual(self.state(u["session"])["zones"],[])
        self.post("user/disable",dict(user_id=u["user_id"]),manager,403)
        self.post("user/disable",dict(user_id=u["user_id"]))
        self.req("/api/admin/state",token=u["session"],expect=401)
    def test_zone_token_and_history(self):
        a,b=self.a["zone_id"],self.b["zone_id"]
        zoneToken=self.a["zone_token"]
        self.assertNotEqual(zoneToken,self.b["zone_token"])
        self.req("/api/admin/state",token=zoneToken,expect=401)
        e=self.req("/api/zone/enrollment",{"platform":"Linux","ttl":15,"zone_id":b},zoneToken)
        self.assertEqual(e["zone_id"],a)
        new=self.req("/api/agent/enroll",{"platform":"Linux","hostname":"token client","zone_id":b},e["token"])
        self.req("/api/agent/poll",{"platform":"Linux","mode":"dry_run","isolation":"normal","events":[{"source":"network","action":"pre-move"}]},new["token"],agent=new["agent_id"])
        self.post("zone/token",dict(zone_id=a))
        self.req("/api/zone/enrollment",{"platform":"Linux","ttl":15},zoneToken,403)
        self.post("agent/move",dict(agent=new["agent_id"],zone_id=b))
        self.req("/api/agent/poll",{"platform":"Linux","mode":"dry_run","isolation":"normal","events":[{"source":"network","action":"post-move"}]},new["token"],agent=new["agent_id"])
        ua=self.user(a,["view"])["session"];ub=self.user(b,["view"])["session"]
        self.assertEqual(self.state(ua)["agents"],[])
        self.assertEqual([x["action"] for x in self.state(ua)["events"]],["pre-move"])
        self.assertEqual([x["action"] for x in self.state(ub)["events"]],["post-move"])
        self.assertEqual(self.state(ub)["agents"][0]["id"],new["agent_id"])
        self.assertNotIn(zoneToken,json.dumps(self.state(self.owner)))
        # A newly opened connection reads persistent zones, users, and device assignments.
        other=Store(self.db,{})
        try:
            p=other.session_principal(ub["cookie"].split("=",1)[1])
            self.assertEqual(other.state(p)["agents"][0]["zone_id"],b)
        finally:other.db.close()
    def test_password_lifecycle_and_csrf(self):
        a,b=self.a["zone_id"],self.b["zone_id"]
        owner=self.auth("setup",{"username":"admin","password":"unique-root-password-1"},admin=True)["session"]
        self.assertIn("HttpOnly",self.last_cookie_header);self.assertIn("SameSite=Strict",self.last_cookie_header)
        self.assertEqual(self.state(owner)["session"]["username"],"admin")
        self.auth("setup",{"username":"new-owner","password":"another-strong-password"},admin=True,expect=403)
        self.auth("login",{"username":"admin","password":"bad"},expect=401)
        self.auth("login",{"username":"admin","password":"unique-root-password-1"},origin="https://evil.invalid",expect=403)
        u=self.post("user/create",dict(zone_id=a,name="Read only",username="reader",perms=["view"],inherit=False),owner)
        self.assertNotIn("temporary_password",json.dumps(self.state(owner)))
        first=self.auth("login",{"username":"reader","password":u["temporary_password"]})["session"]
        self.assertTrue(first["must_change"])
        self.req("/api/admin/state",token=first,expect=403)
        self.post("enrollment",dict(zone_id=a,platform="Linux",ttl=15),first,403)
        self.auth("password",{"current_password":u["temporary_password"],"new_password":"reader-strong-password"},first,csrf=False,expect=403)
        logged=self.auth("password",{"current_password":u["temporary_password"],"new_password":"reader-strong-password"},first)["session"]
        self.req("/api/admin/state",token=first,expect=401)
        self.assertEqual(self.state(logged)["zones"][0]["id"],a)
        self.auth("login",{"username":"reader","password":u["temporary_password"]},expect=401)
        self.post("enrollment",dict(zone_id=a,platform="Linux",ttl=15),logged,403)
        grant=next(g for g in self.state(owner)["grants"] if g["user_id"]==u["user_id"])
        self.post("user/grant",dict(user_id=u["user_id"],zone_id=b,perms=["view","enroll"],inherit=False,replace_id=grant["id"]),owner)
        self.assertEqual({z["id"] for z in self.state(logged)["zones"]},{b})
        self.post("enrollment",dict(zone_id=a,platform="Linux",ttl=15),logged,403)
        self.post("enrollment",dict(zone_id=b,platform="Linux",ttl=15),logged)
        wrong=dict(logged,csrf="invalid");self.post("enrollment",dict(zone_id=b,platform="Linux",ttl=15),wrong,403)
        # Another session is invalidated on password change.
        second=self.auth("login",{"username":"reader","password":"reader-strong-password"})["session"]
        new=self.auth("password",{"current_password":"reader-strong-password","new_password":"new-reader-password-2"},logged)["session"]
        self.req("/api/admin/state",token=second,expect=401)
        self.auth("logout",{},new)
        self.req("/api/admin/state",token=new,expect=401)
        self.assertIsNone(self.auth("session",session=new)["session"])
        row=self.s.store.db.execute("SELECT password_hash,password_salt FROM users WHERE id=?",(u["user_id"],)).fetchone()
        self.assertEqual(len(row["password_hash"]),64);self.assertNotEqual(row["password_hash"],"new-reader-password-2")
    def test_zone_admin_account_scope_and_reset(self):
        a,b=self.a["zone_id"],self.b["zone_id"]
        m=self.user(a,["manage","enroll"],True)
        outside=self.user(b,["view"])
        internal=self.user(a,["view"],False,m["session"])
        self.assertEqual({u["id"] for u in self.state(m["session"])["users"]},{m["user_id"],internal["user_id"]})
        self.post("user/grant",dict(user_id=outside["user_id"],zone_id=a,perms=["view"],inherit=False),m["session"],403)
        self.post("user/reset",dict(user_id=internal["user_id"]),m["session"],403)
        r=self.post("user/reset",dict(user_id=internal["user_id"],username="migration-user"))
        self.req("/api/admin/state",token=internal["session"],expect=401)
        start=self.auth("login",{"username":"migration-user","password":r["temporary_password"]})["session"]
        self.assertTrue(start["must_change"])
        self.post("user/disable",dict(user_id=internal["user_id"]))
        self.req("/api/admin/state",token=start,expect=401)
    def test_legacy_account_migration_and_limits(self):
        from access import digest,now
        with self.s.store.lock,self.s.store.db:
            uid="U-legacy";token="mp_usr_"+secrets.token_urlsafe(36)
            self.s.store.db.execute("INSERT INTO users(id,name,digest,expires,created,username) VALUES(?,?,?,?,?,?)",(uid,"Legacy",digest(token),now()+900,now(),"legacy-u-legacy"))
            self.s.store._grant(OWNER,uid,self.a["zone_id"],["view"],False)
        self.req("/api/admin/state",token=token,expect=401)
        r=self.post("user/reset",dict(user_id=uid,username="legacyuser"))
        first=self.auth("login",{"username":"legacyuser","password":r["temporary_password"]})["session"]
        sess=self.auth("password",{"current_password":r["temporary_password"],"new_password":"legacy-strong-password"},first)["session"]
        self.assertEqual(self.state(sess)["zones"][0]["id"],self.a["zone_id"])
        for _ in range(7):self.auth("login",{"username":"nonexistent","password":"wrong"},expect=401)
        self.auth("login",{"username":"nonexistent","password":"wrong"},expect=401)
        self.auth("login",{"username":"nonexistent","password":"wrong"},expect=429)
    def test_theme_preferences_and_private_login(self):
        owner=self.auth("setup",{"username":"private-admin","password":"unique-root-password-1"},admin=True)["session"]
        u=self.user(self.a["zone_id"],["view"],name="Private reader")
        reader=u["session"]
        mode=self.req("/api/mode",token="not-a-session")
        self.assertNotIn("private-admin",json.dumps(mode))
        self.assertNotIn(u["username"],json.dumps(mode))
        self.assertEqual(mode["appearance"]["global_theme"],"dark")
        self.assertIsNone(self.auth("session")["session"])
        self.req("/api/admin/state",token="not-a-session",expect=401)
        self.post("appearance/global",{"theme":"dark","forced":True},reader,403)
        self.post("appearance/personal",{"theme":"dark"},reader)
        self.assertEqual(self.state(reader)["appearance"]["personal_theme"],"dark")
        self.assertEqual(self.state(owner)["appearance"]["personal_theme"],"default")
        self.post("appearance/global",{"theme":"dark","forced":True},owner)
        self.assertEqual(self.req("/api/mode",token="invalid")["appearance"],{"global_theme":"dark","forced":True,"personal_theme":"default"})
        self.post("appearance/personal",{"theme":"light"},reader)
        self.assertEqual(self.state(reader)["appearance"],{"global_theme":"dark","forced":True,"personal_theme":"light"})
        self.post("appearance/global",{"theme":"dark","forced":False},owner)
        self.assertEqual(self.state(reader)["appearance"]["personal_theme"],"light")
        other=Store(self.db,{})
        try:
            self.assertEqual(other.appearance({"id":u["user_id"]})["personal_theme"],"light")
            self.assertEqual(other.appearance()["global_theme"],"dark")
        finally:other.db.close()
if __name__=="__main__":unittest.main()
