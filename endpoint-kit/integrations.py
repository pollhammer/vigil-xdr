"""Read-only external telemetry, independently scoped from managed endpoints."""
import hashlib,json,re,secrets,subprocess,time
from collections import Counter
from access import Denied
from ai_telemetry import normalize as normalize_ai
from detection import match_event
from software_contract import observation,advisory_index,matches

KINDS=("defender","audit","syslog","ai","hash","debian","software")
HEX=re.compile(r"[0-9a-f]{64}")
CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}")
PKG=re.compile(r"[a-z0-9][a-z0-9+.-]{0,99}")
VER=re.compile(r"[0-9][A-Za-z0-9.+:~\-]{0,127}")
SUITES=("bookworm","trixie","forky","bullseye")
DEFENDER={1116:("defender_detection",83),1117:("defender_action",0),1118:("defender_action_error",70),5001:("defender_protection_disabled",70),5007:("defender_configuration_changed",0)}
AUDIT={"login_failed":("audit_login_failed",0),"config_changed":("audit_config_changed",0)}
MAX_SOURCES=250
MAX_RECORDS=200
MAX_BATCHES=10000
MAX_FINDINGS=20000
MAX_FEED=300
MAX_KEV=5000
TOKEN_TTL=30*86400
WINDOW=86400
def stamp():return int(time.time())
def digest(t):return hashlib.sha256(t.encode()).hexdigest()
def exact(d,fields):return isinstance(d,dict) and set(d)==set(fields)
def valid_str(v,pat):return isinstance(v,str) and pat.fullmatch(v) is not None
def bounded_int(v,lo,hi):return type(v) is int and lo<=v<=hi
def encode(x):return json.dumps(x,ensure_ascii=True,separators=(",",":"),allow_nan=False)
def validate_feed(b):
    if not isinstance(b,dict) or set(b) not in ({"hashes","kev","advisories"},{"hashes","kev","advisories","software"}):raise ValueError("Invalid feed format")
    for k in b:
        if not isinstance(b[k],list) or len(b[k])>(MAX_KEV if k=="kev" else MAX_FEED):raise ValueError("Feed limit: 300 hashes/advisories, 5000 CVEs")
    if any(not valid_str(x,HEX) for x in b["hashes"]) or any(not valid_str(x,CVE) for x in b["kev"]):raise ValueError("Invalid SHA256 or CVE")
    adv=[]
    for a in b["advisories"]:
        if not exact(a,("suite","package","fixed","cve")) or a["suite"] not in SUITES or not valid_str(a["package"],PKG) or not valid_str(a["fixed"],VER) or not valid_str(a["cve"],CVE):raise ValueError("Invalid Debian advisory")
        adv.append(a)
    if len({(a["suite"],a["package"],a["cve"]) for a in adv})!=len(adv):raise ValueError("Duplicate advisory")
    result={"hashes":sorted(set(b["hashes"])),"kev":sorted(set(b["kev"])),"advisories":adv}
    if "software" in b:
        advisory_index(b["software"]);result["software"]=b["software"]
    return result
def version_lt(installed,fixed):
    # No shell, no executable path or operator from input. dpkg implements Debian version ordering.
    try:r=subprocess.run(["/usr/bin/dpkg","--compare-versions",installed,"lt",fixed],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=2)
    except (OSError,subprocess.TimeoutExpired):raise ValueError("Debian version comparison unavailable")
    if r.returncode not in (0,1):raise ValueError("Invalid Debian version")
    return r.returncode==0
def finding(code,risk,count=1,**extra):return {"code":code,"risk":risk,"count":count,**extra}
def evaluate(kind,records,feed):
    if not isinstance(records,list) or not 1<=len(records)<=MAX_RECORDS:raise ValueError("Invalid batch size")
    found=[];counts=Counter();seen=set();comparisons=0
    ix=advisory_index(feed.get("software",[])) if kind=="software" else {}
    for x in records:
        if kind=="defender":
            if not exact(x,("event_id","count")) or type(x["event_id"]) is not int or x["event_id"] not in DEFENDER or not bounded_int(x["count"],1,10000):raise ValueError("Invalid Defender event")
            code,risk=DEFENDER[x["event_id"]];n=x["count"]
            counts[code]+=n
            if risk:found.append(finding(code,risk,n,event_id=x["event_id"]))
        elif kind=="audit":
            if not exact(x,("event","count")) or not isinstance(x["event"],str) or x["event"] not in AUDIT or not bounded_int(x["count"],1,10000):raise ValueError("Invalid audit event")
            code,_=AUDIT[x["event"]];counts[code]+=x["count"]
        elif kind=="syslog":
            if not exact(x,("facility","severity","count")) or not bounded_int(x["facility"],0,23) or not bounded_int(x["severity"],0,7) or not bounded_int(x["count"],1,10000):raise ValueError("Invalid syslog header")
            counts["syslog_messages"]+=x["count"]
            if x["severity"]<=2:found.append(finding("syslog_critical",45,x["count"],facility=x["facility"],severity=x["severity"]))
        elif kind=="ai":
            e=normalize_ai(x)
            if not e:raise ValueError("Invalid AI observation")
            counts["ai_observations"]+=e["count"]
            for f in match_event(e):found.append(finding(f["rule_id"],f["risk"],e["count"],decision=e["gateway_decision"]))
        elif kind=="hash":
            if not exact(x,("sha256",)) or not valid_str(x["sha256"],HEX):raise ValueError("Invalid SHA256 observation")
            if x["sha256"] in seen:continue
            seen.add(x["sha256"]);counts["hash_checked"]+=1
            if x["sha256"] in feed["hashes"]:found.append(finding("hash_match",80,sha256=x["sha256"]))
        elif kind=="debian":
            if not exact(x,("suite","package","version")) or x["suite"] not in SUITES or not valid_str(x["package"],PKG) or not valid_str(x["version"],VER):raise ValueError("Invalid Debian package observation")
            key=(x["suite"],x["package"],x["version"])
            if key in seen:continue
            seen.add(key);counts["packages_checked"]+=1
            for a in feed["advisories"]:
                if (a["suite"],a["package"])!=key[:2]:continue
                comparisons+=1
                if comparisons>300:raise ValueError("Too many advisory comparisons; split the batch")
                if version_lt(x["version"],a["fixed"]):
                    kev=a["cve"] in feed["kev"]
                    found.append(finding("debian_candidate",80 if kev else 65,cve=a["cve"],package=x["package"],suite=x["suite"],installed=x["version"],fixed=a["fixed"],kev=kev))
        elif kind=="software":
            r=observation(x);key=(r["platform"],r["product"],r["version"])
            if key in seen:raise ValueError("Duplicate software version")
            seen.add(key);counts["software_checked"]+=1
            if r["available"]:counts["updates_reported"]+=1
            found.extend(matches(r,ix,set(feed["kev"])))
        else:raise ValueError("Unknown source type")
        if len(found)>MAX_FEED:raise ValueError("Too many findings; split the batch")
    if counts["audit_login_failed"]>=8:found.append(finding("audit_login_burst",70,counts["audit_login_failed"]))
    return dict(counts),found

class Integrations:
    def migrate_integrations(self):
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS integration_sources(id TEXT PRIMARY KEY,zone_id TEXT NOT NULL,label TEXT NOT NULL,kind TEXT NOT NULL,token_digest TEXT UNIQUE,expires INTEGER NOT NULL,created INTEGER NOT NULL,last_seen INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS integration_feeds(zone_id TEXT PRIMARY KEY,data TEXT NOT NULL,updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS integration_batches(seq INTEGER PRIMARY KEY AUTOINCREMENT,source_id TEXT NOT NULL,zone_id TEXT NOT NULL,batch_id TEXT NOT NULL,received INTEGER NOT NULL,counts TEXT NOT NULL,feed_at INTEGER,UNIQUE(source_id,batch_id));
        CREATE INDEX IF NOT EXISTS integration_batches_scope ON integration_batches(zone_id,received);
        CREATE TABLE IF NOT EXISTS integration_findings(seq INTEGER PRIMARY KEY AUTOINCREMENT,batch_seq INTEGER NOT NULL,source_id TEXT NOT NULL,zone_id TEXT NOT NULL,received INTEGER NOT NULL,data TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS integration_findings_scope ON integration_findings(zone_id,received);
        """)
    def integration_personal(self,p):
        if not p.get("csrf") or p.get("must_change"):raise Denied("Personal account required")
    def integration_manage(self,p,z,password,ip,enroll=False):
        self.integration_personal(p)
        if not isinstance(z,str):raise ValueError("Invalid zone")
        self.require(p,z,"view");self.require(p,z,"manage")
        if enroll:self.require(p,z,"enroll")
        self.wipe_stepup(p,password,ip)
    def integration_create(self,p,b,ip):
        if not exact(b,("zone_id","label","kind","password")) or not isinstance(b["label"],str) or not 1<=len(b["label"].strip())<=80 or b["kind"] not in KINDS:raise ValueError("Invalid source")
        z=b["zone_id"];self.integration_manage(p,z,b["password"],ip,True)
        if self.db.execute("SELECT count(*) FROM integration_sources").fetchone()[0]>=MAX_SOURCES:raise ValueError("Source limit")
        sid="SRC-"+secrets.token_hex(12);token="vig_src_"+secrets.token_urlsafe(36);t=stamp()
        self.db.execute("INSERT INTO integration_sources(id,zone_id,label,kind,token_digest,expires,created) VALUES(?,?,?,?,?,?,?)",(sid,z,b["label"].strip(),b["kind"],digest(token),t+TOKEN_TTL,t))
        self.audit(p["id"],"","integration_create",sid+" "+b["kind"],zone=z)
        return {"id":sid,"token":token,"expires":t+TOKEN_TTL,"kind":b["kind"]}
    def integration_token(self,p,b,ip,rotate):
        if not exact(b,("id","password")) or not isinstance(b["id"],str):raise ValueError("Invalid source")
        r=self.db.execute("SELECT * FROM integration_sources WHERE id=?",(b["id"],)).fetchone()
        if not r:raise Denied("Source unavailable")
        self.integration_manage(p,r["zone_id"],b["password"],ip,True)
        token="vig_src_"+secrets.token_urlsafe(36) if rotate else None;exp=stamp()+TOKEN_TTL if rotate else 0
        self.db.execute("UPDATE integration_sources SET token_digest=?,expires=? WHERE id=?",(digest(token) if token else None,exp,r["id"]))
        self.audit(p["id"],"","integration_rotate" if rotate else "integration_revoke",r["id"],zone=r["zone_id"])
        return {"id":r["id"],"token":token,"expires":exp,"kind":r["kind"]}
    def integration_feed(self,p,b,ip):
        if not exact(b,("zone_id","password","feed")):raise ValueError("Invalid feed")
        z=b["zone_id"];self.integration_manage(p,z,b["password"],ip)
        f=validate_feed(b["feed"]);t=stamp()
        self.db.execute("INSERT INTO integration_feeds(zone_id,data,updated) VALUES(?,?,?) ON CONFLICT(zone_id) DO UPDATE SET data=excluded.data,updated=excluded.updated",(z,encode(f),t))
        self.audit(p["id"],"","integration_feed","replaced local feed",zone=z)
        return {"updated":t}
    def integration_ingest(self,token,b,transport,at=None):
        if transport!="pq-hybrid" or not isinstance(token,str) or not re.fullmatch(r"vig_src_[A-Za-z0-9_-]{48}",token):raise Denied("Collector not authorized")
        at=stamp() if at is None else int(at)
        r=self.db.execute("SELECT * FROM integration_sources WHERE token_digest=? AND expires>?",(digest(token),at)).fetchone()
        if not r:raise Denied("Collector not authorized")
        if not exact(b,("batch_id","records")) or not isinstance(b["batch_id"],str) or not re.fullmatch(r"[a-f0-9]{32}",b["batch_id"]):raise ValueError("Invalid batch")
        sid,z=r["id"],r["zone_id"]
        old=self.db.execute("SELECT 1 FROM integration_batches WHERE source_id=? AND batch_id=?",(sid,b["batch_id"])).fetchone()
        if old:return {"accepted":True,"duplicate":True}
        if r["last_seen"] and at-r["last_seen"]<5:raise ValueError("Collector rate limit: one batch per 5 seconds")
        fr=self.db.execute("SELECT * FROM integration_feeds WHERE zone_id=?",(z,)).fetchone()
        feed=json.loads(fr["data"]) if fr else {"hashes":[],"kev":[],"advisories":[]}
        counts,findings=evaluate(r["kind"],b["records"],feed)
        if r["kind"]=="debian":self.inventory_observe(sid,z,b["records"],findings,feed,at)
        if r["kind"]=="software":self.software_observe(sid,z,b["records"],at)
        seq=self.db.execute("INSERT INTO integration_batches(source_id,zone_id,batch_id,received,counts,feed_at) VALUES(?,?,?,?,?,?)",(sid,z,b["batch_id"],at,encode(counts),fr["updated"] if fr else None)).lastrowid
        for f in findings:self.db.execute("INSERT INTO integration_findings(batch_seq,source_id,zone_id,received,data) VALUES(?,?,?,?,?)",(seq,sid,z,at,encode(f)))
        self.db.execute("UPDATE integration_sources SET last_seen=? WHERE id=?",(at,sid))
        self.db.execute("DELETE FROM integration_batches WHERE seq NOT IN (SELECT seq FROM integration_batches ORDER BY seq DESC LIMIT ?)",(MAX_BATCHES,))
        self.db.execute("DELETE FROM integration_findings WHERE seq NOT IN (SELECT seq FROM integration_findings ORDER BY seq DESC LIMIT ?) OR batch_seq NOT IN (SELECT seq FROM integration_batches)",(MAX_FINDINGS,))
        return {"accepted":True,"duplicate":False,"findings":len(findings)}
    def integration_snapshot(self,p,at=None):
        self.integration_personal(p);at=stamp() if at is None else int(at)
        zones={z["id"]:z for z in self.zone_tree(p)}
        out={"sources":[],"findings":[],"feeds":[],"reports":[],"now":at,"window":WINDOW,"limit":300}
        if not zones:return out
        ids=sorted(zones);ph=",".join("?" for _ in ids)
        for r in self.db.execute("SELECT id,zone_id,label,kind,expires,created,last_seen FROM integration_sources WHERE zone_id IN ("+ph+") ORDER BY label,id",ids):
            v=dict(r);v["can_manage"]={"manage","enroll"}.issubset(zones[r["zone_id"]]["perms"]);out["sources"].append(v)
        for z in ids:
            r=self.db.execute("SELECT data,updated FROM integration_feeds WHERE zone_id=?",(z,)).fetchone()
            data=json.loads(r["data"]) if r else {"hashes":[],"kev":[],"advisories":[]}
            out["feeds"].append({"zone_id":z,"updated":r["updated"] if r else None,**{k:len(v) for k,v in data.items()},"can_manage":"manage" in zones[z]["perms"]})
        for r in self.db.execute("SELECT f.*,s.label,s.kind,b.feed_at FROM integration_findings f JOIN integration_sources s ON s.id=f.source_id JOIN integration_batches b ON b.seq=f.batch_seq WHERE f.zone_id IN ("+ph+") ORDER BY f.seq DESC LIMIT 300",ids):
            v=dict(r);v.update(json.loads(v.pop("data")));out["findings"].append(v)
        counts=Counter()
        for r in self.db.execute("SELECT zone_id,counts FROM integration_batches WHERE zone_id IN ("+ph+") AND received>? AND received<=?",(*ids,at-WINDOW,at)):
            counts[(r["zone_id"],"batches")]+=1
            for k,v in json.loads(r["counts"]).items():counts[(r["zone_id"],k)]+=v
        for r in self.db.execute("SELECT zone_id,count(*) AS n FROM integration_findings WHERE zone_id IN ("+ph+") AND received>? AND received<=? GROUP BY zone_id",(*ids,at-WINDOW,at)):
            counts[(r["zone_id"],"findings")]=r["n"]
        for z in ids:out["reports"].append({"zone_id":z,"counts":{k:v for (zone,k),v in counts.items() if zone==z}})
        return out
