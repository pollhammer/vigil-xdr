"""Authenticated opt-in software observations from registered desktop agents."""
import collections,hmac,json,secrets,time
from sensor_policy import sign,valid_hex
from software_contract import observation,advisory_index,matches
from integrations import encode
LEASE=900
STALE=7*86400
PLATFORMS={"Linux":{"Ubuntu","Debian"},"Windows":{"Windows"},"macOS":{"macOS"}}
class AgentInventory:
    def migrate_agent_inventory(self):
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS agent_inventory_policy(zone_id TEXT PRIMARY KEY,enabled INTEGER NOT NULL,revision TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS agent_inventory_reports(agent TEXT PRIMARY KEY,zone_id TEXT NOT NULL,revision TEXT NOT NULL,sample_id TEXT NOT NULL,sampled INTEGER NOT NULL,received INTEGER NOT NULL,status TEXT NOT NULL,records TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS agent_inventory_zone ON agent_inventory_reports(zone_id);
        """)
    def agent_inventory_policy(self,z):
        row=self.db.execute("SELECT enabled,revision FROM agent_inventory_policy WHERE zone_id=?",(z,)).fetchone()
        return dict(row) if row else {"enabled":0,"revision":None}
    def agent_inventory_set(self,p,b,ip):
        if not isinstance(b,dict) or set(b)!={"zone_id","enabled","password"} or type(b["enabled"]) is not bool:raise ValueError("Invalid inventory policy")
        z=b["zone_id"];self.integration_manage(p,z,b["password"],ip)
        enabled=int(b["enabled"]);revision=secrets.token_hex(16)
        self.db.execute("INSERT INTO agent_inventory_policy VALUES(?,?,?) ON CONFLICT(zone_id) DO UPDATE SET enabled=excluded.enabled,revision=excluded.revision",(z,enabled,revision))
        # Revocation discards stored inventory; changing the policy requires a fresh observation.
        self.db.execute("DELETE FROM agent_inventory_reports WHERE zone_id=?",(z,))
        self.audit(p["id"],"","agent_inventory_policy","enabled" if enabled else "disabled",zone=z)
        return {"ok":True}
    def agent_inventory_offer(self,aid,body,transport,platform,at):
        if transport!="pq-hybrid" or platform not in PLATFORMS or type(body.get("software_support")) is not int or body["software_support"]!=1:return None
        z=self.agent_zone(aid);policy=self.agent_inventory_policy(z)
        if not policy["enabled"]:return None
        lease={"agent":aid,"zone":z,"revision":policy["revision"],"issued":at,"expires":at+LEASE}
        return {"lease":lease,"signature":sign(self.agents[aid]["token"],lease)}
    def agent_inventory_accept(self,aid,report,transport,platform,at):
        if transport!="pq-hybrid" or platform not in PLATFORMS or not isinstance(report,dict):return False
        try:
            if set(report)!={"lease","signature","sample_id","sampled","records","status"}:return False
            l=report["lease"];z=self.agent_zone(aid);policy=self.agent_inventory_policy(z)
            if not policy["enabled"] or not isinstance(l,dict) or set(l)!={"agent","zone","revision","issued","expires"} or l["agent"]!=aid or l["zone"]!=z or l["revision"]!=policy["revision"]:return False
            if type(l["issued"]) is not int or type(l["expires"]) is not int or l["expires"]-l["issued"]!=LEASE or not l["issued"]<=at<=l["expires"]:return False
            if not isinstance(report["signature"],str) or not hmac.compare_digest(sign(self.agents[aid]["token"],l),report["signature"]):return False
            if not valid_hex(report["sample_id"],32) or type(report["sampled"]) is not int or not l["issued"]-30<=report["sampled"]<=min(at+30,l["expires"]):return False
            if report["status"] not in ("ok","error") or not isinstance(report["records"],list) or len(report["records"])>200 or (report["status"]=="error" and report["records"]):return False
            rows=[observation(r) for r in report["records"]]
            if any(r["platform"] not in PLATFORMS[platform] for r in rows) or len({(r["platform"],r["product"],r["version"]) for r in rows})!=len(rows):return False
            raw=encode(rows)
            if len(raw.encode())>100000:return False
            prev=self.db.execute("SELECT * FROM agent_inventory_reports WHERE agent=?",(aid,)).fetchone()
            if prev and prev["zone_id"]==z and prev["revision"]==policy["revision"] and (prev["sample_id"]==report["sample_id"] or prev["sampled"]>=report["sampled"] or at-prev["received"]<300):return False
            self.db.execute("INSERT OR REPLACE INTO agent_inventory_reports VALUES(?,?,?,?,?,?,?,?)",(aid,z,policy["revision"],report["sample_id"],report["sampled"],at,report["status"],raw))
            return True
        except (ValueError,TypeError,KeyError,OverflowError):return False
    def agent_inventory_snapshot(self,z,at,limit):
        policy=self.agent_inventory_policy(z);items=[];summary=collections.Counter();reports=[]
        if not policy["enabled"]:return items,dict(summary),reports
        feed=self.security_feed(z);ix=advisory_index(feed.get("software",[]));kev=set(feed["kev"])
        for row in self.db.execute("SELECT r.*,a.label FROM agent_inventory_reports r JOIN agents a ON a.id=r.agent AND a.zone_id=r.zone_id WHERE r.zone_id=? AND r.revision=? ORDER BY r.received DESC",(z,policy["revision"])):
            if row["agent"] not in self.agents:continue
            stale=row["received"]<=at-STALE
            summary["agent_inventory_reports"]+=1
            if len(reports)<300:reports.append({"agent":row["agent"],"label":row["label"],"zone_id":z,"received":row["received"],"status":row["status"],"stale":stale})
            groups=collections.defaultdict(list)
            for record in json.loads(row["records"]):groups[(record["platform"],record["product"])].append(record)
            for (platform,product),records in groups.items():
                findings=[f for r in records for f in matches(r,ix,kev)]
                updates=sorted({r["available"] for r in records if r["available"]})
                summary["software_packages"]+=1
                if stale:summary["software_stale"]+=1
                else:
                    summary["software_candidates"]+=len(findings);summary["software_kev"]+=sum(f["kev"] for f in findings);summary["software_updates"]+=bool(updates)
                if len(items)<limit:items.append({"source_id":row["agent"],"label":row["label"],"zone_id":z,"platform":platform,"product":product,"observed":row["received"],"origin":"agent","versions":[r["version"] for r in records],"available":updates,"candidates":findings[:20],"candidate_total":len(findings),"stale":stale})
        return items,dict(summary),reports
