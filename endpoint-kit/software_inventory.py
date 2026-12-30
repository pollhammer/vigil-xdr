"""Current scoped software observations, independent of endpoint command privileges."""
import collections,json
from software_contract import advisory_index,matches,observation
from integrations import encode
MAX_GROUPS=1000
STALE=7*86400
class SoftwareInventory:
    def migrate_software_inventory(self):
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS software_inventory(source_id TEXT NOT NULL, zone_id TEXT NOT NULL, platform TEXT NOT NULL, product TEXT NOT NULL, observed INTEGER NOT NULL, versions TEXT NOT NULL, PRIMARY KEY(source_id,platform,product));
        CREATE INDEX IF NOT EXISTS software_inventory_zone ON software_inventory(zone_id,observed);
        """)
    def software_observe(self,sid,z,records,at):
        grouped=collections.defaultdict(dict)
        for obj in records:
            r=observation(obj)
            # Multiple versions of the same product can coexist.
            grouped[(r["platform"],r["product"])][r["version"]]=r
        for (platform,product),rows in grouped.items():
            self.db.execute("""INSERT INTO software_inventory VALUES(?,?,?,?,?,?) ON CONFLICT(source_id,platform,product) DO UPDATE SET observed=excluded.observed, versions=excluded.versions""",(sid,z,platform,product,at,encode(list(rows.values()))))
        self.db.execute("DELETE FROM software_inventory WHERE source_id=? AND rowid NOT IN (SELECT rowid FROM software_inventory WHERE source_id=? ORDER BY observed DESC,rowid DESC LIMIT ?)",(sid,sid,MAX_GROUPS))
    def software_snapshot_zone(self,z,at,limit=300):
        feed=self.security_feed(z);ix=advisory_index(feed.get("software",[]));kev=set(feed["kev"])
        items=[];summary=collections.Counter()
        for row in self.db.execute("SELECT i.*,s.label,s.expires FROM software_inventory i JOIN integration_sources s ON s.id=i.source_id WHERE i.zone_id=? ORDER BY observed DESC,source_id,platform,product",(z,)):
            entry=dict(row);versions=json.loads(entry.pop("versions"))
            stale=entry["observed"]<=at-STALE or entry["expires"]<=at
            findings=[f for r in versions for f in matches(r,ix,kev)]
            updates=[r["available"] for r in versions if r["available"]]
            summary["software_packages"]+=1
            if stale:summary["software_stale"]+=1
            else:
                summary["software_candidates"]+=len(findings)
                summary["software_kev"]+=sum(f["kev"] for f in findings)
                summary["software_updates"]+=bool(updates)
            if len(items)<limit:
                entry.update({"stale":stale,"versions":[r["version"] for r in versions],"available":sorted(set(updates)),"candidates":findings[:20],"candidate_total":len(findings)})
                items.append(entry)
        automatic,counts,_=self.agent_inventory_snapshot(z,at,max(0,limit-len(items)))
        items.extend(automatic);summary.update(counts)
        return items,dict(summary)
