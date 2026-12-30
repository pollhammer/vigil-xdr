"""Fixed public CISA KEV feed; executed separately from private PQ TLS listener."""
import json,re,ssl,urllib.request
from datetime import date
from integrations import CVE,valid_str,MAX_KEV
URL="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_BYTES=12_000_000
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError("Catalog redirects disabled")
def parse_catalog(raw):
    obj=json.loads(raw)
    if not isinstance(obj,dict):raise ValueError("Invalid catalog")
    rows=obj.get("vulnerabilities");released=obj.get("dateReleased")
    if not isinstance(rows,list) or not 1<=len(rows)<=MAX_KEV or type(obj.get("count")) is not int or obj["count"]!=len(rows) or not isinstance(released,str) or not re.match(r"^\d{4}-\d{2}-\d{2}T",released):raise ValueError("Invalid catalog metadata")
    day=date.fromisoformat(released[:10]).isoformat()
    ids=[r.get("cveID") if isinstance(r,dict) else None for r in rows]
    if any(not valid_str(c,CVE) for c in ids) or len(set(ids))!=len(ids):raise ValueError("Invalid catalog IDs")
    return {"kev":sorted(ids),"catalog_date":day}
def fetch():
    ctx=ssl.create_default_context();ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ctx))
    with opener.open(urllib.request.Request(URL,headers={"Accept":"application/json","User-Agent":"Vigilyn-XDR/0.20"}),timeout=15) as response:
        raw=response.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:raise ValueError("Catalog size")
    return parse_catalog(raw)
if __name__=="__main__":print(json.dumps(fetch()))
