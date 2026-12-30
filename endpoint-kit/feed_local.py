#!/usr/bin/env python3
"""Build a normalized offline feed from explicitly supplied, reviewed local files."""
import argparse,json,pathlib,sys
from integrations import validate_feed,CVE,valid_str
def read(path,maximum):
    p=pathlib.Path(path)
    if not p.is_file() or p.is_symlink():raise ValueError("Expected regular local file")
    with p.open("rb") as f:b=f.read(maximum+1)
    if len(b)>maximum:raise ValueError("File limit")
    return b
def build(kev=None,hashes=None,advisories=None):
    rows={"hashes":[],"kev":[],"advisories":[]}
    if kev:
        catalog=json.loads(read(kev,12_000_000))
        if not isinstance(catalog,dict) or not isinstance(catalog.get("vulnerabilities"),list):raise ValueError("Expected CISA KEV JSON catalog")
        for r in catalog["vulnerabilities"]:
            if not isinstance(r,dict) or not valid_str(r.get("cveID"),CVE):raise ValueError("Invalid KEV record")
            rows["kev"].append(r["cveID"])
    if hashes:rows["hashes"]=[x.strip() for x in read(hashes,50000).decode("ascii").splitlines() if x.strip()]
    if advisories:rows["advisories"]=json.loads(read(advisories,250000))
    return validate_feed(rows)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--kev");p.add_argument("--hashes");p.add_argument("--advisories")
    a=p.parse_args()
    if not any((a.kev,a.hashes,a.advisories)):p.error("Explicit input required")
    try:print(json.dumps(build(a.kev,a.hashes,a.advisories),indent=2))
    except (ValueError,OSError) as exc:print("Feed rejected: "+type(exc).__name__,file=sys.stderr);sys.exit(1)
if __name__=="__main__":main()
