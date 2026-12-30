"""Bounded opt-in package/receipt inventory and exact reviewed advisory contracts."""
import re
PLATFORMS=("Windows","macOS","Ubuntu","Debian")
CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}")
def text(value,maxlen):
    return isinstance(value,str) and 1<=len(value)<=maxlen and value==value.strip() and value.isprintable()
def observation(row):
    if not isinstance(row,dict) or set(row)!={"platform","product","version","available"} or row["platform"] not in PLATFORMS or not text(row["product"],160) or not text(row["version"],128) or (row["available"] is not None and (row["platform"] not in ("Ubuntu","Debian") or not text(row["available"],128) or row["available"]==row["version"])):
        raise ValueError("Invalid software observation")
    return dict(row)
def advisory(row):
    if not isinstance(row,dict) or set(row)!={"platform","product","version","cve","fixed"} or row["platform"] not in PLATFORMS or not text(row["product"],160) or not text(row["version"],128) or not isinstance(row["cve"],str) or not CVE.fullmatch(row["cve"]) or (row["fixed"] is not None and (not text(row["fixed"],128) or row["fixed"]==row["version"])):
        raise ValueError("Invalid exact software advisory")
    return dict(row)
def key(r):
    return r["platform"],r["product"],r["version"]
def advisory_index(rows):
    out={}
    for row in rows:
        a=advisory(row);k=key(a)
        if any(x["cve"]==a["cve"] for x in out.get(k,[])):raise ValueError("Duplicate software advisory")
        out.setdefault(k,[]).append(a)
    return out
def matches(row,index,kev):
    return [{"code":"software_candidate","risk":80 if a["cve"] in kev else 65,"count":1,"cve":a["cve"],"package":row["product"],"suite":row["platform"],"installed":row["version"],"fixed":a["fixed"],"kev":a["cve"] in kev} for a in index.get(key(row),[])]
