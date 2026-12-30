#!/usr/bin/env python3
"""Explicit local read-only collector; prepare metadata, then send through strict PQ TLS."""
import argparse,collections,json,os,pathlib,platform,re,secrets,stat,subprocess,sys,urllib.request,urllib.parse
from pq_tls import check_runtime,client_context
from ai_telemetry import normalize as normalize_ai

MAX_LINES=20000
MAX_FILE=1_000_000
KINDS=("defender","audit","syslog","ai","hash","debian","software")
IDS=(1116,1117,1118,5001,5007)
def lines(stream):
    for i in range(MAX_LINES+1):
        raw=stream.readline(16385)
        if not raw:return
        if i>=MAX_LINES or len(raw)>16384 or not raw.endswith("\n"):raise ValueError("Incomplete or oversized input; provide bounded complete lines")
        yield raw.rstrip("\r\n")
def audit_records(rows):
    counts=collections.Counter()
    for line in rows:
        # Only selected audit types and explicitly reported results; never export the raw log.
        if re.match(r"^type=USER_LOGIN\s",line) and re.search(r"\bres=failed(?:\s|['\"]|$)",line):counts["login_failed"]+=1
        elif re.match(r"^type=CONFIG_CHANGE\s",line) and re.search(r"\bres=(?:yes|success|1)(?:\s|['\"]|$)",line):counts["config_changed"]+=1
    return [{"event":k,"count":v} for k,v in sorted(counts.items())]
def syslog_records(rows):
    counts=collections.Counter()
    for line in rows:
        m=re.match(r"^<(0|[1-9][0-9]{0,2})>1 ",line)
        if not m or int(m[1])>191:raise ValueError("Expected RFC5424 header with valid PRI")
        counts[divmod(int(m[1]),8)]+=1
    return [{"facility":f,"severity":s,"count":n} for (f,s),n in sorted(counts.items())]
def defender_records(ids):
    counts=collections.Counter()
    for n in ids:
        if type(n) is not int or n not in IDS:raise ValueError("Unexpected Defender event ID")
        counts[n]+=1
    return [{"event_id":k,"count":v} for k,v in sorted(counts.items())]
def defender(minutes):
    if platform.system()!="Windows":raise ValueError("Defender collector requires Windows")
    if type(minutes) is not int or not 1<=minutes<=60:raise ValueError("Minutes must be 1–60")
    cmd="$ErrorActionPreference='Stop'; try { @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';ID=1116,1117,1118,5001,5007;StartTime=(Get-Date).AddMinutes(-"+str(minutes)+")} -MaxEvents 2001 | Select-Object -ExpandProperty Id) | ConvertTo-Json -Compress } catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { '[]' } else { throw } }"
    r=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",cmd],capture_output=True,text=True,timeout=20,check=True)
    data=json.loads(r.stdout or "[]");data=data if isinstance(data,list) else [data]
    if len(data)>2000:raise ValueError("Too many records; shorten time window")
    return defender_records(data)
def debian(selected):
    if platform.system()!="Linux":raise ValueError("Debian collector requires Linux")
    osrel=dict(line.split("=",1) for line in pathlib.Path("/etc/os-release").read_text().splitlines() if "=" in line)
    suite=osrel.get("VERSION_CODENAME","").strip('"')
    if osrel.get("ID","").strip('"')!="debian" or suite not in ("bookworm","trixie","forky","bullseye"):raise ValueError("Supported Debian suite required")
    if not 1<=len(selected)<=200 or any(not re.fullmatch(r"[a-z0-9][a-z0-9+.-]{0,99}",x) for x in selected):raise ValueError("Explicit source package allowlist required")
    # Read-only local inventory; export only exactly approved source packages.
    data=subprocess.run(["/usr/bin/dpkg-query","-W","-f=${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n"],capture_output=True,text=True,check=True,timeout=15).stdout
    if len(data)>4_000_000:raise ValueError("Local inventory limit")
    out=set()
    for line in data.splitlines():
        status,name,ver=line.split("\t")
        if status.startswith("ii") and name in selected:out.add((name,ver))
    return [{"suite":suite,"package":n,"version":v} for n,v in sorted(out)]
def read_json(path,secret=False):
    p=pathlib.Path(path)
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or p.is_symlink() or st.st_size>MAX_FILE:raise ValueError("Expected bounded regular file")
    if secret and os.name!="nt" and st.st_mode&0o077:raise ValueError("Profile must have private permissions (0600)")
    with p.open("rb") as f:raw=f.read(MAX_FILE+1)
    if len(raw)>MAX_FILE:raise ValueError("File limit")
    return json.loads(raw)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError("Collector redirects forbidden")
def send(profile,batch):
    if not isinstance(profile,dict) or set(profile)!={"origin","ca_pem","token","kind","id","expires"} or profile["kind"] not in KINDS:raise ValueError("Invalid collector profile")
    if not isinstance(profile["token"],str) or not re.fullmatch(r"vig_src_[A-Za-z0-9_-]{48}",profile["token"]):raise ValueError("Invalid collector token")
    u=urllib.parse.urlsplit(profile["origin"])
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.path not in ("","/") or u.query or u.fragment or not u.port:raise ValueError("HTTPS origin with explicit port required")
    check_runtime(pathlib.Path(__file__).with_name("pq-openssl.cnf"))
    ctx=client_context(profile["ca_pem"])
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ctx))
    raw=json.dumps(batch,separators=(",",":"),allow_nan=False).encode()
    if len(raw)>MAX_FILE:raise ValueError("Batch limit")
    req=urllib.request.Request(profile["origin"].rstrip("/")+"/api/collector/ingest",data=raw,headers={"Authorization":"Bearer "+profile["token"],"Content-Type":"application/json"})
    with opener.open(req,timeout=15) as response:
        result=json.loads(response.read(4097))
        if not isinstance(result,dict) or result.get("accepted") is not True:raise ValueError("Collector report not accepted")
        return result
def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="op",required=True)
    p=sub.add_parser("prepare");p.add_argument("kind",choices=KINDS);p.add_argument("--minutes",type=int,default=5);p.add_argument("--packages",nargs="*",default=[])
    s=sub.add_parser("send");s.add_argument("--profile",required=True);s.add_argument("--batch",required=True)
    r=sub.add_parser("listen");r.add_argument("--profile",required=True);r.add_argument("--port",type=int,default=5514)
    args=parser.parse_args()
    try:
        if args.op=="send":print(json.dumps(send(read_json(args.profile,True),read_json(args.batch))));return
        if args.op=="listen":
            from syslog_receiver import listen
            listen(read_json(args.profile,True),args.port,send);return
        kind=args.kind
        if kind=="defender":records=defender(args.minutes)
        elif kind=="debian":records=debian(args.packages)
        elif kind=="software":
            from software_local import collect
            records=collect(args.packages)
        elif kind=="audit":records=audit_records(lines(sys.stdin))
        elif kind=="syslog":records=syslog_records(lines(sys.stdin))
        elif kind=="ai":
            records=[]
            for line in lines(sys.stdin):
                obj=json.loads(line)
                if not normalize_ai(obj):raise ValueError("Invalid AI observation")
                records.append(obj)
        else:
            records=[]
            for line in lines(sys.stdin):
                if not re.fullmatch(r"[a-f0-9]{64}",line):raise ValueError("Expected SHA256 hex digest")
                records.append({"sha256":line})
        if not records:raise ValueError("No matching observations; no empty batch sent")
        if len(records)>200 or any(r.get("count",1)>10000 for r in records):raise ValueError("Batch too large; split locally")
        print(json.dumps({"batch_id":secrets.token_hex(16),"records":records},separators=(",",":"),allow_nan=False))
    except (ValueError,OSError,subprocess.SubprocessError,RuntimeError) as exc:
        # Never print raw logs, profile contents, token or response body.
        print("Collector failed: "+type(exc).__name__+"; check local input, permissions, profile and PQ endpoint",file=sys.stderr);sys.exit(1)
if __name__=="__main__":main()
