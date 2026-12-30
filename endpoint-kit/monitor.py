"""Bounded host health, process names only, and locally authorized antivirus scanning."""
import csv,hashlib,io,json,math,os,pathlib,platform,re,shutil,subprocess,time
VERSION="0.21.0"
def platform_name():return "macOS" if platform.system()=="Darwin" else platform.system()
def integrity_digest(root=None):
    root=pathlib.Path(root or pathlib.Path(__file__).parent);h=hashlib.sha256()
    for name in ("agent.py","monitor.py","pq_tls.py","pq-openssl.cnf","agent_update.py"):
        h.update(name.encode()+b"\x00");h.update((root/name).read_bytes())
    return h.hexdigest()
def bounded(args,timeout=12):
    r=subprocess.run(args,capture_output=True,text=True,errors="replace",timeout=timeout,shell=False,check=True)
    return r.stdout
def pct(x):
    try:v=float(x);return round(max(0,min(100,v)),1) if math.isfinite(v) else None
    except (ValueError,TypeError):return None
def process_rows_unix():
    text=bounded(["ps","-axo","pid=,pcpu=,pmem=,comm="])
    rows=[]
    for line in text.splitlines():
        p=line.strip().split(None,3)
        if len(p)!=4 or not p[0].isdigit():continue
        rows.append({"pid":int(p[0]),"name":pathlib.Path(p[3]).name[:100],"cpu_pct":pct(p[1]),"memory_pct":pct(p[2])})
    return sorted(rows,key=lambda x:x["cpu_pct"] or 0,reverse=True)[:80],len(rows)
def scanner(config):
    if platform.system()=="Windows":return "Microsoft Defender" if shutil.which("powershell.exe") else None
    path=config.get("scan_path")
    # Scanning scope is set locally, never by a remote command or process field.
    if not isinstance(path,str) or not os.path.isabs(path) or not pathlib.Path(path).is_dir():return None
    return "ClamAV" if any(pathlib.Path(x).is_file() for x in ("/usr/bin/clamscan","/usr/local/bin/clamscan","/opt/homebrew/bin/clamscan")) else None
def scanner_run(args,timeout,cancel=None):
    with subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,shell=False) as process:
        end=time.monotonic()+timeout
        while process.poll() is None:
            if (cancel and cancel.is_set()) or time.monotonic()>=end:
                process.terminate()
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:process.kill();process.wait()
                raise subprocess.TimeoutExpired(args,timeout)
            time.sleep(.25)
        return process.returncode
def remediation_scope(config,state_dir):
    """Only explicit opt-in, an unprivileged account, and a private agent-owned inbox."""
    if config.get("remediation_allowed") is not True or os.name=="nt" or os.geteuid()==0 or scanner(config)!="ClamAV":return None
    try:
        base=pathlib.Path(state_dir).resolve();root=base/"scan-inbox";quarantine=base/"quarantine"
        configured=pathlib.Path(config["scan_path"])
        if configured!=root or configured.resolve()!=root or root.is_symlink() or not root.is_dir():return None
        for d in (base,root):
            st=d.stat()
            if st.st_uid!=os.geteuid() or st.st_mode & 0o077:return None
        if quarantine.exists():
            if quarantine.is_symlink() or not quarantine.is_dir() or quarantine.stat().st_uid!=os.geteuid() or quarantine.stat().st_mode & 0o077:return None
        return root,quarantine
    except (OSError,ValueError,TypeError,KeyError):return None
def stop_verified_processes(config,quarantined):
    """Linux-only graceful stop, never an arbitrary remote PID. Match the exact quarantined inode."""
    if config.get("stop_confirmed_processes") is not True or platform.system()!="Linux" or os.geteuid()==0:return 0
    import signal
    if not hasattr(os,"pidfd_open") or not hasattr(signal,"pidfd_send_signal"):return 0
    identities=set()
    for path in quarantined:
        try:
            if path.is_file() and not path.is_symlink():
                st=path.stat();identities.add((st.st_dev,st.st_ino))
        except OSError:pass
    if not identities:return 0
    count=0;deadline=time.monotonic()+3
    for p in pathlib.Path("/proc").iterdir():
        if time.monotonic()>=deadline or count>=10:break
        if not p.name.isdigit():continue
        pid=int(p.name)
        if pid<=1 or pid in (os.getpid(),os.getppid()):continue
        fd=None
        try:
            if p.stat().st_uid!=os.geteuid():continue
            fd=os.pidfd_open(pid,0)
            st=(p/"exe").stat()
            if (st.st_dev,st.st_ino) not in identities:continue
            # Recheck ownership and inode, then signal through the pidfd to avoid PID reuse.
            st2=(p/"exe").stat()
            if p.stat().st_uid!=os.geteuid() or (st2.st_dev,st2.st_ino)!=(st.st_dev,st.st_ino):continue
            signal.pidfd_send_signal(fd,signal.SIGTERM);count+=1
        except (OSError,ValueError):pass
        finally:
            if fd is not None:os.close(fd)
    return count
def quick_scan(config,cancel=None,remediate=False,state_dir=None):
    name=scanner(config)
    if not name:return {"status":"scan_unavailable","detail":"Kein lokal freigegebener Virenscanner verfügbar"}
    try:
        if remediate and not remediation_scope(config,state_dir):return {"status":"quarantine_failed","detail":"Lokale Quarantänefreigabe bzw. geschützter Scanbereich fehlt"}
        if name=="Microsoft Defender":
            # Use Defender's own policy. A successfully submitted scan is not a clean verdict.
            rc=scanner_run(["powershell.exe","-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; Start-MpScan -ScanType QuickScan"],600,cancel)
            if rc:raise RuntimeError("Defender refused scan")
            return {"status":"scan_requested","detail":"Defender-Schnellscan angefordert/ausgeführt; endgültiges Ergebnis in Windows-Sicherheit prüfen"}
        exe=next(x for x in ("/usr/bin/clamscan","/usr/local/bin/clamscan","/opt/homebrew/bin/clamscan") if pathlib.Path(x).is_file())
        root=str(pathlib.Path(config["scan_path"]).resolve())
        args=[exe,"--recursive","--infected","--no-summary","--follow-dir-symlinks=0","--follow-file-symlinks=0","--max-filesize=50M","--max-scansize=100M"]
        if remediate:
            scope=remediation_scope(config,state_dir)
            if not scope:return {"status":"quarantine_failed","detail":"Lokaler Scanbereich nicht mehr freigegeben"}
            root,quarantine=scope;quarantine.mkdir(mode=0o700,exist_ok=True)
            before={p.name for p in quarantine.iterdir() if p.is_file() and not p.is_symlink()}
            rc=scanner_run([*args,"--move="+str(quarantine),str(root)],300,cancel)
            after={p.name for p in quarantine.iterdir() if p.is_file() and not p.is_symlink()}
            moved=len(after-before)
            if moved:
                stopped=stop_verified_processes(config,[quarantine/n for n in after-before])
                return {"status":"quarantine_reported","detail":f"{moved} neue Datei(en) in Quarantäne; {stopped} exakt zugeordnete Prozess(e) mit Stoppanforderung; Vollständigkeit lokal prüfen"}
            if rc==0:return {"status":"scan_clean","detail":"Beim Kontrollscan kein weiterer Fund"}
            return {"status":"quarantine_failed","detail":"Keine neue Datei im Quarantäneordner; Scanner und lokale Schreibrechte prüfen"}
        rc=scanner_run([*args,root],300,cancel)
        return {"status":"scan_detected","detail":"ClamAV hat mindestens einen Fund gemeldet; keine ManPoll-Dateilöschung"} if rc==1 else {"status":"scan_clean","detail":"ClamAV: keine Funde im begrenzten, zugänglichen Scanbereich"} if rc==0 else {"status":"scan_failed","detail":"ClamAV meldet Scanfehler; Signaturen und lokale Leserechte prüfen"}
    except subprocess.TimeoutExpired:return {"status":"scan_cancelled" if cancel and cancel.is_set() else "scan_failed","detail":"Scannerprozess abgebrochen" if cancel and cancel.is_set() else "Scanner hat das Zeitlimit überschritten"}
    except Exception:return {"status":"scan_failed","detail":"Scanner nicht ausführbar oder lokale Berechtigung verweigert"}
def inventory():
    import socket,sys
    system=platform.system();rows=[];uptime=None
    try:
        if system=="Linux":
            uptime=float(pathlib.Path("/proc/uptime").read_text().split()[0])
            out=bounded(["systemctl","list-units","--type=service","--all","--plain","--no-legend","--no-pager"],timeout=8)
            for line in out.splitlines()[:80]:
                parts=line.split(None,4)
                if len(parts)>=4:rows.append({"name":parts[0],"status":parts[2]})
        elif system=="Darwin":
            out=bounded(["/bin/launchctl","list"],timeout=8)
            for line in out.splitlines()[1:81]:
                parts=line.split(None,2)
                if len(parts)==3:rows.append({"name":parts[2],"status":"running" if parts[0]!="-" else "not running"})
        elif system=="Windows":
            out=bounded(["powershell.exe","-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; @(Get-Service | Select-Object -First 80 Name,@{Name='State';Expression={$_.Status.ToString()}}) | ConvertTo-Json -Compress"],timeout=12)
            items=json.loads(out);items=items if isinstance(items,list) else [items]
            rows=[{"name":str(x.get("Name","")),"status":str(x.get("State",""))} for x in items[:80] if isinstance(x,dict)]
    except Exception:pass
    return {"os":platform_name()+" "+platform.release(),"architecture":platform.machine(),"hostname":socket.gethostname()[:100],"python":platform.python_version(),"cores":os.cpu_count() or 0,"uptime_seconds":uptime,"services":rows,"sampled_at":int(time.time())}
class Monitor:
    def __init__(self,config,state_dir=None):self.cfg=config;self.state_dir=state_dir;self.previous=None;self.last=0;self.data={};self.inv=None
    def collect_inventory(self):
        self.inv=inventory();return self.snapshot(force=True)
    def snapshot(self,force=False):
        if not force and self.data and time.monotonic()-self.last<30:return self.data
        self.last=time.monotonic();cpu=mem=disk=None;rows=[];count=0
        system=platform.system()
        try:
            u=shutil.disk_usage(pathlib.Path(__file__).anchor or "/");disk=pct(100*u.used/u.total)
        except Exception:pass
        if system=="Linux":
            try:
                fields=[int(x) for x in pathlib.Path("/proc/stat").read_text().splitlines()[0].split()[1:9]];curr=(sum(fields),sum(fields[3:5]))
                if self.previous:
                    total=curr[0]-self.previous[0];idle=curr[1]-self.previous[1]
                    if total>0:cpu=pct(100*(total-idle)/total)
                self.previous=curr
                m={k.split(":")[0]:int(k.split()[1]) for k in pathlib.Path("/proc/meminfo").read_text().splitlines() if len(k.split())>=2}
                mem=pct(100*(m["MemTotal"]-m["MemAvailable"])/m["MemTotal"])
            except Exception:pass
        if system=="Darwin":
            try:
                # The second top sample reports actual interval CPU utilization.
                out=bounded(["/usr/bin/top","-l","2","-n","0","-s","1"],timeout=8)
                match=re.findall(r"CPU usage:.*?([0-9.]+)% idle",out)
                if match:cpu=pct(100-float(match[-1]))
                ram=int(bounded(["/usr/sbin/sysctl","-n","hw.memsize"]).strip())
                vm=bounded(["/usr/bin/vm_stat"]);page=int(re.search(r"page size of (\d+) bytes",vm).group(1))
                free=sum(int(m.group(1).replace(".","")) for m in re.finditer(r"Pages (?:free|inactive|speculative):\s*([0-9.]+)",vm))
                mem=pct(100*(ram-free*page)/ram)
            except Exception:pass
        if system in ("Linux","Darwin"):
            try:rows,count=process_rows_unix()
            except Exception:pass
        if system=="Windows":
            try:
                script="$ErrorActionPreference='Stop'; $o=Get-CimInstance Win32_OperatingSystem; $c=Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average; $p=@(Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 80 Id,ProcessName,WorkingSet64,CPU); @{cpu=$c.Average; mem=100*($o.TotalVisibleMemorySize-$o.FreePhysicalMemory)/$o.TotalVisibleMemorySize; count=(Get-Process).Count; proc=$p} | ConvertTo-Json -Compress -Depth 3"
                d=json.loads(bounded(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],timeout=15))
                cpu=pct(d.get("cpu"));mem=pct(d.get("mem"));count=int(d.get("count",0));rows=[{"pid":x["Id"],"name":str(x["ProcessName"])[:100],"memory_mb":round(x.get("WorkingSet64",0)/1048576,1),"cpu_seconds":round(x["CPU"],1) if isinstance(x.get("CPU"),(int,float)) else None} for x in d.get("proc",[])[:80]]
            except Exception:pass
        try:digest=integrity_digest()
        except Exception:digest=None
        self.data={"inventory":self.inv,"remediation_ready":bool(remediation_scope(self.cfg,self.state_dir)),"remediation_auto_allowed":self.cfg.get("auto_remediation_allowed") is True,"version":VERSION,"cpu_pct":cpu,"memory_pct":mem,"disk_pct":disk,"process_count":count,"processes":rows,"scanner":scanner(self.cfg),"integrity":digest,"service_mode":bool(self.cfg.get("service_mode")),"sampled_at":int(time.time())}
        return self.data

# Optional privacy-minimized service sensors. These permissions are local upper
# bounds; the controller can only enable a subset via a short-lived PQ lease.
SENSOR_FEATURES=("auth","files","integrity","network","processes","yara")
SENSOR_STATES=("ok","warming_up","local_disabled","unavailable","not_supported","limited")
SENSOR_INTERVAL=30
SENSOR_LEASE_SECONDS=180
SENSOR_MAX=4096
SENSOR_YARA_IDS=("vigilyn_lab_canary","vigilyn_script_download_exec_indicators","vigilyn_process_injection_indicators")
# Same original rule text as vigilyn-preview.yar; embedded to preserve the
# independently verified five-file signed update format.
SENSOR_YARA_RULES="""rule vigilyn_lab_canary {
 strings: $marker = "VIGILYN_LOCAL_DETECTION_CANARY_2026"
 condition: $marker
}
rule vigilyn_script_download_exec_indicators {
 strings:
 $decode = "FromBase64String" nocase ascii wide
 $download = "DownloadString" nocase ascii wide
 $execute = "Invoke-Expression" nocase ascii wide
 condition: all of them
}
rule vigilyn_process_injection_indicators {
 strings:
 $open = "OpenProcess" ascii wide
 $write = "WriteProcessMemory" ascii wide
 $alloc = "VirtualAllocEx" ascii wide
 $thread = "CreateRemoteThread" ascii wide
 condition: all of them
}
"""
class SensorLimit(ValueError):pass

def sensor_profile(config):
    raw=config.get("sensor_profile")
    if not isinstance(raw,dict):return {}
    return {k:raw.get(k) is True for k in SENSOR_FEATURES}

def sensor_directory(config):
    raw=config.get("sensor_profile")
    if not isinstance(raw,dict) or not isinstance(raw.get("directory"),str):return None
    p=pathlib.Path(raw["directory"])
    try:
        # Refuse filesystem root, junctions/symlink paths and accidental relative paths.
        if not p.is_absolute() or p.parent==p or p.resolve(strict=True)!=p or p.is_symlink() or not p.is_dir():return None
        return p
    except (OSError,ValueError,RuntimeError):return None

def sensor_files(path):
    import stat
    before=path.stat()
    if path.is_symlink() or path.resolve(strict=True)!=path:raise ValueError("Invalid directory")
    result={}
    with os.scandir(path) as items:
        for i,e in enumerate(items):
            if i>=SENSOR_MAX:raise SensorLimit("Directory entry limit")
            # Windows DirEntry.stat() does not supply file identity or link count.
            try:st=os.stat(e.path,follow_symlinks=False) if os.name=="nt" else e.stat(follow_symlinks=False)
            except FileNotFoundError:continue
            if getattr(st,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0):continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or not st.st_ino:continue
            result[(st.st_dev,st.st_ino)]=(e.name,pathlib.Path(e.name).suffix.casefold(),st.st_size,st.st_mtime_ns)
    after=path.stat()
    if (before.st_dev,before.st_ino)!=(after.st_dev,after.st_ino):raise ValueError("Directory changed")
    return (before.st_dev,before.st_ino),result

def sensor_diff(before,after):
    if before[0]!=after[0]:raise ValueError("Directory changed")
    old,new=before[1],after[1]
    known={v[1] for v in old.values()}
    names=[v[0] for k,v in new.items() if old.get(k)!=v]
    renamed=sum(old[k][0]!=new[k][0] and old[k][1]!=new[k][1] and bool(new[k][1]) and new[k][1] not in known for k in old.keys()&new.keys())
    return {"entries":len(new),"changed":len(names),"unusual_renames":renamed},sorted(names)

def sensor_pids():
    system=platform.system()
    if system=="Linux":
        ids=set()
        with os.scandir("/proc") as rows:
            for e in rows:
                if e.name.isdigit():
                    ids.add(int(e.name))
                    if len(ids)>SENSOR_MAX:raise SensorLimit("Process limit")
        return ids
    if system=="Darwin":out=bounded(["/bin/ps","-axo","pid="],timeout=5)
    elif system=="Windows":out=bounded(["powershell.exe","-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; Get-Process | Select-Object -First 4097 -ExpandProperty Id"],timeout=8)
    else:raise NotImplementedError
    ids={int(x.strip()) for x in out.splitlines() if x.strip().isdigit()}
    if not ids:raise ValueError("No visible processes")
    if len(ids)>SENSOR_MAX:raise SensorLimit("Process limit")
    return ids

def sensor_linux_tcp(lines,ipv6=False):
    import ipaddress,sys
    result=set()
    for i,line in enumerate(lines):
        if i>=SENSOR_MAX:raise SensorLimit("TCP row limit")
        fields=line.split()
        if len(fields)<4 or fields[3]!="01":continue
        remote,port=fields[2].split(":");raw=bytes.fromhex(remote)
        if ipv6:
            raw=b"".join(raw[x:x+4][::-1] if sys.byteorder=="little" else raw[x:x+4] for x in range(0,16,4))
        elif sys.byteorder=="little":raw=raw[::-1]
        address=ipaddress.ip_address(raw)
        if isinstance(address,ipaddress.IPv6Address) and address.ipv4_mapped:address=address.ipv4_mapped
        if address.is_global and not address.is_multicast:result.add((fields[1],str(address),int(port,16)))
    return result

def sensor_network():
    import ipaddress
    system=platform.system()
    if system=="Linux":
        result=set()
        for name,ipv6 in (("/proc/net/tcp",False),("/proc/net/tcp6",True)):
            with open(name,encoding="ascii") as f:
                next(f,None);result.update(sensor_linux_tcp(f,ipv6))
        if len(result)>SENSOR_MAX:raise SensorLimit("Combined TCP limit")
        return result
    if system!="Windows":raise NotImplementedError
    command="$ErrorActionPreference='Stop'; @(Get-NetTCPConnection -State Established -ErrorAction Stop | Select-Object -First 4097 LocalAddress,LocalPort,RemoteAddress,RemotePort) | ConvertTo-Json -Compress"
    out=bounded(["powershell.exe","-NoProfile","-NonInteractive","-Command",command],timeout=8)
    records=json.loads(out or "[]");records=records if isinstance(records,list) else [records]
    if len(records)>SENSOR_MAX:raise SensorLimit("TCP limit")
    result=set()
    for r in records:
        a=ipaddress.ip_address(r["RemoteAddress"].split("%")[0])
        if isinstance(a,ipaddress.IPv6Address) and a.ipv4_mapped:a=a.ipv4_mapped
        if a.is_global and not a.is_multicast:result.add((r["LocalAddress"],r["LocalPort"],str(a),r["RemotePort"]))
    return result

def sensor_journal_count(lines,start,end):
    count=0
    for i,line in enumerate(lines):
        if i>=201:raise SensorLimit("Journal limit")
        r=json.loads(line)
        stamp=int(r.get("__REALTIME_TIMESTAMP","0"))/1e6
        m=r.get("MESSAGE","")
        if start<=stamp<end and isinstance(m,str) and m.startswith(("Failed password for ","Failed publickey for ")):count+=1
    return count

def sensor_auth(start,end):
    system=platform.system()
    if system=="Linux":
        exe="/usr/bin/journalctl"
        if not pathlib.Path(exe).is_file():raise NotImplementedError
        r=subprocess.run([exe,"--system","--no-pager","-o","json","-n","201","--since","@"+str(start),"--until","@"+str(end),"_COMM=sshd","+","_COMM=sshd-session"],capture_output=True,text=True,errors="replace",timeout=6,check=True)
        if r.stderr.strip() or len(r.stdout)>2_000_000:raise ValueError("Journal not fully available")
        rows=r.stdout.splitlines()
        if len(rows)>=201:raise SensorLimit("Journal limit")
        return sensor_journal_count(rows,start,end)
    if system=="Windows":
        # Fixed event ID and time range; only the count leaves PowerShell.
        script="$ErrorActionPreference='Stop'; $s=[DateTimeOffset]::FromUnixTimeSeconds("+str(int(start))+").LocalDateTime; $e=[DateTimeOffset]::FromUnixTimeSeconds("+str(int(end))+").LocalDateTime; try { $a=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=$s;EndTime=$e} -MaxEvents 201 -ErrorAction Stop | Where-Object {$_.TimeCreated -lt $e}); $a.Count } catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { 0 } else { throw } }"
        count=int(bounded(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],timeout=8).strip())
        if count>=201:raise SensorLimit("Event log limit")
        return count
    raise NotImplementedError

def sensor_yara(path,names,identity=None):
    import stat,tempfile
    if platform.system()=="Windows":raise NotImplementedError
    exe=next((x for x in ("/usr/bin/yara","/usr/local/bin/yara","/opt/homebrew/bin/yara") if pathlib.Path(x).is_file()),None)
    if not exe:raise NotImplementedError
    if path.resolve(strict=True)!=path or path.is_symlink():raise ValueError("Invalid directory")
    hits=set();scanned=0;limited=len(names)>3
    with tempfile.TemporaryDirectory(prefix="vigilyn-sensor-") as name:
        tmp=pathlib.Path(name);rules=tmp/"rules.yar";rules.write_text(SENSOR_YARA_RULES)
        # Bind the directory descriptor: child files cannot escape through a swapped parent.
        dfd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            actual=(os.fstat(dfd).st_dev,os.fstat(dfd).st_ino)
            if actual!=(path.stat().st_dev,path.stat().st_ino) or identity is not None and actual!=identity:raise ValueError("Directory changed")
            for n in names[:3]:
                if pathlib.Path(n).name!=n or n in (".",".."):raise ValueError("Invalid name")
                try:
                    fd=os.open(n,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dfd)
                    with os.fdopen(fd,"rb") as f:
                        st=os.fstat(f.fileno())
                        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>2*1024*1024:limited=True;continue
                        data=f.read(2*1024*1024+1)
                        if len(data)>2*1024*1024:limited=True;continue
                    target=tmp/"sample";target.write_bytes(data)
                    r=subprocess.run([exe,"-a","3",str(rules),str(target)],capture_output=True,timeout=5,check=True)
                    for line in r.stdout.decode("utf-8").splitlines():
                        rule=line.split(" ",1)[0]
                        if rule not in SENSOR_YARA_IDS:raise ValueError("Unknown rule")
                        hits.add(rule)
                    scanned+=1
                except (OSError,subprocess.SubprocessError,ValueError):limited=True
        finally:os.close(dfd)
    return {"scanned":scanned,"matches":sorted(hits)},limited

class SensorSampler:
    """One bounded sample per cycle. No raw process IDs, endpoints or filenames leave."""
    def __init__(self,config):
        self.config=config;self.local=sensor_profile(config);self.prior={};self.auth_end=None
    def collect(self,features,at=None):
        at=int(time.time()) if at is None else int(at)
        results={};filedata=None;names=None;filestatus="unavailable"
        active=set(features)
        if any(f in active and self.local.get(f) for f in ("files","yara")):
            try:
                directory=sensor_directory(self.config)
                if directory is None:raise ValueError("Locally approved directory required")
                curr=sensor_files(directory);old=self.prior.get("files");self.prior["files"]=curr
                if old is None:filestatus="warming_up";filedata={"entries":len(curr[1]),"changed":0,"unusual_renames":0}
                else:filedata,names=sensor_diff(old,curr);filestatus="ok"
            except SensorLimit:filestatus="limited";self.prior.pop("files",None)
            except Exception:self.prior.pop("files",None)
        for f in features:
            if not self.local.get(f):results[f]={"status":"local_disabled"};continue
            try:
                if f=="files":
                    results[f]={"status":filestatus,**(filedata or {})};continue
                if f=="yara":
                    if names is None:results[f]={"status":filestatus};continue
                    data,limited=sensor_yara(directory,names,curr[0])
                    results[f]={"status":"limited" if limited else "ok",**data};continue
                if f in ("processes","network"):
                    current=sensor_pids() if f=="processes" else sensor_network()
                    old=self.prior.get(f);self.prior[f]=current
                    results[f]={"status":"warming_up" if old is None else "ok","visible":len(current),"new":0 if old is None else len(current-old)};continue
                if f=="auth":
                    start=max(at-120,self.auth_end if self.auth_end is not None else at-SENSOR_INTERVAL)
                    self.auth_end=at
                    if start>=at:results[f]={"status":"warming_up"};continue
                    results[f]={"status":"ok","failures":sensor_auth(start,at)};continue
                if f=="integrity":
                    current=integrity_digest();old=self.prior.setdefault(f,current)
                    results[f]={"status":"ok","changed":int(current!=old)};continue
            except NotImplementedError:results[f]={"status":"not_supported"}
            except SensorLimit:results[f]={"status":"limited"};self.prior.pop(f,None)
            except Exception:results[f]={"status":"unavailable"};self.prior.pop(f,None)
        return results


# Allowlist-only software collection shared with the manual collector.
import plistlib
def software_text(value,maxlen):
    return isinstance(value,str) and 1<=len(value)<=maxlen and value==value.strip() and value.isprintable()
def software_observation(row):
    if not software_text(row["product"],160) or not software_text(row["version"],128):raise ValueError("Invalid local software observation")
    return row
software_LINUX_NAME=re.compile(r"[a-z0-9][a-z0-9+.-]{0,99}(?::[a-z0-9][a-z0-9-]{0,29})?")
software_MAC_NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}")
def software_allowlist(selected):
    if not isinstance(selected,list) or not 1<=len(selected)<=50 or any(not software_text(x,160) for x in selected) or len(set(selected))!=len(selected):
        raise ValueError("Explicit unique software_allowlist of 1–50 products required")
    return set(selected)
def software_linux_rows(selected,system):
    if any(not software_LINUX_NAME.fullmatch(x) for x in selected):raise ValueError("Invalid Debian/Ubuntu package name")
    env=dict(os.environ,LC_ALL="C")
    # Read installed binary versions; no apt update, and no shell.
    proc=subprocess.run(["/usr/bin/dpkg-query","-W","-f=${db:Status-Abbrev}\t${binary:Package}\t${Version}\n",*sorted(selected)],capture_output=True,software_text=True,timeout=12,env=env)
    if proc.returncode not in (0,1) or len(proc.stdout)>500_000:raise ValueError("Package query failed")
    out=[]
    for line in proc.stdout.splitlines():
        bits=line.split("\t")
        if len(bits)!=3:continue
        status,name,ver=bits
        # An explicitly requested unqualified binary name may be architecture-qualified in dpkg.
        if not software_LINUX_NAME.fullmatch(name) or not status.startswith("ii") or (name not in selected and name.split(":")[0] not in selected):continue
        candidate=None
        try:
            p=subprocess.run(["/usr/bin/apt-cache","policy",name],capture_output=True,software_text=True,timeout=3,env=env)
            m=re.search(r"^\s*Candidate:\s*(\S+)\s*$",p.stdout,re.M)
            if p.returncode==0 and m and m[1]!="(none)" and software_text(m[1],128) and subprocess.run(["/usr/bin/dpkg","--compare-versions",ver,"lt",m[1]],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=2).returncode==0:
                candidate=m[1]
        except (OSError,subprocess.SubprocessError):pass
        out.append(software_observation({"platform":system,"product":name,"version":ver,"available":candidate}))
    return out
def software_windows_rows(selected):
    import winreg
    out=[]
    # Only machine-level uninstall display name and version; never execute uninstall strings or WMI MSI repair.
    for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
        try:root=winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",0,winreg.KEY_READ|view)
        except OSError:continue
        with root:
            count=winreg.QueryInfoKey(root)[0]
            if count>10000:raise ValueError("Registry entry limit")
            for i in range(count):
                try:
                    with winreg.OpenKey(root,winreg.EnumKey(root,i)) as sub:
                        name,_=winreg.QueryValueEx(sub,"DisplayName")
                        if not isinstance(name,str) or name not in selected:continue
                        ver,_=winreg.QueryValueEx(sub,"DisplayVersion")
                        if not software_text(ver,128):continue
                        out.append(software_observation({"platform":"Windows","product":name,"version":ver,"available":None}))
                except OSError:continue
    return out
def software_mac_rows(selected):
    if any(not software_MAC_NAME.fullmatch(x) for x in selected):raise ValueError("Exact package receipt identifiers required")
    out=[]
    for pkg in sorted(selected):
        p=subprocess.run(["/usr/sbin/pkgutil","--pkg-info-plist",pkg],capture_output=True,timeout=3)
        if p.returncode!=0:continue
        if len(p.stdout)>100000:raise ValueError("Receipt limit")
        data=plistlib.loads(p.stdout);version=data.get("pkg-version")
        if data.get("pkgid")==pkg and software_text(version,128):out.append(software_observation({"platform":"macOS","product":pkg,"version":version,"available":None}))
    return out
def software_collect(selected):
    selected=software_allowlist(selected)
    osname=platform.system()
    if osname=="Linux":
        distro=platform.freedesktop_os_release().get("ID")
        if distro not in ("debian","ubuntu"):raise ValueError("Debian or Ubuntu required")
        records=software_linux_rows(selected,"Ubuntu" if distro=="ubuntu" else "Debian")
    elif osname=="Windows":records=software_windows_rows(selected)
    elif osname=="Darwin":records=software_mac_rows(selected)
    else:raise ValueError("Unsupported software inventory platform")
    # Remove identical registry observations. Preserve multiple distinct versions.
    unique={(r["platform"],r["product"],r["version"],r["available"]):r for r in records}
    if len(unique)>200:raise ValueError("Too many versions; shorten software_allowlist")
    return list(unique.values())

