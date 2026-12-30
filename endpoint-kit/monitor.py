"""Bounded host health, process names only, and locally authorized antivirus scanning."""
import csv,hashlib,io,json,math,os,pathlib,platform,re,shutil,subprocess,time
VERSION="0.15.0"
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
