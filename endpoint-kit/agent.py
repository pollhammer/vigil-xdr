#!/usr/bin/env python3
"""ManPoll agent: explicitly provisioned, outbound-only, fixed response actions."""
import argparse, threading, ctypes, http.client, hashlib, hmac, ipaddress, json, os, pathlib, platform, secrets, signal, socket, ssl, subprocess, sys, time, urllib.parse, urllib.request
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from monitor import Monitor,platform_name,quick_scan,remediation_scope,scanner,VERSION,SensorSampler,SENSOR_FEATURES,SENSOR_INTERVAL,SENSOR_LEASE_SECONDS,software_allowlist,software_collect
from agent_update import local_policy,read_root_status,verify_bundle,release_id,version_tuple,valid_id,atomic_bytes,MAX_BUNDLE,KEY
from pq_tls import check_runtime,client_context
ACTIONS={"isolate","release","health","scan_quick","diagnostics","inventory","scan_cancel","quarantine"}
RULE="ManPollXDR-Isolation-v1"
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def signature(token,cmd):return hmac.new(token.encode(),canonical(cmd),hashlib.sha256).hexdigest()
def write_atomic(path,data):
    temp=path.with_suffix(".tmp")
    with open(temp,"w",encoding="utf-8") as f:json.dump(data,f);f.flush();os.fsync(f.fileno())
    if os.name!="nt":os.chmod(temp,0o600)
    os.replace(temp,path)
def run(args,stdin=None,check=True):
    r=subprocess.run(args,input=stdin,text=True,capture_output=True,timeout=25,shell=False)
    if check and r.returncode:raise RuntimeError((r.stderr or r.stdout or "Firewall command failed")[:400])
    return r
def ps(code):return run(["powershell.exe","-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; "+code])
def linux_release():
    r=run(["nft","list","table","inet","manpoll_xdr"],check=False)
    if r.returncode==0:run(["nft","delete","table","inet","manpoll_xdr"])
    elif "No such file" not in r.stderr:raise RuntimeError("Cannot verify firewall table: "+r.stderr[:200])
def windows_release():
    ps("Get-NetFirewallRule -Name '"+RULE+"' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
    check=ps("if (Get-NetFirewallRule -Name '"+RULE+"' -PolicyStore ActiveStore -ErrorAction SilentlyContinue) { throw 'Isolation rule still active' }")
def ipv4_blocks(ip):
    # Exclude only the fixed management IPv4 and loopback; include IPv6 except loopback.
    nets=[ipaddress.ip_network("0.0.0.0/0")]
    for exclude in [ipaddress.ip_network("127.0.0.0/8"),ipaddress.ip_network(str(ip)+"/32")]:
        nxt=[]
        for net in nets:
            if exclude.subnet_of(net):nxt.extend(net.address_exclude(exclude))
            elif net.subnet_of(exclude):pass
            else:nxt.append(net)
        nets=nxt
    # Range form keeps the PowerShell address list compact (one range per contiguous set).
    allnets=list(ipaddress.collapse_addresses(nets))
    return [str(n) for n in allnets]+["::/128","::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]
class Firewall:
    def __init__(self,mode,ip,port):
        self.mode=mode;self.ip=ip;self.port=port;self.os=platform.system()
    def apply(self):
        if self.mode!="enforce":return "simulated"
        if self.os=="Linux":
            if os.geteuid()!=0:raise RuntimeError("Linux enforcement requires root")
            # Refuse to overwrite any existing ManPoll table; only our dedicated table is managed.
            r=run(["nft","list","table","inet","manpoll_xdr"],check=False)
            if r.returncode==0:raise RuntimeError("ManPoll firewall table already exists; release locally first")
            if "No such file" not in r.stderr:raise RuntimeError("nftables table check failed")
            script=("table inet manpoll_xdr {\n chain out {\n type filter hook output priority -50; policy accept;\n"
                    " oifname \"lo\" accept\n ip daddr "+str(self.ip)+" tcp dport "+str(self.port)+" accept\n counter drop\n }\n}\n")
            run(["nft","-c","-f","-"],script);run(["nft","-f","-"],script)
            run(["nft","list","table","inet","manpoll_xdr"])
        elif self.os=="Windows":
            if not ctypes.windll.shell32.IsUserAnAdmin():raise RuntimeError("Windows enforcement requires Administrator")
            ps("if (Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { -not $_.Enabled -or $_.AllowLocalFirewallRules -eq 'False' }) { throw 'Firewall disabled or local rules disallowed' }; if (Get-NetFirewallRule -Name '"+RULE+"' -ErrorAction SilentlyContinue) { throw 'ManPoll rule already exists' }")
            addr=",".join("'"+a+"'" for a in ipv4_blocks(self.ip))
            try:
                ps("New-NetFirewallRule -Name '"+RULE+"' -DisplayName 'ManPoll XDR temporary outbound isolation' -Direction Outbound -Action Block -Profile Any -Enabled True -RemoteAddress @("+addr+") -PolicyStore PersistentStore | Out-Null; if (-not (Get-NetFirewallRule -Name '"+RULE+"' -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { throw 'Rule not in effective policy' }")
            except Exception:
                try:windows_release()
                except Exception:pass
                raise
        else:raise RuntimeError("Only Linux and Windows are supported")
        return "applied"
    def release(self):
        if self.mode=="enforce":
            if self.os=="Linux":linux_release()
            elif self.os=="Windows":windows_release()
            else:raise RuntimeError("Unsupported operating system")
        return "released" if self.mode=="enforce" else "simulated"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError("Controller redirects are not accepted")

class PinnedConnection(http.client.HTTPSConnection):
    def __init__(self,host,pin,**kwargs):
        super().__init__(host,**kwargs);self.pin=pin
        self._create_connection=lambda addr,timeout,source_address=None:socket.create_connection((self.pin,addr[1]),timeout,source_address)
class PinnedHandler(urllib.request.HTTPSHandler):
    def __init__(self,context,pin):
        super().__init__(context=context);self.pin=pin
    def https_open(self,req):
        return self.do_open(lambda host,**kw:PinnedConnection(host,self.pin,**kw),req,context=self._context)
def connection(config):
    url=urllib.parse.urlsplit(config["controller"])
    enforce=config.get("enforce") is True
    if not url.hostname or url.username or url.password or url.path not in ("","/") or url.query or url.fragment:raise ValueError("controller must be an origin URL")
    if url.scheme=="http":
        if not(config.get("dev_http") is True and not enforce and url.hostname in ("127.0.0.1","::1","localhost")):raise ValueError("HTTP only for dry-run loopback")
    elif url.scheme!="https":raise ValueError("HTTPS required")
    pq=config.get("pq_required") is True
    if pq:
        if url.scheme!="https" or not config.get("ca_pem"):raise ValueError("PQ agent requires HTTPS and the ManPoll PQ CA")
        check_runtime(pathlib.Path(__file__).resolve().with_name("pq-openssl.cnf"));ctx=client_context(config["ca_pem"])
    else:ctx=ssl.create_default_context(cafile=config.get("ca_file") or None);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    if config.get("ca_pem") and not pq:
        pem=config["ca_pem"]
        if not isinstance(pem,str) or len(pem)>60000 or "PRIVATE KEY" in pem:raise ValueError("Invalid CA certificate")
        ctx.load_verify_locations(cadata=pem)
    ip=None; pin=config.get("management_ipv4")
    if pin:
        if url.scheme!="https":raise ValueError("Fixed management address requires HTTPS")
        ip=ipaddress.IPv4Address(pin)
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:raise ValueError("Invalid management IPv4")
    if enforce and ip is None:
        ip=ipaddress.IPv4Address(url.hostname)
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:raise ValueError("Fixed reachable management IPv4 required")
    handler=PinnedHandler(ctx,str(ip)) if pin else urllib.request.HTTPSHandler(context=ctx)
    return url,ip,urllib.request.build_opener(urllib.request.ProxyHandler({}),handler,NoRedirect())
def bootstrap(config,path):
    if config.get("token") and config.get("agent_id"):return config
    token=config.get("enrollment_token")
    if not isinstance(token,str) or not token.startswith("mp_enr_"):raise ValueError("Valid one-time enrollment token required; generate a new installer")
    _,_,opener=connection(config)
    body={"platform":platform_name(),"hostname":socket.gethostname()[:100]}
    req=urllib.request.Request(config["controller"].rstrip("/")+"/api/agent/enroll",data=canonical(body),method="POST",headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
    with opener.open(req,timeout=12) as r:
        raw=r.read(100001)
        if len(raw)>100000:raise ValueError("Enrollment response too large")
        result=json.loads(raw)
    if not isinstance(result.get("agent_id"),str) or not isinstance(result.get("token"),str) or len(result["token"])<32:raise ValueError("Invalid enrollment response")
    config={k:v for k,v in config.items() if k!="enrollment_token"};config.update(agent_id=result["agent_id"],token=result["token"])
    write_atomic(path,config);print("Enrollment complete:",config["agent_id"],flush=True);return config

class SensorRuntime:
    """One bounded worker. Authenticated leases are RAM-only; no remote paths or executable rules."""
    def __init__(self,config,aid,token):
        self.cfg=config;self.aid=aid;self.token=token;self.enabled=config.get("pq_required") is True
        self.pool=ThreadPoolExecutor(max_workers=1);self.future=None;self.sampler=None;self.policy=None;self.deadline=0
        self.generation=None;self.epoch=0;self.next_sample=0;self.pending=None
    def configure(self,offer):
        valid=False
        try:
            if self.enabled and isinstance(offer,dict) and set(offer)=={"lease","signature"}:
                l=offer["lease"];sig=offer["signature"];now=int(time.time())
                valid=(isinstance(l,dict) and set(l)=={"agent","zone","generation","features","issued","expires"} and l["agent"]==self.aid
                    and isinstance(l["zone"],str) and 0<len(l["zone"])<=100 and valid_id(l["generation"],64)
                    and isinstance(l["features"],list) and len(l["features"])<=len(SENSOR_FEATURES) and all(f in SENSOR_FEATURES for f in l["features"]) and len(set(l["features"]))==len(l["features"])
                    and type(l["issued"]) is int and type(l["expires"]) is int and l["expires"]-l["issued"]==SENSOR_LEASE_SECONDS
                    and now-30<=l["issued"]<=now+30 and l["expires"]>now
                    and isinstance(sig,str) and hmac.compare_digest(signature(self.token,l),sig))
        except (ValueError,TypeError,KeyError,OverflowError):valid=False
        key=(l["zone"],l["generation"],tuple(l["features"])) if valid else None
        if key!=self.generation:
            self.epoch+=1;self.generation=key;self.pending=None;self.sampler=SensorSampler(self.cfg) if valid else None;self.next_sample=0
        self.policy=offer if valid else None
        self.deadline=time.monotonic()+max(0,min(SENSOR_LEASE_SECONDS,l["expires"]-now)) if valid else 0
    def prepare(self):
        if not self.enabled:return None
        if self.future is not None and self.future.done():
            try:
                epoch,offer,stamp,results=self.future.result()
                if self.policy and epoch==self.epoch and time.monotonic()<self.deadline and time.time()<=offer["lease"]["expires"]:
                    self.pending={**offer,"sample_id":secrets.token_hex(16),"sampled":stamp,"results":results}
            except Exception:pass
            self.future=None
        if not self.policy or time.monotonic()>=self.deadline:
            # Drop expired state, including baselines; no offline continuation.
            self.configure(None);return None
        if self.pending and time.time()>self.pending["lease"]["expires"]:self.pending=None
        if not self.pending and self.future is None and time.monotonic()>=self.next_sample and time.monotonic()+45<self.deadline:
            epoch,offer,sampler=self.epoch,self.policy,self.sampler
            stamp=int(time.time());features=offer["lease"]["features"]
            def work():return epoch,offer,stamp,sampler.collect(features,at=stamp)
            self.future=self.pool.submit(work);self.next_sample=time.monotonic()+SENSOR_INTERVAL
        return self.pending
    def acknowledged(self,report):
        if report is not None and self.pending is report:self.pending=None
    def close(self):
        self.configure(None);self.pool.shutdown(wait=True,cancel_futures=True)

class SoftwareRuntime:
    """Optional read-only local allowlist, authenticated per-zone lease, one worker."""
    LEASE=900
    INTERVAL=21600
    def __init__(self,config,aid,token):
        self.aid=aid;self.token=token
        selected=config.get("software_allowlist")
        try:self.selected=sorted(software_allowlist(selected)) if config.get("pq_required") is True else []
        except ValueError:self.selected=[]
        self.enabled=bool(self.selected);self.pool=ThreadPoolExecutor(max_workers=1)
        self.offer=None;self.key=None;self.epoch=0;self.deadline=0;self.next=0;self.future=None;self.pending=None
    def configure(self,offer):
        valid=False
        try:
            if self.enabled and isinstance(offer,dict) and set(offer)=={"lease","signature"}:
                l=offer["lease"];now=int(time.time())
                valid=(isinstance(l,dict) and set(l)=={"agent","zone","revision","issued","expires"} and l["agent"]==self.aid and isinstance(l["zone"],str) and 0<len(l["zone"])<=100 and valid_id(l["revision"]) and type(l["issued"]) is int and type(l["expires"]) is int and l["expires"]-l["issued"]==self.LEASE and now-30<=l["issued"]<=now+30 and l["expires"]>now and isinstance(offer["signature"],str) and hmac.compare_digest(signature(self.token,l),offer["signature"]))
        except (ValueError,TypeError,KeyError):pass
        key=(l["zone"],l["revision"]) if valid else None
        if key!=self.key:self.key=key;self.epoch+=1;self.pending=None;self.next=0
        self.offer=offer if valid else None
        self.deadline=time.monotonic()+max(0,min(self.LEASE,l["expires"]-now)) if valid else 0
    def prepare(self):
        if not self.enabled:return None
        if not self.offer or time.monotonic()>=self.deadline:
            self.configure(None);return None
        if self.future is not None and self.future.done():
            try:
                epoch,offer,stamp,records,status=self.future.result()
                if epoch==self.epoch and time.time()<=offer["lease"]["expires"]:
                    self.pending={**offer,"sample_id":secrets.token_hex(16),"sampled":stamp,"records":records,"status":status}
            except Exception:pass
            self.future=None
        if self.pending and time.time()>self.pending["lease"]["expires"]:self.pending=None
        if not self.pending and self.future is None and time.monotonic()>=self.next and time.monotonic()+300<self.deadline:
            epoch,offer,stamp=self.epoch,self.offer,int(time.time())
            def work():
                try:
                    records=software_collect(self.selected)
                    if len(canonical(records))>100000:raise ValueError("Software report limit")
                    return epoch,offer,stamp,records,"ok"
                except Exception:return epoch,offer,stamp,[],"error"
            self.future=self.pool.submit(work);self.next=time.monotonic()+self.INTERVAL
        return self.pending
    def acknowledged(self,report):
        if report is not None and self.pending is report:self.pending=None
    def close(self):
        self.configure(None);self.pool.shutdown(wait=True,cancel_futures=True)

class Agent:
    def __init__(self,config,path):
        self.cfg=config; self.path=path; self.statepath=path.parent/"manpoll-agent-state.json"
        self.id=config.get("agent_id");self.token=config.get("token")
        if not isinstance(self.id,str) or not self.id or not isinstance(self.token,str) or len(self.token)<32:raise ValueError("agent_id and unique token required")
        self.mode="enforce" if config.get("enforce") is True else "dry_run"
        self.local_auto=config.get("auto_allowed") is True
        url,ip,self.opener=connection(config)
        self.url=config["controller"].rstrip("/")
        port=url.port or (443 if url.scheme=="https" else 80)
        self.firewall=Firewall(self.mode,ip,port)
        self.interval=max(5,min(60,int(config.get("heartbeat",10))))
        self.monitor=Monitor(config,path.parent);self.sensors=SensorRuntime(config,self.id,self.token);self.software=SoftwareRuntime(config,self.id,self.token);self.scan_pool=ThreadPoolExecutor(max_workers=1);self.scan_cancel=threading.Event();self.scan_future=None;self.scan_id=None
        self.state={"isolation":"normal","deadline":0,"seen":{},"offset":0,"pending":None};self.running=True
        if self.statepath.exists(): self.state.update(json.loads(self.statepath.read_text(encoding="utf-8")))
        if self.mode!="enforce" and self.state.get("isolation") in ("isolated","unknown"):
            raise ValueError("Existing enforcement state; locally release using original enforcement config")
    def save(self):write_atomic(self.statepath,self.state)
    def expiry(self):
        if self.state["isolation"] in ("isolated","simulated","unknown") and self.state.get("deadline",0)<=time.time():
            try:self.firewall.release();self.state["isolation"]="normal";self.state["deadline"]=0;self.save()
            except Exception as e:print("Release failed:",e,flush=True)
    def command(self,c,sig):
        if not isinstance(c,dict) or not isinstance(sig,str) or not hmac.compare_digest(sig,signature(self.token,c)):raise ValueError("Command signature invalid")
        cid=c.get("id","")
        if c.get("agent")!=self.id or c.get("action") not in ACTIONS or not isinstance(cid,str) or len(cid)!=32:raise ValueError("Invalid command")
        if cid in self.state["seen"]:return self.state["seen"][cid]
        result={"id":cid,"status":"rejected","detail":""}
        try:
            if not all(isinstance(c.get(k),int) for k in ("issued","expires","duration")) or c["issued"]>time.time()+30 or c["expires"]<time.time() or not 60<=c["duration"]<=900:raise ValueError("Expired or invalid command")
            if c["origin"] not in ("admin","auto"):raise ValueError("Invalid command origin")
            if c["origin"]=="auto":
                if c["action"] in ("scan_quick","quarantine"):
                    if self.cfg.get("auto_remediation_allowed") is not True or not remediation_scope(self.cfg,self.path.parent):raise ValueError("Local automatic quarantine disabled")
                elif c["action"]!="isolate" or not self.local_auto:raise ValueError("Local automatic response disabled")
            if c["action"]=="diagnostics":
                self.monitor.snapshot(force=True);result.update(status="healthy",detail="Gerätedaten aktualisiert")
            elif c["action"]=="inventory":
                self.monitor.collect_inventory();result.update(status="healthy",detail="System- und Dienstinventar aktualisiert")
            elif c["action"]=="scan_cancel":
                if scanner(self.cfg)!="ClamAV" or self.scan_future is None:raise ValueError("Kein abbrechbarer ClamAV-Auftrag")
                self.scan_cancel.set();result.update(status="healthy",detail="Abbruch an den lokalen Scanner gesendet")
            elif c["action"] in ("scan_quick","quarantine"):
                if self.scan_future is not None:raise ValueError("Ein Scan läuft bereits")
                remediation=c["action"]=="quarantine"
                if remediation:
                    previous=self.state.get("last_scan") or {}
                    if not remediation_scope(self.cfg,self.path.parent) or previous.get("status")!="scan_detected" or time.time()-previous.get("final_at",0)>900:raise ValueError("Frischer lokaler Scannerfund und lokale Freigabe erforderlich")
                self.scan_cancel=threading.Event();self.scan_id=cid;self.scan_future=self.scan_pool.submit(quick_scan,self.cfg,self.scan_cancel,remediation,self.path.parent);result.update(status="running",detail="Quarantäne-Kontrollscan gestartet" if remediation else "Virenscan gestartet; Ergebnis folgt")
            elif c["action"]=="health":
                result.update(status="healthy",detail=platform.system()+" "+platform.release()+"; "+self.state["isolation"])
            elif c["action"]=="release":
                self.firewall.release();self.state["isolation"]="normal";self.state["deadline"]=0;self.save();result.update(status="released",detail="ManPoll isolation removed or simulated state cleared")
            elif c["action"]=="isolate":
                if self.state["isolation"]!="normal":raise ValueError("Already isolated or requires local recovery")
                # Persist recovery deadline before applying; abnormal state forces later rollback.
                self.state["deadline"]=int(time.time())+c["duration"];self.state["isolation"]="unknown" if self.mode=="enforce" else "simulated";self.save()
                try:
                    status=self.firewall.apply()
                    self.state["isolation"]="isolated" if status=="applied" else "simulated";self.save()
                    result.update(status=status,detail="Temporary outbound isolation; local expiry "+str(self.state["deadline"]))
                except Exception:
                    try:self.firewall.release();self.state["isolation"]="normal";self.state["deadline"]=0
                    except Exception:self.state["isolation"]="unknown";self.state["deadline"]=0
                    self.save();raise
        except ValueError as e:result["detail"]=str(e)
        except Exception as e:result.update(status="failed",detail=str(e)[:500])
        self.state["seen"][cid]=result
        self.state["seen"]=dict(list(self.state["seen"].items())[-100:])
        self.state["pending"]=result;self.save();return result
    def read_events(self):
        src=self.cfg.get("event_file")
        if not src or not pathlib.Path(src).is_file():return [],self.state["offset"]
        events=[];offset=self.state["offset"]
        with open(src,"rb") as f:
            f.seek(0,2);size=f.tell()
            if offset>size:offset=0
            f.seek(offset)
            for _ in range(20):
                start=f.tell();line=f.readline(32769)
                if not line:break
                if len(line)>32768:
                    # Reject huge records without reading unbounded data; operator must rotate file.
                    print("Oversized telemetry line; rotate event_file",flush=True);f.seek(start);break
                if not line.endswith(b"\n"):f.seek(start);break
                try:
                    obj=json.loads(line)
                    if isinstance(obj,dict):events.append(obj)
                except (ValueError,UnicodeDecodeError):pass
            offset=f.tell()
        return events,offset
    def update_report_body(self):
        if platform_name()!="Linux" or self.cfg.get("pq_required") is not True:return None
        mode=(local_policy() or "disabled") if self.mode=="dry_run" else "disabled"
        status=read_root_status()
        result={"mode":mode,"version":VERSION}
        if valid_id(status.get("assignment")) and status.get("status") in ("applied","rolled_back","failed"):
            result.update(assignment=status["assignment"],status=status["status"])
        try:
            staged=json.loads((self.path.parent/"update-stage.json").read_text())
            if valid_id(staged.get("assignment")) and staged.get("assignment")!=result.get("assignment"):
                result.update(assignment=staged["assignment"],status="staged")
        except (OSError,ValueError,TypeError):pass
        return result
    def stage_update(self,offer):
        if platform_name()!="Linux" or self.cfg.get("pq_required") is not True or not local_policy() or self.mode!="dry_run":return
        if self.state.get("isolation")!="normal" or self.scan_future is not None or self.state.get("pending"):return
        root=self.path.parent
        if not isinstance(offer,dict) or not valid_id(offer.get("assignment")) or not valid_id(offer.get("release_id"),64):return
        if type(offer.get("expires")) is not int or not time.time()<offer["expires"]<=time.time()+86430:return
        if version_tuple(offer.get("version"))<=version_tuple(VERSION):return
        if read_root_status().get("assignment")==offer["assignment"]:return
        target=root/"update-stage.json"
        # A fresh, short-lived authorization must precede applying a bundle.
        # The root updater independently verifies all package bytes and its key.
        try:
            old=json.loads(target.read_text())
            if old.get("assignment")==offer["assignment"] and old.get("release_id")==offer["release_id"]:
                old["authorized_until"]=min(int(time.time())+75,offer["expires"])
                atomic_bytes(target,canonical(old));return
        except (OSError,ValueError,TypeError):pass
        req=urllib.request.Request(self.url+"/api/agent/update",data=canonical({"assignment":offer["assignment"]}),method="POST",
            headers={"Authorization":"Bearer "+self.token,"X-Agent-ID":self.id,"Content-Type":"application/json"})
        with self.opener.open(req,timeout=12) as res:
            raw=res.read(MAX_BUNDLE+50000)
            if len(raw)>=MAX_BUNDLE+50000:raise ValueError("Update response too large")
            bundle=json.loads(raw)["bundle"].encode("ascii")
        manifest,_,_=verify_bundle(bundle,KEY)
        if release_id(manifest)!=offer["release_id"] or manifest["version"]!=offer["version"]:raise ValueError("Unexpected update release")
        atomic_bytes(root/"update-bundle.json",bundle)
        atomic_bytes(target,canonical({"assignment":offer["assignment"],"release_id":offer["release_id"],"version":offer["version"],
            "expires":offer["expires"],"authorized_until":min(int(time.time())+75,offer["expires"])}))
    def poll(self):
        events,offset=self.read_events()
        sensor_report=self.sensors.prepare();software_report=self.software.prepare()
        if self.scan_future is not None and self.scan_future.done() and self.state.get("pending") is None:
            try:final={"id":self.scan_id,**self.scan_future.result()}
            except Exception:final={"id":self.scan_id,"status":"scan_failed","detail":"Scan fehlgeschlagen"}
            final["final_at"]=int(time.time());self.state["pending"]=final;self.state["seen"][self.scan_id]=final;self.state["last_scan"]=final;self.scan_future=None;self.scan_id=None;self.save()
        body={"update":self.update_report_body(),"platform":platform_name(),"diagnostics":{**self.monitor.snapshot(),"last_scan":self.state.get("last_scan")},"mode":self.mode,"auto_local":self.local_auto,"isolation":self.state["isolation"],"result":self.state["pending"],"events":events}
        if self.sensors.enabled:body.update(sensor_support=1,sensor_report=sensor_report)
        if self.software.enabled:body.update(software_support=1,software_report=software_report)
        request=urllib.request.Request(self.url+"/api/agent/poll",data=canonical(body),method="POST",headers={"Authorization":"Bearer "+self.token,"X-Agent-ID":self.id,"Content-Type":"application/json"})
        with self.opener.open(request,timeout=10) as r:
            raw=r.read(100001)
            if len(raw)>100000:raise ValueError("Response too large")
            reply=json.loads(raw)
        self.sensors.acknowledged(sensor_report);self.sensors.configure(reply.get("sensor_policy"));self.software.acknowledged(software_report);self.software.configure(reply.get("software_policy"))
        self.state["pending"]=None;self.state["offset"]=offset;self.save()
        if platform_name()=="Linux" and local_policy():
            atomic_bytes(self.path.parent/"update-heartbeat.json",canonical({"version":VERSION,"at":int(time.time()),"safe":self.state.get("isolation")=="normal" and self.scan_future is None and not reply.get("command")}))
        if not reply.get("command") and reply.get("update_offer"):
            try:self.stage_update(reply["update_offer"])
            except Exception:print("Signed update staging failed",flush=True)
        if reply.get("command"):
            result=self.command(reply["command"],reply.get("signature"));self.state["pending"]=result;self.save();print(result["status"],result["id"],flush=True)
    def loop(self,once):
        while self.running:
            self.expiry()
            try:self.poll()
            except Exception as e:print("Poll failed:",str(e)[:300],flush=True)
            if once:break
            for _ in range(self.interval):
                if not self.running:break
                time.sleep(1);self.expiry()
    def stop_background(self):
        self.scan_cancel.set();self.scan_pool.shutdown(wait=True,cancel_futures=True);self.sensors.close();self.software.close()
    def local_release(self):
        self.firewall.release();self.state["isolation"]="normal";self.state["deadline"]=0;self.save();print("ManPoll isolation cleared locally.",flush=True)
def main():
    p=argparse.ArgumentParser();p.add_argument("--config",default="agent.json");p.add_argument("--once",action="store_true");p.add_argument("--release",action="store_true");a=p.parse_args()
    path=pathlib.Path(a.config).resolve();config=json.loads(path.read_text(encoding="utf-8"))
    if config.get("pq_required") is True:
        policy=pathlib.Path(__file__).resolve().with_name("pq-openssl.cnf")
        if pathlib.Path(os.environ.get("OPENSSL_CONF","")).resolve()!=policy:
            os.execve(sys.executable,[sys.executable,*sys.argv],dict(os.environ,OPENSSL_CONF=str(policy)))
        check_runtime(policy)
    agent=Agent(bootstrap(config,path) if not a.release else config,path)
    if a.release:return agent.local_release()
    def stop(*_):agent.running=False
    signal.signal(signal.SIGINT,stop);signal.signal(signal.SIGTERM,stop)
    print("ManPoll Agent",agent.id,agent.mode,flush=True)
    try:agent.loop(a.once)
    finally:
        agent.stop_background()
        if not a.once and agent.state["isolation"]!="normal":
            try:agent.local_release()
            except Exception as e:print("Local release failed:",e,flush=True)
if __name__=="__main__":main()
