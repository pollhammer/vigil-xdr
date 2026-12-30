#!/usr/bin/env python3
"""Root-owned Debian/Ubuntu helper. Verifies a bounded signed data bundle, never executes it as root."""
import fcntl,json,os,pathlib,pwd,re,stat,subprocess,sys,time,tempfile
# Both this helper and its verifier are installed from a locally reviewed checkout.
from agent_update import (MAX_BUNDLE,FILES,verify_bundle,release_id,version_tuple,ast_version,
    valid_id,canonical,atomic_bytes)
APP=pathlib.Path("/opt/vigilyn-agent")
BASE=pathlib.Path("/usr/lib/manpoll-agent")
POLICY=pathlib.Path("/etc/manpoll-agent-update")
SPOOL=pathlib.Path("/var/lib/manpoll-agent")
SERVICE="manpoll-agent.service"

def protected(path,uid=0,directory=False):
    st=path.lstat()
    return (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)) and st.st_uid==uid and not st.st_mode&0o022

def read_spool(folder,name,limit,uid):
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        if os.fstat(fd).st_uid!=uid:raise ValueError("Unexpected spool owner")
        f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        try:
            st=os.fstat(f)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=uid or st.st_nlink!=1 or st.st_size>limit:raise ValueError("Invalid spool object")
            with os.fdopen(f,"rb",closefd=False) as io:raw=io.read(limit+1)
            if len(raw)>limit:raise ValueError("Spool object too large")
            return raw
        finally:os.close(f)
    finally:os.close(fd)

class Service:
    def active(self):
        return subprocess.run(["systemctl","is-active","--quiet",SERVICE],timeout=10).returncode==0
    def restart(self):
        subprocess.run(["systemctl","restart",SERVICE],check=True,timeout=30)
    def wait(self,read,version,started):
        deadline=time.monotonic()+80
        while time.monotonic()<deadline:
            try:
                h=json.loads(read("update-heartbeat.json",4096))
                if self.active() and h.get("version")==version and type(h.get("at")) is int and started<=h["at"]<=int(time.time())+5:return True
            except (OSError,ValueError,TypeError,subprocess.SubprocessError):pass
            time.sleep(2)
        return False

class Installer:
    def __init__(self,app,base,policy,spool,uid,gid,service,admin_uid=0):
        self.app,self.base,self.policy,self.spool=map(pathlib.Path,(app,base,policy,spool))
        self.uid,self.gid,self.service,self.admin_uid=uid,gid,service,admin_uid
        self.releases=self.app/"releases";self.pointer=self.app/"current";self.pending=self.policy/"pending.json"
    def read(self,name,limit):return read_spool(self.spool,name,limit,self.uid)
    def root_json(self,path,obj):
        atomic_bytes(path,canonical(obj),0o640)
        if os.geteuid()==0:os.chown(path,0,self.gid)
    def target(self,p):
        p=pathlib.Path(p)
        if not (p==self.base or (p.parent==self.releases and re.fullmatch(r"[0-9.]+-[0-9a-f]{64}",p.name))):raise ValueError("Invalid release path")
        if not protected(p,self.admin_uid,True):raise ValueError("Unprotected release directory")
        for name in FILES:
            if not protected(p/name,self.admin_uid):raise ValueError("Unprotected release file")
        return p
    def current(self):
        if not self.pointer.is_symlink():raise ValueError("No protected current pointer")
        return self.target(os.readlink(self.pointer))
    def switch(self,p):
        p=self.target(p);name=self.app/(".next-"+str(os.getpid()))
        if name.exists() or name.is_symlink():raise ValueError("Stale switch path")
        try:os.symlink(str(p),name);os.replace(name,self.pointer)
        finally:
            if name.is_symlink():name.unlink()
    def status(self,stage,status):
        self.root_json(self.policy/"status.json",{"assignment":stage["assignment"],"release_id":stage["release_id"],
            "version":stage["version"],"status":status,"at":int(time.time())})
    def recover(self):
        if self.pending.exists():
            if not protected(self.pending,self.admin_uid):raise ValueError("Invalid recovery journal")
            p=json.loads(self.pending.read_text());self.switch(p["previous"]);self.service.restart()
            self.status(p,"rolled_back");self.pending.unlink()
            return True
        return False
    def apply(self):
        for d in (self.app,self.releases,self.policy):
            if not protected(d,self.admin_uid,True):raise ValueError("Updater root directory is not protected")
        for f in ("policy.json","public.pem"):
            if not protected(self.policy/f,self.admin_uid):raise ValueError("Updater trust configuration is not protected")
        if self.recover():return "rolled_back"
        if json.loads((self.policy/"policy.json").read_text()).get("mode") not in ("manual","automatic"):return "disabled"
        try:
            stage=json.loads(self.read("update-stage.json",4096))
        except FileNotFoundError:return "idle"
        if set(stage)!={"assignment","release_id","version","expires","authorized_until"} or not valid_id(stage["assignment"]) or not valid_id(stage["release_id"],64):
            raise ValueError("Invalid stage descriptor")
        now=int(time.time())
        if type(stage["expires"]) is not int or type(stage["authorized_until"]) is not int or not now<stage["authorized_until"]<=min(now+80,stage["expires"]):return "waiting"
        old=self.current();old_version=ast_version(old/"monitor.py")
        if version_tuple(stage["version"])<=version_tuple(old_version):return "current"
        try:
            last=json.loads((self.policy/"status.json").read_text())
            if last.get("release_id")==stage["release_id"] and last.get("status") in ("rolled_back","failed"):return "previous_failure"
        except FileNotFoundError:pass
        # A current authenticated heartbeat and no active isolation or scan.
        h=json.loads(self.read("update-heartbeat.json",4096))
        if h.get("version")!=old_version or h.get("safe") is not True or type(h.get("at")) is not int or not 0<=now-h["at"]<=75 or not self.service.active():return "waiting"
        state=json.loads(self.read("manpoll-agent-state.json",500000))
        if state.get("isolation")!="normal" or state.get("pending"):return "waiting"
        try:
            raw=self.read("update-bundle.json",MAX_BUNDLE)
            manifest,payload,_=verify_bundle(raw,self.policy/"public.pem")
            if release_id(manifest)!=stage["release_id"] or manifest["version"]!=stage["version"]:raise ValueError("Wrong release identity")
        except Exception:
            self.status(stage,"failed");return "failed"
        target=self.releases/(manifest["version"]+"-"+release_id(manifest))
        if target.exists():
            self.target(target)
            if any((target/n).read_bytes()!=payload[n] for n in FILES):raise ValueError("Existing release differs")
        else:
            d=pathlib.Path(tempfile.mkdtemp(prefix=".stage-",dir=self.releases))
            try:
                for n in FILES:
                    (d/n).write_bytes(payload[n]);os.chmod(d/n,0o644)
                os.chmod(d,0o755);os.rename(d,target)
            finally:
                # Only a root-controlled temporary directory with fixed file names.
                if d.exists():
                    for n in FILES:
                        if (d/n).exists():(d/n).unlink()
                    d.rmdir()
        # Persist an interruption recovery journal before switching.
        self.root_json(self.pending,{**stage,"previous":str(old)})
        try:
            started=int(time.time());self.switch(target);self.service.restart()
            if not self.service.wait(self.read,manifest["version"],started):raise RuntimeError("No fresh authenticated agent heartbeat")
            self.status(stage,"applied");self.pending.unlink();return "applied"
        except Exception:
            self.switch(old);self.service.restart();self.status(stage,"rolled_back");self.pending.unlink()
            return "rolled_back"
def main():
    if os.geteuid()!=0:raise SystemExit("Local root approval required")
    if len(sys.argv)!=1:raise SystemExit("No target or command arguments accepted")
    user=pwd.getpwnam("manpoll-agent")
    with open("/run/lock/vigilyn-agent-update.lock","a") as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return
        i=Installer(APP,BASE,POLICY,SPOOL,user.pw_uid,user.pw_gid,Service())
        print("Vigilyn agent update:",i.apply(),flush=True)
if __name__=="__main__":main()
