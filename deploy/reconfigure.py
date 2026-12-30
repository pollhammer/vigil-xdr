#!/usr/bin/python3
"""Locally approved network/PKI change. No remote shell or host clock/network edits."""
import argparse,fcntl,ipaddress,json,os,pathlib,re,secrets,shutil,stat,subprocess,tempfile,time
from datetime import datetime,timezone

ETC=pathlib.Path("/etc/vigilyn-xdr")
APP=pathlib.Path("/opt/vigilyn-xdr")
BACKUPS=pathlib.Path("/var/backups/vigilyn-xdr")
SERVICE="vigilyn-xdr.service"

def run(*args,**kw):return subprocess.run(list(map(str,args)),check=True,timeout=60,**kw)

def host_san(host):
    host=host.lower()
    try:
        ip=ipaddress.IPv4Address(host)
        return str(ip),"IP:"+str(ip)
    except ValueError:
        if len(host)>253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",p) for p in host.split(".")):
            raise ValueError("Invalid DNS hostname")
        return host,"DNS:"+host

def plan(current,bind,host,newbind,dashboard,agent):
    hostname,_=host_san(host or current["hostname"])
    ip=ipaddress.IPv4Address(newbind or bind)
    if ip.is_multicast or str(ip)=="255.255.255.255":raise ValueError("Invalid bind address")
    d=dashboard if dashboard is not None else current.get("public_dashboard_port",current["dashboard_port"])
    a=agent if agent is not None else current.get("public_agent_port",current["agent_port"])
    if any(type(p) is not int or not 1<=p<=65535 for p in (d,a)) or d==a:raise ValueError("Two different public ports required")
    old=[host_san(h)[0] for h in current.get("certificate_hosts",[current["hostname"]])]
    hosts=list(dict.fromkeys([hostname,*old]))
    if len(hosts)>8:raise ValueError("Certificate alias limit (8); review old endpoints locally before removing names")
    origin=lambda p:"https://"+hostname+(":"+str(p) if p!=443 else "")
    m={**current,"hostname":hostname,"certificate_hosts":hosts,"public_dashboard_port":d,"public_agent_port":a,"dashboard_origin":origin(d),"agent_origin":origin(a)}
    return m,str(ip)

def renew(stage,hosts):
    # Reuse the original CA. Never replace the trust anchor distributed to agents.
    sans=",".join(host_san(h)[1] for h in hosts)
    hostname=hosts[0]
    for prefix,pq in (("agent",True),("dashboard",False)):
        ca=stage/(prefix+"-ca.pem"); cakey=stage/(prefix+"-ca.key")
        key=stage/(prefix+"-server.key"); cert=stage/(prefix+"-server.pem")
        if not cakey.is_file() or cakey.is_symlink():raise ValueError("CA key unavailable; restore it from protected offline storage first")
        if os.geteuid()==0 and (cakey.stat().st_uid!=0 or stat.S_IMODE(cakey.stat().st_mode)&0o077):raise ValueError("CA private key must be root-only")
        csr=stage/(prefix+".csr");ext=stage/(prefix+".ext")
        alg=["-algorithm","ML-DSA-65"] if pq else ["-algorithm","EC","-pkeyopt","ec_paramgen_curve:prime256v1"]
        run("openssl","genpkey",*alg,"-out",key,capture_output=True)
        run("openssl","req","-new","-key",key,"-out",csr,"-subj","/CN="+hostname,capture_output=True)
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName="+sans+"\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
        run("openssl","x509","-req","-in",csr,"-CA",ca,"-CAkey",cakey,"-set_serial","0x"+secrets.token_hex(19),"-out",cert,"-days","365","-extfile",ext,capture_output=True)
        for h in hosts:
            _,san=host_san(h)
            run("openssl","verify","-CAfile",ca,"-verify_ip" if san.startswith("IP:") else "-verify_hostname",h,cert,capture_output=True)
        csr.unlink();ext.unlink()

def health():
    for _ in range(20):
        try:
            run("systemctl","is-active","--quiet",SERVICE,capture_output=True)
            run("runuser","-u","vigilyn","--","env","OPENSSL_CONF="+str(ETC/"pki/pq-openssl.cnf"),"/usr/bin/python3",APP/"deploy/healthcheck.py",ETC,capture_output=True)
            return True
        except (subprocess.SubprocessError,OSError):time.sleep(1)
    return False

def secure_permissions(directory):
    import grp
    gid=grp.getgrnam("vigilyn").gr_gid
    directory.chmod(0o750);os.chown(directory,0,gid)
    for f in directory.iterdir():
        if not f.is_file() or f.is_symlink():raise ValueError("Unexpected PKI file")
        shared=f.name.endswith((".pem","-server.key")) or f.name in ("manifest.json","pq-openssl.cnf")
        os.chown(f,0,gid if shared else 0);f.chmod(0o640 if shared else 0o600)

def main():
    p=argparse.ArgumentParser(description="Apply reviewed Vigilyn endpoint settings; keeps prior certificate names and trust anchors.")
    p.add_argument("--host");p.add_argument("--bind");p.add_argument("--public-dashboard-port",type=int)
    p.add_argument("--public-agent-port",type=int);p.add_argument("--renew",action="store_true");p.add_argument("--yes",action="store_true")
    a=p.parse_args()
    if os.geteuid()!=0:raise SystemExit("Run as administrator using sudo.")
    os.environ["PATH"]="/usr/sbin:/usr/bin:/sbin:/bin";os.umask(0o077)
    with open("/run/lock/vigilyn-xdr.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        current=ETC/"pki";env=ETC/"server.env"
        m=json.loads((current/"manifest.json").read_text());old_env=env.read_text()
        bind=old_env.strip().split("=",1)[1]
        new,newbind=plan(m,bind,a.host,a.bind,a.public_dashboard_port,a.public_agent_port)
        reissue=a.renew or new["hostname"]!=m["hostname"]
        print("Dashboard:",new["dashboard_origin"],"Agent:",new["agent_origin"],"Bind:",newbind)
        print("Keep old DNS names/ports reachable while existing agents migrate. Debian network and clock are unchanged.")
        if not a.yes and input("Wartungsfenster bereit? [j/N] ").strip().lower()!="j":raise SystemExit("Cancelled")
        stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup=pathlib.Path(tempfile.mkdtemp(prefix=stamp+"-network-",dir=BACKUPS))
        shutil.copytree(current,backup/"pki");shutil.copy2(env,backup/"server.env")
        stage=pathlib.Path(tempfile.mkdtemp(prefix=".network-",dir=ETC))
        old=stage/"previous";nextp=stage/"next"
        stopped=False
        try:
            shutil.copytree(current,nextp)
            if reissue:renew(nextp,new["certificate_hosts"])
            (nextp/"manifest.json").write_text(json.dumps(new,indent=2))
            secure_permissions(nextp)
            nenv=stage/"server.env";nenv.write_text("BIND="+newbind+"\n")
            os.chown(nenv,0,env.stat().st_gid);nenv.chmod(0o640)
            stopped=True;run("systemctl","stop",SERVICE)
            os.replace(current,old);os.replace(nextp,current);os.replace(nenv,env)
            run("systemctl","start",SERVICE)
            if not health():raise RuntimeError("TLS readiness check failed")
            stopped=False
            print("Configuration applied. Protected backup:",backup)
        except BaseException:
            if stopped:
                subprocess.run(["systemctl","stop",SERVICE],check=False)
                if old.exists():
                    if current.exists():shutil.rmtree(current)
                    os.replace(old,current)
                restored=stage/"restore.env";shutil.copy2(backup/"server.env",restored);os.replace(restored,env)
                subprocess.run(["systemctl","start",SERVICE],check=False)
                print("Previous configuration restored; check service status. Backup:",backup)
            raise
        finally:
            shutil.rmtree(stage,ignore_errors=True)

if __name__=="__main__":main()
