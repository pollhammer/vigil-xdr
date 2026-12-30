#!/usr/bin/env python3
"""Create independent private CAs and server certificates locally, using OpenSSL 3.5+."""
import argparse,ipaddress,json,os,pathlib,re,subprocess
from pq_tls import PQ_CONFIG
def run(*args):
    subprocess.run(["openssl",*map(str,args)],check=True,timeout=60,capture_output=True)
def host_info(host):
    host=host.strip().strip("[]")
    try:
        ip=ipaddress.ip_address(host);return str(ip),"IP:"+str(ip),("["+str(ip)+"]" if ip.version==6 else str(ip))
    except ValueError:
        if len(host)>253 or not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?",host) or any(not part or len(part)>63 or part.startswith("-") or part.endswith("-") for part in host.split(".")):raise ValueError("Invalid server hostname")
        return host,"DNS:"+host,host
def make(out,host,dashboard_port,agent_port):
    if not (1<=dashboard_port<=65535 and 1<=agent_port<=65535 and dashboard_port!=agent_port):raise ValueError("Two different TLS ports required")
    hostname,san,urlhost=host_info(host)
    if os.name!="nt":os.umask(0o077)
    out=pathlib.Path(out).resolve();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    (out/"pq-openssl.cnf").write_text(PQ_CONFIG,encoding="utf-8")
    for prefix,pq in (("agent",True),("dashboard",False)):
        alg=["-algorithm","ML-DSA-65"] if pq else ["-algorithm","EC","-pkeyopt","ec_paramgen_curve:prime256v1"]
        ca_key=out/(prefix+"-ca.key");ca=out/(prefix+"-ca.pem");server_key=out/(prefix+"-server.key");csr=out/(prefix+".csr");cert=out/(prefix+"-server.pem");ext=out/(prefix+".ext")
        run("genpkey",*alg,"-out",ca_key)
        run("req","-new","-x509","-key",ca_key,"-out",ca,"-days","3650","-subj","/CN=ManPoll "+prefix+" local CA","-addext","basicConstraints=critical,CA:TRUE,pathlen:0","-addext","keyUsage=critical,keyCertSign,cRLSign","-addext","subjectKeyIdentifier=hash")
        run("genpkey",*alg,"-out",server_key)
        run("req","-new","-key",server_key,"-out",csr,"-subj","/CN="+hostname)
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName="+san+"\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n",encoding="utf-8")
        run("x509","-req","-in",csr,"-CA",ca,"-CAkey",ca_key,"-CAcreateserial","-out",cert,"-days","365","-extfile",ext)
        run("verify","-CAfile",ca,cert)
        csr.unlink();ext.unlink()
    manifest={"hostname":hostname,"dashboard_port":dashboard_port,"agent_port":agent_port,"dashboard_origin":f"https://{urlhost}:{dashboard_port}","agent_origin":f"https://{urlhost}:{agent_port}"}
    (out/"manifest.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
    print("Zertifikate erstellt:",out)
    print("Agent:",manifest["agent_origin"],"(ML-DSA-65 + X25519MLKEM768)")
    print("Dashboard:",manifest["dashboard_origin"],"(eigene ECDSA-CA; CA im Browser vertrauen)")
    print("CA-Privatschlüssel sicher offline verwahren. Niemals an Agenten verteilen.")
    return out
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--host",required=True);p.add_argument("--dashboard-port",type=int,default=8443);p.add_argument("--agent-port",type=int,default=8444);p.add_argument("--output",default="pq-config");a=p.parse_args()
    make(a.output,a.host,a.dashboard_port,a.agent_port)
