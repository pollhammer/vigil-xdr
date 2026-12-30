#!/usr/bin/env python3
"""Build a candidate, sign using an existing dedicated key, or verify. No remote downloads."""
import argparse,pathlib,os,sys,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"endpoint-kit"))
from agent_update import build_bundle,sign_bundle,verify_bundle,validate_public,atomic_bytes,release_id,check_candidate
def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest="op",required=True)
    k=sub.add_parser("keygen");k.add_argument("directory",type=pathlib.Path)
    b=sub.add_parser("build");b.add_argument("--version",required=True);b.add_argument("--commit",required=True);b.add_argument("--output",type=pathlib.Path,required=True)
    c=sub.add_parser("check-candidate");c.add_argument("candidate",type=pathlib.Path);c.add_argument("--version",required=True);c.add_argument("--commit",required=True)
    s=sub.add_parser("sign");s.add_argument("candidate",type=pathlib.Path);s.add_argument("--key",type=pathlib.Path,required=True);s.add_argument("--public",type=pathlib.Path,required=True);s.add_argument("--output",type=pathlib.Path,required=True)
    v=sub.add_parser("verify");v.add_argument("bundle",type=pathlib.Path);v.add_argument("--public",type=pathlib.Path,required=True)
    a=p.parse_args();os.umask(0o077)
    if a.op=="keygen":
        a.directory.mkdir(mode=0o700,parents=False,exist_ok=False)
        key=a.directory/"agent-signing.key";pub=a.directory/"agent-signing-public.pem"
        subprocess.run(["openssl","genpkey","-algorithm","ML-DSA-65","-out",str(key)],check=True)
        subprocess.run(["openssl","pkey","-in",str(key),"-pubout","-out",str(pub)],check=True)
        os.chmod(key,0o600);os.chmod(pub,0o644)
        print("Public key SHA-256:",validate_public(pub));print("Private key remains in protected directory. Keep an encrypted/offline backup.")
    elif a.op=="build":
        atomic_bytes(a.output,build_bundle(ROOT/"endpoint-kit",a.version,a.commit))
        print("Unsigned candidate created; cannot be imported or installed.")
    elif a.op=="check-candidate":
        m=check_candidate(a.candidate.read_bytes(),ROOT/"endpoint-kit",a.version,a.commit)
        print("Unsigned candidate matches reviewed source:",m["version"],m["commit"],release_id(m))
    elif a.op=="sign":
        raw=sign_bundle(a.candidate.read_bytes(),a.key);m,_,fp=verify_bundle(raw,a.public);atomic_bytes(a.output,raw)
        print("Verified signed release:",m["version"],release_id(m),"key:",fp)
    else:
        m,_,fp=verify_bundle(a.bundle.read_bytes(),a.public);print("Verified:",m["version"],release_id(m),"key:",fp)
if __name__=="__main__":main()
