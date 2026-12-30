"""Loopback-only test of the same native handshake code used by the Android JNI shim."""
import pathlib,subprocess,sys,tempfile,socket,time,os
ROOT=pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/"endpoint-kit"))
from pq_provision import make
HERE=pathlib.Path(__file__).resolve().parent
def run():
    with tempfile.TemporaryDirectory(dir=".") as d:
        d=pathlib.Path(d).resolve();binary=d/"probe"
        subprocess.run(["cc","-Wall","-Wextra","-Werror","-O2",str(HERE/"pq_probe.c"),str(HERE/"probe_cli.c"),"-lssl","-lcrypto","-o",str(binary)],check=True)
        ca=make(d/"pki","localhost",8443,8444)
        other=make(d/"other","localhost",8443,8444)
        def trial(group,host,trust,expected,cert="agent"):
            with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
            with subprocess.Popen(["openssl","s_server","-accept","127.0.0.1:"+str(port),"-cert",str(ca/(cert+"-server.pem")),"-key",str(ca/(cert+"-server.key")),"-tls1_3","-groups",group,"-quiet"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as proc:
                try:
                    time.sleep(.25)
                    rc=subprocess.run([str(binary),str(port),host,str(trust)],timeout=14,capture_output=True,text=True).returncode
                    if (rc==0)!=expected or rc==99:raise AssertionError((group,host,trust,rc,expected))
                    print("PASS",group,host,"accepted" if expected else "rejected")
                finally:proc.terminate()
        trial("X25519MLKEM768","localhost",ca/"agent-ca.pem",True)
        trial("X25519","localhost",ca/"agent-ca.pem",False)
        trial("X25519MLKEM768","wrong.local",ca/"agent-ca.pem",False)
        trial("X25519MLKEM768","localhost",other/"agent-ca.pem",False)
        trial("X25519MLKEM768","localhost",ca/"dashboard-ca.pem",False,"dashboard")
if __name__=="__main__":run()
