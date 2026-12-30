"""Opt-in loopback TCP RFC5424 newline collector; no message bodies retained."""
import collections,re,secrets,socket,time,sys
MAX_LINE=16384
PER_BATCH=10000
FLUSH=10
def receive(conn,counts):
    deadline=time.monotonic()+2;buf=b"";accepted=0
    while time.monotonic()<deadline and accepted<1000:
        conn.settimeout(min(.5,max(.01,deadline-time.monotonic())))
        try:chunk=conn.recv(4096)
        except (socket.timeout,OSError):break
        if not chunk:break
        buf+=chunk
        while b"\n" in buf and accepted<1000:
            line,buf=buf.split(b"\n",1)
            if len(line)>MAX_LINE:return
            m=re.match(rb"^<(0|[1-9][0-9]{0,2})>1 ",line)
            if m and int(m[1])<=191:
                key=divmod(int(m[1]),8)
                if counts[key]<PER_BATCH:counts[key]+=1
            accepted+=1
        if len(buf)>MAX_LINE:break
def batch(counts):
    return {"batch_id":secrets.token_hex(16),"records":[{"facility":f,"severity":s,"count":n} for (f,s),n in sorted(counts.items())]}
def listen(profile,port,send,stop=None):
    if profile.get("kind")!="syslog":raise ValueError("Syslog profile required")
    if type(port) is not int or not 1024<=port<=65535:raise ValueError("Port must be 1024–65535")
    counts=collections.Counter();pending=None;due=time.monotonic()+FLUSH
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        server.bind(("127.0.0.1",port));server.listen(8);server.settimeout(.5)
        print(f"Syslog receiver: 127.0.0.1:{port} (RFC5424 newline, metadata only)",flush=True)
        while stop is None or not stop.is_set():
            if time.monotonic()>=due:
                if pending is None and counts:pending=batch(counts);counts.clear()
                if pending:
                    try:send(profile,pending);pending=None
                    except Exception:print("Syslog delivery failed; retrying bounded batch",file=sys.stderr,flush=True)
                due=time.monotonic()+FLUSH
            try:conn,_=server.accept()
            except socket.timeout:continue
            with conn:receive(conn,counts)
