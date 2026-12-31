"""Signed, data-only Linux agent bundles. No arbitrary paths, URLs or commands."""
import ast,base64,hashlib,json,math,os,pathlib,re,ssl,stat,subprocess,tempfile,time
SCHEMA="vigil-agent-release-v1"
LEGACY_SCHEMA="vigilyn-agent-release-v1"
FILES=("agent.py","monitor.py","pq_tls.py","pq-openssl.cnf","agent_update.py")
ALGORITHM="ML-DSA-65"
MAX_BUNDLE=350000
MAX_FILE=150000
POLICY=pathlib.Path("/etc/vigil-agent-update")
KEY=POLICY/"public.pem"

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def version_tuple(v):
    if not isinstance(v,str) or not re.fullmatch(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})(?:\.(0|[1-9][0-9]{0,3}))?",v):raise ValueError("Invalid version")
    parts=list(map(int,v.split(".")));return tuple((parts+[0])[:3])
def pairs(rows):
    obj={}
    for k,v in rows:
        if k in obj:raise ValueError("Duplicate JSON field")
        obj[k]=v
    return obj
def decode(raw):
    if not isinstance(raw,bytes) or len(raw)>MAX_BUNDLE:raise ValueError("Bundle too large")
    obj=json.loads(raw,object_pairs_hook=pairs)
    if not isinstance(obj,dict):raise ValueError("Bundle object required")
    return obj
def b64(s):
    if not isinstance(s,str):raise ValueError("Invalid base64")
    return base64.b64decode(s,validate=True)
def digest(b):return hashlib.sha256(b).hexdigest()
def release_id(m):return digest(canonical(m))
def ast_version(path_or_bytes):
    raw=path_or_bytes if isinstance(path_or_bytes,bytes) else pathlib.Path(path_or_bytes).read_bytes()
    node=ast.parse(raw)
    for stmt in node.body:
        if isinstance(stmt,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="VERSION" for t in stmt.targets):
            v=ast.literal_eval(stmt.value);version_tuple(v);return v
    raise ValueError("Agent version missing")
def openssl(*args):
    return subprocess.run(["openssl",*map(str,args)],capture_output=True,timeout=10,check=True)
def validate_public(key):
    key=pathlib.Path(key)
    raw=key.read_bytes()
    if len(raw)>20000 or b"PRIVATE KEY" in raw or b"-----BEGIN PUBLIC KEY-----" not in raw:raise ValueError("Public signing key required")
    if not openssl("pkey","-pubin","-in",key,"-text","-noout").stdout.startswith(b"ML-DSA-65 Public-Key:"):
        raise ValueError("ML-DSA-65 signing key required")
    return digest(openssl("pkey","-pubin","-in",key,"-outform","DER").stdout)
def inspect_bundle(raw):
    obj=decode(raw)
    if set(obj)!={"manifest","files","signature"}:raise ValueError("Unexpected bundle fields")
    m=obj["manifest"];f=obj["files"]
    if not isinstance(m,dict) or set(m)!={"schema","algorithm","platform","version","files","commit"}:raise ValueError("Invalid manifest")
    if m["schema"] not in (SCHEMA,LEGACY_SCHEMA) or m["algorithm"]!=ALGORITHM or m["platform"]!="Linux":raise ValueError("Unsupported release")
    if not re.fullmatch(r"[0-9a-f]{40}",m["commit"]):raise ValueError("Invalid source revision")
    if len(m["version"].split("."))!=3:raise ValueError("Release requires x.y.z")
    version_tuple(m["version"])
    if not isinstance(f,dict) or not isinstance(m["files"],dict) or set(f)!=set(FILES) or set(m["files"])!=set(FILES):raise ValueError("Unexpected release file set")
    payload={}
    for name in FILES:
        data=b64(f[name]);info=m["files"][name]
        if len(data)>MAX_FILE or not isinstance(info,dict) or set(info)!={"size","sha256"} or type(info["size"]) is not int or info["size"]!=len(data) or info["sha256"]!=digest(data):raise ValueError("File digest mismatch")
        if name.endswith(".py"):ast.parse(data,filename=name)
        payload[name]=data
    if ast_version(payload["monitor.py"])!=m["version"]:raise ValueError("Agent version mismatch")
    from_config=payload["pq-openssl.cnf"].decode("ascii").replace("\r\n","\n")
    # Keep the existing, narrowly scoped PQ policy in the update format.
    required="openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_configuration\n[ssl_configuration]\nsystem_default = pq_tls\n[pq_tls]\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768\n"
    if from_config!=required:raise ValueError("Unexpected TLS policy")
    return m,payload,obj["signature"]
def verify_bundle(raw,key):
    m,payload,sig=inspect_bundle(raw)
    fingerprint=validate_public(key)
    s=b64(sig)
    if len(s)!=3309:raise ValueError("ML-DSA-65 signature required")
    try:
        with tempfile.TemporaryDirectory(prefix="vigil-verify-") as tmp:
            d=pathlib.Path(tmp);(d/"manifest").write_bytes(canonical(m));(d/"sig").write_bytes(s)
            openssl("pkeyutl","-verify","-pubin","-inkey",key,"-rawin","-in",d/"manifest","-sigfile",d/"sig")
    except (OSError,subprocess.SubprocessError) as ex:raise ValueError("Release signature verification failed") from ex
    return m,payload,fingerprint
def build_bundle(root,version,commit):
    root=pathlib.Path(root)
    files={n:(root/n).read_bytes() for n in FILES}
    m={"schema":SCHEMA,"algorithm":ALGORITHM,"platform":"Linux","version":version,"commit":commit,
       "files":{n:{"size":len(b),"sha256":digest(b)} for n,b in files.items()}}
    raw=canonical({"manifest":m,"files":{n:base64.b64encode(b).decode("ascii") for n,b in files.items()},"signature":""})
    inspect_bundle(raw)
    return raw
def check_candidate(raw,root,expected_version,expected_commit):
    """Reject candidate drift before signing; this is not signature verification."""
    manifest,payload,sig=inspect_bundle(raw)
    if sig!="":raise ValueError("Unsigned candidate required")
    if manifest["version"]!=expected_version or manifest["commit"]!=expected_commit:
        raise ValueError("Candidate revision or version mismatch")
    root=pathlib.Path(root)
    if any(payload[name]!=(root/name).read_bytes() for name in FILES):
        raise ValueError("Candidate differs from the reviewed source")
    return manifest
def sign_bundle(raw,key):
    m,_,sig=inspect_bundle(raw)
    if sig:raise ValueError("Candidate already signed")
    with tempfile.TemporaryDirectory(prefix="vigil-sign-") as tmp:
        d=pathlib.Path(tmp);(d/"manifest").write_bytes(canonical(m))
        openssl("pkeyutl","-sign","-inkey",key,"-rawin","-in",d/"manifest","-out",d/"sig")
        obj=decode(raw);obj["signature"]=base64.b64encode((d/"sig").read_bytes()).decode("ascii")
        return canonical(obj)
def root_owned(path):
    try:
        st=path.lstat();return stat.S_ISREG(st.st_mode) and st.st_uid==0 and not(st.st_mode&0o022)
    except OSError:return False
def local_policy():
    if os.name!="posix" or not root_owned(KEY) or not root_owned(POLICY/"policy.json"):return None
    try:
        st=POLICY.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:return None
        mode=json.loads((POLICY/"policy.json").read_text())["mode"]
        return mode if mode in ("manual","automatic") else None
    except (OSError,ValueError,KeyError):return None
def read_root_status():
    p=POLICY/"status.json"
    if not root_owned(p):return {}
    try:
        v=json.loads(p.read_text());return v if isinstance(v,dict) else {}
    except (OSError,ValueError):return {}
def atomic_bytes(path,data,mode=0o600):
    path=pathlib.Path(path);fd,tmp=tempfile.mkstemp(prefix=".vigil-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())
        os.chmod(tmp,mode);os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def valid_id(s,n=32):return isinstance(s,str) and re.fullmatch(r"[0-9a-f]{"+str(n)+r"}",s) is not None
