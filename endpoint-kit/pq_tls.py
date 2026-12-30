"""Strict hybrid TLS policy and runtime validation. No private keys in installer packages."""
import os,pathlib,ssl,subprocess
PQ_CONFIG="""openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_configuration
[ssl_configuration]
system_default = pq_tls
[pq_tls]
MinProtocol = TLSv1.3
Groups = X25519MLKEM768
"""
def check_runtime(policy):
    p=pathlib.Path(policy).resolve()
    if ssl.OPENSSL_VERSION_INFO[:2]<(3,5):raise RuntimeError("Quantum-Safe TLS requires Python linked to OpenSSL 3.5 or newer")
    if p.read_text(encoding="utf-8").replace("\r\n","\n")!=PQ_CONFIG:raise RuntimeError("Unexpected PQ TLS policy")
    if pathlib.Path(os.environ.get("OPENSSL_CONF","")).resolve()!=p:raise RuntimeError("PQ policy was not loaded at process startup")
def handshake(server,client,host):
    si,so,ci,co=(ssl.MemoryBIO() for _ in range(4))
    a=server.wrap_bio(si,so,server_side=True);b=client.wrap_bio(ci,co,server_hostname=host);done=set()
    for _ in range(30):
        for x in (a,b):
            if x not in done:
                try:x.do_handshake();done.add(x)
                except ssl.SSLWantReadError:pass
        if so.pending:ci.write(so.read())
        if co.pending:si.write(co.read())
        if len(done)==2:return b.version()
    raise RuntimeError("TLS self-test did not complete")
def client_context(ca_pem):
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);c.minimum_version=ssl.TLSVersion.TLSv1_3;c.load_verify_locations(cadata=ca_pem);return c
def verify_server(ctx,ca,host,cert_path):
    # Confirm actual certificate public key and signature algorithms; no hand-written crypto.
    info=subprocess.run(["openssl","x509","-in",str(cert_path),"-noout","-text"],capture_output=True,text=True,timeout=10,check=True).stdout.lower()
    if "public key algorithm: ml-dsa-65" not in info or "signature algorithm: ml-dsa-65" not in info:raise RuntimeError("Expected ML-DSA-65 server certificate")
    if handshake(ctx,client_context(ca),host)!="TLSv1.3":raise RuntimeError("TLS 1.3 required")
    classical=client_context(ca);classical.set_ecdh_curve("X25519")
    try:handshake(ctx,classical,host)
    except ssl.SSLError as exc:
        if exc.reason not in ("NO_SUITABLE_KEY_SHARE","NO_SHARED_GROUP","SSLV3_ALERT_HANDSHAKE_FAILURE","TLSV1_ALERT_INSUFFICIENT_SECURITY"):raise
    else:raise RuntimeError("Classical-only TLS was accepted: PQ policy not active")
