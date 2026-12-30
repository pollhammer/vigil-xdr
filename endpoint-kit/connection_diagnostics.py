"""Read-only, owner-initiated checks of this controller's configured endpoints.

The request never supplies a host, port, URL, command, credential or certificate.
A single bounded worker checks only the *active* configuration. External checks
are from the server's network, not an independent Internet vantage point.
"""
import hashlib
import http.client
import ipaddress
import json
import math
import pathlib
import socket
import ssl
import subprocess
import sys
import threading
import time

from pq_tls import PQ_CONFIG, client_context

TIMEOUT = 3
COOLDOWN = 30
MAX_ADDRESSES = 2
ALERTS = frozenset(("NO_SUITABLE_KEY_SHARE", "NO_SHARED_GROUP",
                    "SSLV3_ALERT_HANDSHAKE_FAILURE", "TLSV1_ALERT_INSUFFICIENT_SECURITY"))
# A subprocess provides a hard timeout even when the OS resolver is stalled.
RESOLVER = """import socket,sys,json
rows=socket.getaddrinfo(sys.argv[1],None,socket.AF_UNSPEC,socket.SOCK_STREAM)
print(json.dumps(list(dict.fromkeys(r[4][0] for r in rows))[:16]))
"""


def resolve_name(host):
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    out = subprocess.run([sys.executable, "-I", "-c", RESOLVER, host],
                         capture_output=True, text=True, timeout=5, check=True)
    return list(dict.fromkeys(str(ipaddress.ip_address(x)) for x in json.loads(out.stdout)))


def fingerprint(path):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii"))).hexdigest()


def certificate_lifetime(key,path):
    """Inspect only the locally provisioned public PEM, even if TLS is down."""
    try:
        text=subprocess.run(["openssl","x509","-in",str(path),"-noout","-enddate"],capture_output=True,text=True,timeout=4,check=True).stdout.strip()
        if not text.startswith("notAfter="):raise ValueError("certificate date")
        expiry=int(ssl.cert_time_to_seconds(text.split("=",1)[1]))
        remaining=expiry-time.time()
        days=math.floor(remaining/86400)
        status,code=("fail","certificate_expired") if remaining<=0 else ("warn","certificate_expiring") if remaining<30*86400 else ("pass","certificate_valid")
        return result(key,status,code,expires_at=expiry,days_left=days)
    except (OSError,ValueError,subprocess.SubprocessError):
        return result(key,"fail","certificate_unavailable")


def elapsed(started):
    return round((time.monotonic() - started) * 1000)


def result(key, status, code, **data):
    return {"key": key, "status": status, "code": code, **data}


def probe(key, host, ip, port, role, pki, strict=True):
    """Connect to a single configured address, verify TLS and a fixed health route."""
    started = time.monotonic()
    ip = str(ipaddress.ip_address(ip))
    fields = {"host": host, "ip": ip, "port": port}
    try:
        ctx = client_context((pki / (role + "-ca.pem")).read_text(encoding="ascii"))
        expected = fingerprint(pki / (role + "-server.pem"))
    except (OSError, ValueError, ssl.SSLError):
        return result(key, "fail", "certificate_unavailable", **fields)
    phase = "tcp"
    try:
        # A numeric address, already resolved by the bounded resolver: no DNS
        # re-resolution and no HTTP redirects, proxies, or user-supplied path.
        with socket.create_connection((ip, port), timeout=TIMEOUT) as raw:
            phase = "tls"
            with ctx.wrap_socket(raw, server_hostname=host) as conn:
                cert = conn.getpeercert()
                matched = hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest() == expected
                fields.update(tls=conn.version(), cipher=conn.cipher()[0],
                              certificate_match=matched,
                              expires_at=int(ssl.cert_time_to_seconds(cert["notAfter"])))
                fields["days_left"] = math.floor((fields["expires_at"]-time.time())/86400)
                if not matched:
                    return result(key, "fail", "certificate_changed", latency_ms=elapsed(started), **fields)
                if conn.version() != "TLSv1.3":
                    return result(key, "fail", "wrong_tls", latency_ms=elapsed(started), **fields)
                # The controller validates X25519MLKEM768 as its only allowed
                # group at startup. Successful handshake with that strict
                # client policy is evidence of compatibility, not a generic
                # measurement of a remote server's negotiated-group API.
                if strict:
                    fields["group_policy"] = "X25519MLKEM768"
                phase = "http"
                conn.sendall(("GET /api/mode HTTP/1.1\r\nHost: "+host+
                              "\r\nConnection: close\r\n\r\n").encode("ascii"))
                response = http.client.HTTPResponse(conn)
                response.begin()
                # Use status and a tiny bounded JSON reply only. No credentials.
                body = json.loads(response.read(65536))
                if role == "dashboard":
                    correct = response.status == 200 and body.get("live") is True
                else:
                    correct = response.status == 404 and body.get("error") == "Agent endpoint"
                if not correct:
                    return result(key, "fail", "service_mismatch", latency_ms=elapsed(started), **fields)
    except ssl.SSLCertVerificationError:
        return result(key, "fail", "certificate_invalid", latency_ms=elapsed(started), **fields)
    except ssl.SSLError:
        return result(key, "fail", "tls_failed", latency_ms=elapsed(started), **fields)
    except (OSError, ValueError, KeyError, AttributeError, http.client.HTTPException):
        return result(key, "fail", phase+"_failed", latency_ms=elapsed(started), **fields)
    status, code = ("warn", "certificate_expiring") if fields["days_left"] < 30 else ("pass", "ok")
    if role == "agent" and strict:
        # Explicit classical-only negative test. Only a genuine handshake
        # alert counts as rejection; a TCP timeout is inconclusive.
        classical = "inconclusive"
        try:
            ctx.set_ecdh_curve("X25519")
            with socket.create_connection((ip, port), timeout=TIMEOUT) as raw:
                with ctx.wrap_socket(raw, server_hostname=host):
                    classical = "accepted"
        except ssl.SSLError as e:
            if e.reason in ALERTS:
                classical = "rejected"
        except (OSError, ValueError):
            pass
        fields["classical_only"] = classical
        if classical == "accepted":
            status, code = "fail", "classical_accepted"
        elif classical != "rejected":
            status, code = "warn", "classical_inconclusive"
    return result(key, status, code, latency_ms=elapsed(started), **fields)


def agent_summary(store):
    """Aggregates only, no identifiers or tokens; require a recent diagnostic."""
    seen = online = pq = 0
    now = int(time.time())
    for row in store.db.execute("SELECT a.id,a.last_seen,d.data FROM agents a LEFT JOIN agent_diagnostics d ON d.agent=a.id"):
        if row["id"] not in store.agents:
            continue
        seen += 1
        if 0 < row["last_seen"] and 0 <= now-row["last_seen"] <= 90:
            online += 1
            if row["data"]:
                d = json.loads(row["data"])
                if d.get("transport") == "pq-hybrid" and 0 <= now-d.get("sampled_at", 0) <= 90:
                    pq += 1
    return {"registered": seen, "online": online, "pq_recent": pq}


class ConnectionDiagnostics:
    def __init__(self, network, manifest, pki, *, strict=True, on_complete=None):
        self.network = dict(network)
        self.manifest = dict(manifest)
        self.pki = pathlib.Path(pki)
        self.strict = strict
        self.lock = threading.Lock()
        self.report = {"available": True, "state": "idle", "checks": []}
        self.last_start = None
        self.on_complete = on_complete

    def snapshot(self):
        with self.lock:
            # Snapshot to avoid exposing mutable lists to other request threads.
            output = json.loads(json.dumps(self.report))
            wait = 0 if self.last_start is None else max(0, math.ceil(COOLDOWN-(time.monotonic()-self.last_start)))
            output["retry_after"] = wait
            return output

    def due(self,interval):
        with self.lock:
            return self.report["state"]!="running" and (self.last_start is None or time.monotonic()-self.last_start>=interval)

    def start(self, agents, source="manual"):
        with self.lock:
            if self.report["state"] == "running" or (self.last_start is not None and time.monotonic()-self.last_start < COOLDOWN):
                return False
            self.last_start = time.monotonic()
            self.report = {"available": True, "state": "running", "started_at": int(time.time()),
                           "checks": [], "agents": dict(agents),
                           "scope": "server", "source":source, "hostname": self.network["hostname"]}
        threading.Thread(target=self.run, name="connection-diagnostics", daemon=True).start()
        return True

    def add(self, check):
        with self.lock:
            self.report["checks"].append(check)

    def run(self):
        state = "complete"
        host = self.network["hostname"]
        local_ip = "127.0.0.1" if self.network["bind"] == "0.0.0.0" else self.network["bind"]
        try:
            # The diagnostics must not imply PQ if the installation is not
            # running with the exact startup-validated configuration.
            if not self.strict or (self.pki/"pq-openssl.cnf").read_text(encoding="ascii").replace("\r\n","\n") != PQ_CONFIG:
                self.add(result("policy", "fail", "policy_unavailable"))
                state = "error"
                return
            self.add(result("policy", "pass", "policy_valid", openssl=ssl.OPENSSL_VERSION, group_policy="X25519MLKEM768"))
            for role in ("dashboard","agent"):
                for kind in ("server","ca"):
                    self.add(certificate_lifetime("cert_"+role+"_"+kind,self.pki/(role+"-"+kind+".pem")))

            for role in ("dashboard", "agent"):
                self.add(probe("local_"+role, host, local_ip, self.manifest[role+"_port"], role, self.pki))
            start = time.monotonic()
            try:
                ips = resolve_name(host)
                if not ips:
                    raise ValueError("No addresses")
                self.add(result("dns", "warn" if len(ips)>MAX_ADDRESSES else "pass",
                                "dns_sampled" if len(ips)>MAX_ADDRESSES else "dns_ok",
                                host=host, addresses=ips[:8], sampled=ips[:MAX_ADDRESSES], latency_ms=elapsed(start)))
            except (OSError, ValueError, subprocess.SubprocessError):
                ips = []
                self.add(result("dns", "fail", "dns_failed", host=host, latency_ms=elapsed(start)))
            for role in ("dashboard", "agent"):
                port = self.network["public_"+role+"_port"]
                if not ips:
                    self.add(result("proxy_"+role, "skip", "dns_required", host=host, port=port))
                else:
                    for ip in ips[:MAX_ADDRESSES]:
                        self.add(probe("proxy_"+role, host, ip, port, role, self.pki))
        except Exception:
            # Never include environment, subprocess output, credentials or paths.
            self.add(result("diagnostic", "fail", "unexpected_error"))
            state = "error"
        finally:
            with self.lock:
                self.report.update(state=state, finished_at=int(time.time()))
                completed=json.loads(json.dumps(self.report))
            if self.on_complete:
                try:self.on_complete(completed)
                except Exception:print("Vigilyn health result persistence failed",flush=True)



def unavailable():
    return {"available": False, "state": "unavailable", "checks": [], "retry_after": 0}
