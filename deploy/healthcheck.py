#!/usr/bin/env python3
"""Root-owned HTTPS readiness check, executed as the service user."""
import http.client
import json
import pathlib
import socket
import ssl
import sys
root = pathlib.Path(sys.argv[1])
m = json.loads((root / "pki/manifest.json").read_text())
bind = (root / "server.env").read_text().strip().split("=", 1)[1]
ip = "127.0.0.1" if bind == "0.0.0.0" else bind
ctx = ssl.create_default_context(cafile=str(root / "pki/dashboard-ca.pem"))
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
with socket.create_connection((ip, m["dashboard_port"]), timeout=3) as raw:
    with ctx.wrap_socket(raw, server_hostname=m["hostname"]) as conn:
        conn.sendall(b"GET /api/mode HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        response = http.client.HTTPResponse(conn)
        response.begin()
        data = json.loads(response.read(65536))
        if response.status != 200 or data.get("live") is not True or not data.get("agent_setup", {}).get("pq_required"):
            raise SystemExit("Vigilyn not ready")
# Agent endpoint: verify the independent ML-DSA certificate and hostname too.
agent = ssl.create_default_context(cafile=str(root / "pki/agent-ca.pem"))
agent.minimum_version = ssl.TLSVersion.TLSv1_3
with socket.create_connection((ip, m["agent_port"]), timeout=3) as raw:
    with agent.wrap_socket(raw, server_hostname=m["hostname"]) as conn:
        if conn.version() != "TLSv1.3":
            raise SystemExit("Agent TLS not ready")
