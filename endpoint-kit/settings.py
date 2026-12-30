"""Persistent regional preferences and strictly validated, staged network changes.
The web service never changes the Debian network, clock or private CA keys.
"""
import ipaddress
import json
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from access import Denied, ROOT_ZONE

LANGUAGES=("de","en","es","fr","tr","ru","sr")
COUNTRIES=("AT","DE","CH","GB","US","ES","FR","TR","RU","RS","BE","CA","AU","IE","MX","AR","BA","ME")
DEFAULT_REGION={"language":"de","country":"AT","timezone":"Europe/Vienna","date_style":"short","hour_cycle":"h23"}
DATE_STYLES=("short","medium","long","full")
HOUR_CYCLES=("h23","h12")

def region_config(body):
    if not isinstance(body,dict):raise ValueError("Invalid regional settings")
    r={k:body.get(k) for k in DEFAULT_REGION}
    for k,options in (("language",LANGUAGES),("country",COUNTRIES),("date_style",DATE_STYLES),("hour_cycle",HOUR_CYCLES)):
        if r[k] not in options:raise ValueError("Invalid "+k)
    tz=r["timezone"]
    if not isinstance(tz,str) or len(tz)>80 or (tz!="UTC" and ("/" not in tz or not re.fullmatch(r"[A-Za-z0-9_+/-]+",tz) or ".." in tz)):
        raise ValueError("Invalid time zone")
    try:ZoneInfo(tz)
    except (ZoneInfoNotFoundError,ValueError):raise ValueError("Unknown time zone") from None
    return r

def network_config(body):
    if not isinstance(body,dict):raise ValueError("Invalid network settings")
    host=body.get("hostname")
    if not isinstance(host,str) or not host or len(host)>253 or host!=host.strip():
        raise ValueError("Invalid hostname")
    host=host.lower()
    try:host=str(ipaddress.IPv4Address(host))
    except ValueError:
        if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",p) for p in host.split(".")):
            raise ValueError("Invalid DNS hostname")
    try:
        if not isinstance(body.get("bind"),str):raise ValueError()
        bind=str(ipaddress.IPv4Address(body["bind"]))
    except (ValueError,TypeError):raise ValueError("Invalid IPv4 bind address") from None
    if ipaddress.IPv4Address(bind).is_multicast or bind=="255.255.255.255":
        raise ValueError("Invalid bind address")
    d,a=body.get("public_dashboard_port"),body.get("public_agent_port")
    if any(type(p) is not int or not 1<=p<=65535 for p in (d,a)) or d==a:
        raise ValueError("Two different TCP ports (1–65535) required")
    return {"hostname":host,"bind":bind,"public_dashboard_port":d,"public_agent_port":a}

def endpoint_origin(host,port):
    return "https://"+host+(":"+str(port) if port!=443 else "")

def active_network(manifest,bind):
    if not manifest:return None
    # Backwards compatibility with existing PKI manifests (0.9).
    return network_config({"hostname":manifest["hostname"],"bind":bind,
        "public_dashboard_port":manifest.get("public_dashboard_port",manifest["dashboard_port"]),
        "public_agent_port":manifest.get("public_agent_port",manifest["agent_port"])})

class Settings:
    def migrate_settings(self):
        self.db.execute("CREATE TABLE IF NOT EXISTS system_settings(id INTEGER PRIMARY KEY CHECK(id=1), region TEXT NOT NULL, desired_network TEXT)")
        self.db.execute("INSERT OR IGNORE INTO system_settings(id,region) VALUES(1,?)",(json.dumps(DEFAULT_REGION),))
    def region(self):
        return json.loads(self.db.execute("SELECT region FROM system_settings WHERE id=1").fetchone()[0])
    def settings_owner(self,p):
        if not p.get("owner") or not p.get("csrf"):raise Denied("Personal global administrator account required")
    def admin_settings(self,p,network):
        self.settings_owner(p)
        row=self.db.execute("SELECT desired_network FROM system_settings WHERE id=1").fetchone()
        desired=json.loads(row[0]) if row[0] else None
        return {"region":self.region(),"active_network":network,"desired_network":desired if desired and desired!=network else None}
    def set_region(self,p,body):
        self.settings_owner(p);r=region_config(body)
        self.db.execute("UPDATE system_settings SET region=? WHERE id=1",(json.dumps(r),))
        self.audit(p["id"],"","region_changed",json.dumps(r),zone=ROOT_ZONE)
        return r
    def request_network(self,p,body,ip,network):
        self.settings_owner(p)
        if network is None:raise ValueError("PQ server configuration required")
        proposal=network_config(body)
        self.wipe_stepup(p,body.get("password"),ip)
        self.db.execute("UPDATE system_settings SET desired_network=? WHERE id=1",(json.dumps(proposal),))
        self.audit(p["id"],"","server_network_requested",json.dumps(proposal),zone=ROOT_ZONE)
        return self.admin_settings(p,network)
