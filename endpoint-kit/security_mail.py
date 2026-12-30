"""Optional root-configured local MTA handoff; sends aggregate zone counts only."""
import json,os,pathlib,re,stat,smtplib
from email.message import EmailMessage

CONFIG=pathlib.Path("/etc/vigilyn-xdr/notification.json")
ADDRESS=re.compile(r"[A-Za-z0-9][A-Za-z0-9._%+\-]{0,62}@[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,188}[A-Za-z0-9])?\.[A-Za-z]{2,24}")
ZONE=re.compile(r"(?:root|[A-Za-z0-9_-]{1,80})")
def validate_config(obj):
    def address(v):return isinstance(v,str) and len(v)<=254 and ADDRESS.fullmatch(v)
    if not isinstance(obj,dict) or set(obj)!={"sender","recipients"} or not address(obj["sender"]) or not isinstance(obj["recipients"],dict) or len(obj["recipients"])>250:raise ValueError("Invalid mail configuration")
    for zone,recipients in obj["recipients"].items():
        if not isinstance(zone,str) or not ZONE.fullmatch(zone) or not isinstance(recipients,list) or not 1<=len(recipients)<=5 or any(not address(r) for r in recipients) or len(set(recipients))!=len(recipients):raise ValueError("Invalid mail recipients")
    return obj
def config():
    fd=os.open(CONFIG,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode) not in (0o600,0o640) or st.st_size>65536:raise ValueError("Mail config must be root-owned 0640/0600")
        raw=f.read(65537)
    if len(raw)>65536:raise ValueError("Mail config limit")
    return validate_config(json.loads(raw))
def configured(zone):
    try:return bool(config()["recipients"].get(zone))
    except (OSError,ValueError,TypeError):return False
def notice(zone,report,settings):
    recipients=settings["recipients"].get(zone)
    if not recipients:raise ValueError("No approved zone recipients")
    inv=report["inventory"];counts=report["counts"]
    kev=inv.get("kev",0)+inv.get("software_kev",0)
    candidates=inv.get("candidates",0)+inv.get("software_candidates",0)
    findings=counts.get("findings",0)
    critical=counts.get("critical_cases",0);cases=counts.get("open_cases",0)
    if not any((kev,candidates,findings,cases,critical)):return None
    msg=EmailMessage();msg["From"]=settings["sender"];msg["To"]=", ".join(recipients);msg["Subject"]="Vigilyn XDR | Security summary"
    msg.set_content(f"Zone: {zone}\nWindow: 24 hours\nExternal findings: {findings}\nCurrent candidate matches: {candidates}\nCurrent KEV candidates: {kev}\nOpen server cases: {cases}\nCritical server cases: {critical}\n\nReview the scoped Vigilyn dashboard. These are indicators, not confirmed compromises. No action was taken.")
    return msg
def send_notice(zone,report):
    settings=config();msg=notice(zone,report,settings)
    if msg is None:return {"sent":False,"reason":"no_indicators"}
    # Fixed local relay. No remote SMTP, external credentials or arbitrary recipient entry in the UI.
    with smtplib.SMTP("127.0.0.1",25,timeout=4) as local:
        rejected=local.send_message(msg)
        if rejected:raise RuntimeError("Local relay rejected one or more recipients")
    return {"sent":True}
