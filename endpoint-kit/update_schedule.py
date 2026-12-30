"""Restrictive, inherited UTC maintenance windows for explicitly approved rollouts."""
import json,re,time
from datetime import datetime,timezone
from access import Denied
MAX_DELAY=7*86400
AUTH_MARGIN=180

def normalize_window(body):
    if type(body.get("enabled")) is not bool:raise ValueError("Enabled status required")
    if body["enabled"] is False:return None
    days=body.get("weekdays");start=body.get("start");duration=body.get("duration")
    if not isinstance(days,list) or not days or len(days)>7 or any(type(d) is not int or not 0<=d<=6 for d in days) or len(set(days))!=len(days):raise ValueError("Select valid UTC weekdays")
    if not isinstance(start,str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]",start):raise ValueError("UTC time HH:MM required")
    h,m=map(int,start.split(":"));minute=h*60+m
    if type(duration) is not int or duration<30 or duration>720 or minute+duration>1440:raise ValueError("Window must last 30–720 minutes and end by UTC midnight")
    return {"weekdays":sorted(days),"start":start,"duration":duration,"minute":minute}
def window_deadline(windows,at,expires):
    """No offer unless every applicable window permits at least three remaining minutes."""
    if expires-at<AUTH_MARGIN:return None
    deadline=expires
    d=datetime.fromtimestamp(at,timezone.utc);minute=d.hour*60+d.minute
    midnight=int(at)-(minute*60+d.second)
    for w in windows:
        if d.weekday() not in w["weekdays"] or not w["minute"]<=minute<w["minute"]+w["duration"]:return None
        deadline=min(deadline,midnight+(w["minute"]+w["duration"])*60)
    return deadline if deadline-at>=AUTH_MARGIN else None
def earliest_allowed(windows,start,expires):
    if not windows:return start if expires-start>=AUTH_MARGIN else None
    if window_deadline(windows,start,expires):return start
    for at in range((start//60+1)*60,expires-AUTH_MARGIN+1,60):
        if window_deadline(windows,at,expires):return at
    return None

class ScheduleManager:
    def migrate_schedule(self):
        self.db.execute("CREATE TABLE IF NOT EXISTS update_windows(zone_id TEXT PRIMARY KEY, policy TEXT NOT NULL, updated INTEGER NOT NULL)")
        cols={r["name"] for r in self.db.execute("PRAGMA table_info(agent_rollouts)")}
        if "not_before" not in cols:
            self.db.execute("ALTER TABLE agent_rollouts ADD COLUMN not_before INTEGER NOT NULL DEFAULT 0")
            self.db.execute("UPDATE agent_rollouts SET not_before=created WHERE not_before=0")
    def current_windows(self,zone):
        ids=list(self.ancestors(zone))
        if not ids:return []
        ph=",".join("?" for _ in ids)
        return [json.loads(r["policy"]) for r in self.db.execute("SELECT policy FROM update_windows WHERE zone_id IN ("+ph+")",ids)]
    def schedule_snapshot(self,p,zones):
        own={r["zone_id"]:json.loads(r["policy"]) for r in self.db.execute("SELECT zone_id,policy FROM update_windows")}
        # Never disclose hidden ancestor identifiers or names.
        return [{"zone_id":z["id"],"policy":own.get(z["id"]),"restrictions":len(self.current_windows(z["id"])),
                 "can_edit":{"manage","update"}.issubset(z["inherited_perms"])} for z in zones.values()]
    def set_update_window(self,p,body,ip):
        self.update_personal(p)
        if set(body)!={"zone_id","enabled","weekdays","start","duration","password"} or not isinstance(body["zone_id"],str):raise ValueError("Window and zone required")
        zone=body["zone_id"];self.require(p,zone,"manage",True);self.require(p,zone,"update",True)
        policy=normalize_window(body)
        self.wipe_stepup(p,body["password"],ip)
        if policy:
            self.db.execute("INSERT OR REPLACE INTO update_windows VALUES(?,?,?)",(zone,json.dumps(policy,separators=(",",":")),int(time.time())))
        else:self.db.execute("DELETE FROM update_windows WHERE zone_id=?",(zone,))
        self.audit(p["id"],"","update_window_changed",json.dumps(policy,separators=(",",":")),zone=zone)
        return {"ok":True}
