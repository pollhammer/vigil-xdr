#!/bin/sh
set -eu
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$SELF")"
if [ "$(uname -s)" != Darwin ]; then echo "Dieses Paket ist für macOS."; exit 1; fi
if [ "$(id -u)" != 0 ]; then
  echo "Vigil XDR – sichtbarer Systemdienst (launchd). Nur auf autorisierten Macs installieren."
  printf 'Installieren? [j/N] '; read -r answer
  case "$answer" in j|J|y|Y) exec sudo /bin/sh "$SELF";; *) exit 0;; esac
fi
PY=""
for p in /Library/Frameworks/Python.framework/Versions/3.*/bin/python3 /usr/bin/python3; do
  if [ -x "$p" ] && [ "$(/usr/bin/stat -Lf %u "$p")" = 0 ] && "$p" -c 'import sys; assert sys.version_info >= (3,10)' 2>/dev/null; then PY="$p"; break; fi
done
if [ -z "$PY" ]; then echo "Vertrauenswürdiges, root-eigenes Python 3.10+ systemweit installieren."; exit 1; fi
"$PY" -c 'import json,ssl; c=json.load(open("bootstrap.json")); assert c.get("enrollment_token"),"Demo-Vorlage: echten Installer vom eigenen Server erstellen"; assert not c.get("pq_required") or ssl.OPENSSL_VERSION_INFO[:2]>=(3,5),"PQ benötigt Python mit OpenSSL 3.5+"'
CODE="/Library/VigilXDR"
DATA="/Library/Application Support/VigilXDR"
PLIST="/Library/LaunchDaemons/com.vigil.xdr.agent.plist"
if [ -e "/Library/ManPollXDR" ] || [ -e "/Library/Application Support/ManPollXDR" ] || [ -e "/Library/LaunchDaemons/com.manpoll.xdr.agent.plist" ]; then echo "Alt-Agent erkannt; zuerst kontrolliert migrieren."; exit 1; fi
if [ -e "$CODE" ] || [ -e "$DATA" ] || [ -e "$PLIST" ]; then echo "Vigil bereits installiert; bitte Upgrade/Deinstallation kontrollieren."; exit 1; fi
if ! /usr/bin/dscl . -read /Users/_vigil >/dev/null 2>&1; then
  if /usr/bin/dscl . -read /Groups/_vigil >/dev/null 2>&1; then echo "Dienstgruppe besteht bereits; Administratorprüfung erforderlich."; exit 1; fi
  n=400
  while [ "$n" -lt 500 ]; do
    if ! /usr/bin/dscl . -list /Users UniqueID | /usr/bin/awk -v n="$n" '$2==n{found=1} END{exit !found}' && ! /usr/bin/dscl . -list /Groups PrimaryGroupID | /usr/bin/awk -v n="$n" '$2==n{found=1} END{exit !found}'; then break; fi
    n=$((n+1))
  done
  [ "$n" -lt 500 ] || { echo "Keine freie Dienst-UID/GID"; exit 1; }
  /usr/bin/dscl . -create /Groups/_vigil PrimaryGroupID "$n"
  /usr/bin/dscl . -create /Users/_vigil UniqueID "$n"
  /usr/bin/dscl . -create /Users/_vigil PrimaryGroupID "$n"
  /usr/bin/dscl . -create /Users/_vigil RealName "Vigil XDR Dienst"
  /usr/bin/dscl . -create /Users/_vigil UserShell /usr/bin/false
  /usr/bin/dscl . -create /Users/_vigil NFSHomeDirectory /var/empty
  /usr/bin/dscl . -create /Users/_vigil Password '*'
fi
/usr/bin/install -d -o root -g wheel -m 0755 "$CODE"
/usr/bin/install -d -o _vigil -g _vigil -m 0700 "$DATA"
for f in agent.py monitor.py pq_tls.py agent_update.py pq-openssl.cnf LICENSE NOTICE; do /usr/bin/install -o root -g wheel -m 0644 "$f" "$CODE/$f"; done
/usr/bin/install -o _vigil -g _vigil -m 0600 bootstrap.json "$DATA/agent.json"
"$PY" - "$PY" "$CODE" "$DATA" "$PLIST" <<'PY'
import os,plistlib,sys
py,code,data,plist=sys.argv[1:]
d={"Label":"com.vigil.xdr.agent","ProgramArguments":[py,code+"/agent.py","--config",data+"/agent.json"],"UserName":"_vigil","GroupName":"_vigil","RunAtLoad":True,"KeepAlive":{"SuccessfulExit":False},"ThrottleInterval":30,"StandardOutPath":data+"/agent.log","StandardErrorPath":data+"/agent.log","Umask":63}
with open(plist,"wb") as f:plistlib.dump(d,f)
os.chmod(plist,0o644)
PY
/usr/sbin/chown root:wheel "$PLIST"
/bin/launchctl bootstrap system "$PLIST"
/bin/launchctl kickstart system/com.vigil.xdr.agent
echo "Vigil-Systemdienst installiert. Registrierung im Dashboard prüfen."
echo "Administrator kann den Dienst mit launchctl bootout system/com.vigil.xdr.agent stoppen."
