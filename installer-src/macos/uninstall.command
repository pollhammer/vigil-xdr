#!/bin/sh
set -eu
if [ "$(id -u)" != 0 ]; then
  printf 'Vigil-Dienst stoppen und deinstallieren? [j/N] '; read -r yes
  case "$yes" in j|J|y|Y) exec sudo /bin/sh "$0";; *) exit 0;; esac
fi
/bin/launchctl bootout system/com.vigil.xdr.agent 2>/dev/null || true
/bin/rm -f /Library/LaunchDaemons/com.vigil.xdr.agent.plist
/bin/rm -f /Library/VigilXDR/agent.py /Library/VigilXDR/monitor.py /Library/VigilXDR/pq_tls.py /Library/VigilXDR/pq-openssl.cnf
/bin/rmdir /Library/VigilXDR 2>/dev/null || true
echo "Dienst entfernt. Geschützte lokale Registrierung/Historie in /Library/Application Support/VigilXDR bleiben zur kontrollierten Bereinigung erhalten."
