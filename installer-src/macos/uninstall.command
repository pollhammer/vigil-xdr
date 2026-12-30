#!/bin/sh
set -eu
if [ "$(id -u)" != 0 ]; then
  printf 'ManPoll-Dienst stoppen und deinstallieren? [j/N] '; read -r yes
  case "$yes" in j|J|y|Y) exec sudo /bin/sh "$0";; *) exit 0;; esac
fi
/bin/launchctl bootout system/com.manpoll.xdr.agent 2>/dev/null || true
/bin/rm -f /Library/LaunchDaemons/com.manpoll.xdr.agent.plist
/bin/rm -f /Library/ManPollXDR/agent.py /Library/ManPollXDR/monitor.py /Library/ManPollXDR/pq_tls.py /Library/ManPollXDR/pq-openssl.cnf
/bin/rmdir /Library/ManPollXDR 2>/dev/null || true
echo "Dienst entfernt. Geschützte lokale Registrierung/Historie in /Library/Application Support/ManPollXDR bleiben zur kontrollierten Bereinigung erhalten."
