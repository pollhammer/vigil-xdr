#!/bin/bash
# Explicitly run on an authorized Debian/Ubuntu endpoint, from a reviewed checkout.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
[[ $EUID -eq 0 ]] || { echo "Run with sudo" >&2; exit 1; }
[[ $# -ge 1 && $# -le 2 ]] || { echo "Usage: sudo bash deploy/install-agent-updater.sh PUBLIC_KEY.pem [--automatic]"; exit 1; }
KEY=$1
MODE=manual
if [[ $# == 2 ]]; then [[ $2 == --automatic ]] || exit 1; MODE=automatic; fi
SRC=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ -r /etc/os-release ]] && (. /etc/os-release; [[ ${ID:-} == debian || ${ID:-} == ubuntu ]])
[[ $(systemctl show -p User --value manpoll-agent.service) == manpoll-agent ]] || { echo "Unprivileged Vigilyn agent service required"; exit 1; }
systemctl is-active --quiet manpoll-agent.service || { echo "Existing healthy agent required"; exit 1; }
[[ ! -e /opt/vigilyn-agent && ! -L /opt/vigilyn-agent && ! -e /opt/vigilyn-agent-updater && ! -e /etc/manpoll-agent-update && ! -e /etc/systemd/system/manpoll-agent.service.d/90-vigilyn-update.conf ]] || { echo "Updater already installed; review existing configuration"; exit 1; }
python3 - "$SRC" "$KEY" <<'PY'
import os,pathlib,sys
sys.path.insert(0,str(pathlib.Path(sys.argv[1])/"endpoint-kit"))
from agent_update import validate_public,ast_version,version_tuple,FILES,root_owned
p=pathlib.Path("/usr/lib/manpoll-agent")
if version_tuple(ast_version(p/"monitor.py"))<(0,13,0) or not all(root_owned(p/x) for x in FILES):
    sys.exit("Install the reviewed 0.13.0+ agent first")
print("Signing public-key fingerprint:",validate_public(sys.argv[2]))
PY
read -r -p "Enable signed update staging (mode: $MODE) for this lab endpoint? [y/N] " answer
[[ $answer == y || $answer == Y || $answer == j || $answer == J ]] || exit 1
install -d -o root -g root -m 0755 /opt/vigilyn-agent /opt/vigilyn-agent/releases /opt/vigilyn-agent-updater
install -d -o root -g manpoll-agent -m 0750 /etc/manpoll-agent-update
install -o root -g manpoll-agent -m 0640 "$KEY" /etc/manpoll-agent-update/public.pem
printf '{"mode":"%s"}\n' "$MODE" >/etc/manpoll-agent-update/policy.json
chown root:manpoll-agent /etc/manpoll-agent-update/policy.json; chmod 0640 /etc/manpoll-agent-update/policy.json
install -o root -g root -m 0644 "$SRC/endpoint-kit/agent_update.py" /opt/vigilyn-agent-updater/agent_update.py
install -o root -g root -m 0644 "$SRC/deploy/agent-updater.py" /opt/vigilyn-agent-updater/apply.py
ln -s /usr/lib/manpoll-agent /opt/vigilyn-agent/current
install -d -o root -g root -m 0755 /etc/systemd/system/manpoll-agent.service.d
cat >/etc/systemd/system/manpoll-agent.service.d/90-vigilyn-update.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/bin/python3 /opt/vigilyn-agent/current/agent.py --config /var/lib/manpoll-agent/agent.json
UNIT
chmod 0644 /etc/systemd/system/manpoll-agent.service.d/90-vigilyn-update.conf
install -o root -g root -m 0644 "$SRC/deploy/vigilyn-agent-update.service" /etc/systemd/system/vigilyn-agent-update.service
install -o root -g root -m 0644 "$SRC/deploy/vigilyn-agent-update.timer" /etc/systemd/system/vigilyn-agent-update.timer
systemctl daemon-reload
if ! systemctl restart manpoll-agent.service; then
  rm /etc/systemd/system/manpoll-agent.service.d/90-vigilyn-update.conf
  systemctl daemon-reload; systemctl restart manpoll-agent.service
  echo "Updater setup failed; original service restored. Review files manually." >&2; exit 1
fi
if [[ $MODE == automatic ]]; then systemctl enable --now vigilyn-agent-update.timer; fi
printf '%s\n' "Updater enabled in $MODE mode. Manual apply: sudo systemctl start vigilyn-agent-update.service"
