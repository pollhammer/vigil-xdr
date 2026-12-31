#!/bin/bash
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
SRC=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source "$SRC/deploy/common.sh"
usage(){
  cat <<'HELP'
sudo ./install.sh --host xdr.firma.example [--bind 0.0.0.0] [--repo <GitHub-URL>] [--public-dashboard-port 8443] [--public-agent-port 8444] [--yes]
--host   DNS-Name oder IPv4-Adresse, die Clients tatsächlich erreichen
--bind   IPv4-Adresse (Standard 127.0.0.1; LAN-Zugriff explizit freigeben)
--public-dashboard-port   Externer TCP-Port am Proxy (Standard 8443)
--public-agent-port       Externer TCP-Port für PQ-Agenten (Standard 8444)
--repo   vertrauenswürdiges GitHub-Repository, Branch main; für Updates
--yes    ausdrücklich ohne interaktive Bestätigung installieren
HELP
}
HOST= BIND=127.0.0.1 REPO= YES=0 PUBLIC_DASH=8443 PUBLIC_AGENT=8444
while (($#)); do
 case "$1" in
  --host|--bind|--repo|--public-dashboard-port|--public-agent-port) [[ $# -ge 2 && -n $2 ]] || fail "Wert für $1 fehlt."; case "$1" in --host) HOST=$2;; --bind) BIND=$2;; --repo) REPO=$2;; --public-dashboard-port) PUBLIC_DASH=$2;; --public-agent-port) PUBLIC_AGENT=$2;; esac; shift 2;;
  --yes) YES=1; shift;;
  -h|--help) usage; exit 0;;
  *) fail "Unbekannte Option: $1";;
 esac
done
root_only; check_debian; lock_deploy
for old in /opt/vigilyn-xdr /etc/vigilyn-xdr /var/lib/vigilyn-xdr /etc/systemd/system/vigilyn-xdr.service /usr/local/sbin/vigilyn-update; do
  [[ ! -e $old && ! -L $old ]] || fail "Alte Vigilyn-Installation erkannt. Vorhandene Daten nicht überschreiben; siehe Migrationshinweise in README."
done
if [[ -z $HOST && -t 0 ]]; then read -r -p "Öffentlicher Vigil-Servername: " HOST; fi
[[ -n $HOST ]] || { usage; fail "Servername angeben."; }
[[ $HOST =~ ^[A-Za-z0-9.-]+$ && $BIND =~ ^[0-9.]+$ && $PUBLIC_DASH =~ ^[0-9]{1,5}$ && $PUBLIC_AGENT =~ ^[0-9]{1,5}$ ]] || fail "DNS-Name oder IPv4-Adresse erforderlich."
[[ ! -e $APP/current && ! -e $ETC/controller.json && ! -e $STATE/controller.db && ! -e /etc/systemd/system/"$SERVICE" && ! -e /usr/local/sbin/vigil-update && ! -L /usr/local/sbin/vigil-update && ! -e /usr/local/sbin/vigil-configure && ! -L /usr/local/sbin/vigil-configure ]] || fail "Installation vorhanden oder unvollständig; niemals überschreiben. Für Updates sudo vigil-update verwenden."
# Only infer the remote for a real top-level Git checkout.
REV=
if command -v git >/dev/null && [[ -d $SRC/.git ]]; then
  REV=$(git -c safe.directory="$SRC" -C "$SRC" rev-parse HEAD)
  [[ -n $REPO ]] || REPO=$(git -c safe.directory="$SRC" -C "$SRC" remote get-url origin 2>/dev/null || true)
fi
[[ -z $REPO ]] || validate_repo "$REPO"
log "Installation auf Debian. HTTPS 8443 (Dashboard), 8444 (Agenten), Bind: $BIND"
[[ -n $REPO ]] || log "Archivinstallation ohne GitHub-Quelle: später explizit konfigurieren."
if (( ! YES )); then
  read -r -p "APT-Abhängigkeiten installieren und Dienst anlegen? [j/N] " answer
  [[ $answer == j || $answer == J ]] || fail "Abgebrochen."
fi
apt-get update
apt-get install -y --no-install-recommends python3 openssl ca-certificates git util-linux adduser openssh-client tzdata
check_runtime
check_release "$SRC"
python3 - "$HOST" "$BIND" "$PUBLIC_DASH" "$PUBLIC_AGENT" <<'PY'
import ipaddress,re,sys
host,bind,ds,ag=sys.argv[1:]
if not (1<=int(ds)<=65535 and 1<=int(ag)<=65535 and int(ds)!=int(ag)):sys.exit("Zwei unterschiedliche externe TCP-Ports erforderlich")
ipaddress.IPv4Address(bind)
try:
    ipaddress.IPv4Address(host)
except ValueError:
    if len(host)>253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",p) for p in host.split(".")):
        sys.exit("Ungültiger DNS-Name oder IPv4-Adresse")
PY
if ! getent passwd vigil >/dev/null; then
  adduser --system --group --no-create-home --home /nonexistent --shell /usr/sbin/nologin vigil
else
  fail "Dienstkonto vigil existiert bereits; Installation prüfen."
fi
install -d -m 0755 "$APP" "$APP/releases" "$APP/deploy"
install -d -m 0750 -o root -g vigil "$ETC"
install -d -m 0700 -o vigil -g vigil "$STATE"
install -d -m 0700 "$BACKUPS"
# Installation from the locally reviewed package; only application directories deployed.
release="$APP/releases/${REV:-initial-0.24.0}"
install -d -m 0755 "$release"
if [[ -n $REV ]]; then
  # The installed application must correspond to its recorded commit.
  git -c safe.directory="$SRC" -C "$SRC" archive "$REV" endpoint-kit dist | tar --extract --directory="$release" --no-same-owner --no-same-permissions
else
  cp -R -- "$SRC/endpoint-kit" "$SRC/dist" "$release/"
fi
chown -R root:root "$release"
chmod -R u=rwX,go=rX "$release"
check_release "$release"
# Initial private CA and bootstrap token generated locally.
TMP=$(mktemp -d "$ETC/.provision.XXXXXX")
trap 'rm -rf -- "$TMP"' EXIT
python3 "$release/endpoint-kit/provision.py" --enrollment-only --controller "https://$HOST:$PUBLIC_DASH" --output "$TMP/config"
python3 "$release/endpoint-kit/pq_provision.py" --host "$HOST" --public-dashboard-port "$PUBLIC_DASH" --public-agent-port "$PUBLIC_AGENT" --output "$TMP/pki"
install -m 0640 -o root -g vigil "$TMP/config/controller.json" "$ETC/controller.json"
mv "$TMP/pki" "$ETC/pki"
chown root:vigil "$ETC/pki"; chmod 0750 "$ETC/pki"
for f in "$ETC/pki/"*.pem "$ETC/pki/manifest.json" "$ETC/pki/pq-openssl.cnf" "$ETC/pki/"*-server.key; do
  chown root:vigil "$f"; chmod 0640 "$f"
done
# CA signing keys accessible only to root. Move to offline storage after backup.
chmod 0600 "$ETC/pki/"*-ca.key
printf 'BIND=%s\n' "$BIND" > "$ETC/server.env"
chown root:vigil "$ETC/server.env"; chmod 0640 "$ETC/server.env"
if [[ -n $REPO ]]; then printf '%s\n' "$REPO" > "$ETC/repository"; chmod 0600 "$ETC/repository"; fi
install -m 0644 "$SRC/deploy/common.sh" "$APP/deploy/common.sh"
install -m 0644 "$SRC/deploy/healthcheck.py" "$APP/deploy/healthcheck.py"
install -m 0644 "$SRC/deploy/reconfigure.py" "$APP/deploy/reconfigure.py"
install -m 0755 "$SRC/deploy/vigil-configure" /usr/local/sbin/vigil-configure
install -m 0755 "$SRC/update.sh" /usr/local/sbin/vigil-update
if [[ ! -e /usr/local/sbin/update && ! -L /usr/local/sbin/update ]]; then
  ln -s /usr/local/sbin/vigil-update /usr/local/sbin/update
else
  log "Bestehender Befehl update bleibt unverändert. Verwende sudo vigil-update."
fi
switch_release "$release"
install -m 0644 "$SRC/deploy/vigil-xdr.service" /etc/systemd/system/"$SERVICE"
systemctl daemon-reload
systemctl enable --now "$SERVICE"
if ! health; then systemctl stop "$SERVICE"; fail "HTTPS-Startprüfung fehlgeschlagen. Konfiguration erhalten; journalctl -u $SERVICE prüfen."; fi
log "Vigil gestartet: https://$HOST:$PUBLIC_DASH (intern 8443; Agenten extern $PUBLIC_AGENT → intern 8444)"
printf 'Dashboard-CA: %s/pki/dashboard-ca.pem (vertrauenswürdig importieren)\nErstinstallation: sudo cat %s/controller.json (Admin-Token geheim halten).\nUpdate: sudo update bzw. sudo vigil-update\n' "$ETC" "$ETC"
