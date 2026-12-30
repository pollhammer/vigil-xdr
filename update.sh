#!/bin/bash
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
# The installed updater and its helpers are root-owned and deliberately not replaced by fetched app code.
LIB=/opt/vigilyn-xdr/deploy/common.sh
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  printf '%s\n' 'sudo update [--yes] [--autoremove] [--host-only]' 'APT-Paketupdates, Vigilyn-Update mit Backup und TLS-Startprüfung, apt autoclean.' '--autoremove: zusätzlich nicht mehr benötigte Debian-Pakete entfernen (vorher Liste prüfen).' '--host-only: nur Debian aktualisieren; keine Vigilyn-Release-Abfrage.'
  exit 0
fi
[[ -r $LIB ]] || { echo "Bitte install.sh zuerst ausführen."; exit 1; }
source "$LIB"
root_only; check_debian; lock_deploy
YES=0 AUTO=0 HOST_ONLY=0
for arg in "$@"; do case "$arg" in --yes) YES=1;; --autoremove) AUTO=1;; --host-only) HOST_ONLY=1;; *) fail "Unbekannte Option: $arg";; esac; done
[[ -L $APP/current && -f $ETC/controller.json ]] || fail "Vigilyn ist nicht vollständig installiert."
old=$(readlink -f "$APP/current")
[[ $old == "$APP/releases/"* ]] || fail "Unerwarteter Release-Pfad."
new=$old
if (( ! HOST_ONLY )); then
  read_repo
  log "Prüfe GitHub-Quelle (main): $REPO"
  repo_fetch "$REPO"
  rev=$(release_id)
  if [[ ${old##*/} =~ ^[0-9a-f]{40,64}$ ]]; then
    git --git-dir="$APP/source.git" merge-base --is-ancestor "${old##*/}" "$rev" || fail "Keine Fast-Forward-Aktualisierung; Historie prüfen."
  else
    log "Erste Aktualisierung einer Archivinstallation: GitHub-Quelle muss vom Administrator verifiziert sein."
  fi
  new="$APP/releases/$rev"
  [[ $new == "$old" ]] || stage_git "$rev"
fi
log "Debian-Paketupdate und ggf. Vigilyn-Wechsel auf ${new##*/}. Kein Distributionswechsel; kein automatischer Neustart."
if (( ! YES )); then read -r -p "Wartungsfenster bereit? [j/N] " answer; [[ $answer == j || $answer == J ]] || fail "Abgebrochen."; fi
# Stop only for the application change; Debian's package scripts may independently restart services.
apt-get update
apt-get -y upgrade --no-remove
if ! check_runtime; then fail "Kryptografie-Laufzeit nicht kompatibel. Anwendung nicht gewechselt."; fi
if [[ $new != "$old" ]]; then
  log "Sichere aktuelle Konfiguration und SQLite-Datenbank."
  backup=$(mktemp -d "$BACKUPS/$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
  chmod 0700 "$backup"
  # Always record the previous release, including a failed update's backup.
  printf '%s\n' "$old" > "$backup/previous-release"
  tar -C /etc -czf "$backup/config.tar.gz" vigilyn-xdr
  stopped=1
  switched=0
  db="$STATE/controller.db"
  # With the service stopped, SQLite main and any sidecars form a consistent snapshot.
  rollback(){
    local code=$?
    trap - EXIT INT TERM
    if (( stopped )); then
      log "Update fehlgeschlagen; vorherige Anwendung wird wieder gestartet."
      systemctl stop "$SERVICE" || true
      if (( switched )); then
        rm -f -- "$db" "$db-wal" "$db-shm" "$db-journal"
        for f in "$backup"/controller.db*; do
          [[ -f $f ]] || continue
          install -m 0600 -o vigilyn -g vigilyn "$f" "$STATE/${f##*/}"
        done
        switch_release "$old"
      fi
      systemctl start "$SERVICE" || true
      if health; then log "Vorherige Anwendung wieder erreichbar."; else log "Alte Anwendung nicht erreichbar; Dienstjournal prüfen."; fi
      log "Backup: $backup (Debian-Paketupdates werden nicht zurückgerollt)."
    fi
    exit "$code"
  }
  trap rollback EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  systemctl stop "$SERVICE"
  for f in "$db" "$db-wal" "$db-shm" "$db-journal"; do
    if [[ -e $f || -L $f ]]; then
      [[ -f $f && ! -L $f ]] || fail "Unerwartete Datenbankdatei."
      cp --reflink=auto -- "$f" "$backup/${f##*/}"
    fi
  done
  [[ -f $backup/controller.db ]] || fail "Datenbank fehlt."
  sync -f "$backup"
  switched=1
  switch_release "$new"
  systemctl start "$SERVICE"
  health || fail "HTTPS-Startprüfung fehlgeschlagen."
  stopped=0
  trap - EXIT INT TERM
  log "Vigilyn aktualisiert; Backup: $backup"
else
  # Restart after host library upgrades, including OpenSSL.
  systemctl restart "$SERVICE"
  health || fail "Dienst nach Host-Update nicht erreichbar. journalctl -u $SERVICE prüfen."
  log "Vigilyn unverändert; Dienst mit aktueller Laufzeit neu gestartet."
fi
log "APT-Cache bereinigen."
apt-get autoclean
if (( AUTO )); then
  apt-get -s autoremove
  if (( ! YES )); then
    read -r -p "Angezeigte verwaiste Pakete entfernen? [j/N] " answer
    if [[ $answer == j || $answer == J ]]; then apt-get -y autoremove; else log "Autoremove übersprungen."; fi
  else apt-get -y autoremove; fi
else
  log "Verwaiste Pakete nur anzeigen; für Entfernung: sudo update --autoremove"
  apt-get -s autoremove
fi
[[ ! -e /run/reboot-required ]] || log "Debian empfiehlt einen Neustart. Bitte Wartungsfenster planen."
log "Fertig. Benutzer, Geräte, PKI, Auditdaten und Backups werden nicht bereinigt."
