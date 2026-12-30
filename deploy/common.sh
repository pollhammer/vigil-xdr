#!/bin/bash
# Root-owned deployment helpers. Never source files from a fetched release.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
APP=/opt/vigilyn-xdr
ETC=/etc/vigilyn-xdr
STATE=/var/lib/vigilyn-xdr
BACKUPS=/var/backups/vigilyn-xdr
SERVICE=vigilyn-xdr.service
fail(){ printf 'Vigilyn: %s\n' "$*" >&2; exit 1; }
log(){ printf '\n[Vigilyn] %s\n' "$*"; }
root_only(){ [[ $EUID -eq 0 ]] || fail "Bitte mit sudo ausführen."; }
check_debian(){
  [[ -r /etc/os-release ]] || fail "Debian erforderlich."
  (. /etc/os-release; [[ ${ID:-} == debian ]]) || fail "Dieser Installer ist für Debian vorgesehen."
  [[ -d /run/systemd/system ]] || fail "Ein laufendes systemd ist erforderlich."
}
lock_deploy(){ exec 9>/run/lock/vigilyn-xdr.lock; flock -n 9 || fail "Eine Installation oder Aktualisierung läuft bereits."; }
check_runtime(){
  python3 - <<'PY'
import ssl,sys,subprocess,re
v=subprocess.check_output(["openssl","version"],text=True)
m=re.match(r"OpenSSL (\d+)\.(\d+)",v)
if not (sys.version_info >= (3,10) and ssl.OPENSSL_VERSION_INFO[:2] >= (3,5) and m and tuple(map(int,m.groups())) >= (3,5)):
    sys.exit("Python >= 3.10 mit OpenSSL >= 3.5 sowie OpenSSL-CLI >= 3.5 erforderlich. Kein klassischer TLS-Fallback.")
PY
}
validate_repo(){
  [[ $1 =~ ^https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(\.git)?$ || $1 =~ ^git@github\.com:[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(\.git)?$ ]] || fail "Nur GitHub-HTTPS oder GitHub-SSH ohne eingebettete Zugangsdaten zulässig."
}
# No checkout hooks, submodules, build scripts, dependency installers or root code from remote releases.
repo_fetch(){
  local repo=$1
  validate_repo "$repo"
  if [[ ! -d $APP/source.git ]]; then
    git init --bare --quiet "$APP/source.git"
  fi
  git --git-dir="$APP/source.git" -c core.hooksPath=/dev/null -c protocol.file.allow=never fetch --no-tags --no-recurse-submodules "$repo" '+refs/heads/main:refs/remotes/origin/main'
}
release_id(){ git --git-dir="$APP/source.git" rev-parse --verify 'refs/remotes/origin/main^{commit}'; }
verify_tree(){
  git --git-dir="$APP/source.git" ls-tree -r -z "$1" -- endpoint-kit dist | python3 -c '
import sys
entries=sys.stdin.buffer.read().split(b"\0")
for e in filter(None,entries):
    meta,name=e.split(b"\t",1)
    if meta.split()[0] not in (b"100644",b"100755") or any(p in (b"",b".",b"..") for p in name.split(b"/")) or any(c<32 for c in name):
        sys.exit("Unsafe Git tree entry in application release")
'
}
check_release(){
  for f in endpoint-kit/controller.py endpoint-kit/pq_tls.py endpoint-kit/accounts.py dist/index.html dist/app.js dist/manpoll-agent-kit.zip; do
    [[ -f $1/$f && ! -L $1/$f ]] || fail "Unvollständige Vigilyn-Version: $f fehlt."
  done
  [[ -z $(find "$1/endpoint-kit" "$1/dist" ! -type d ! -type f -print -quit) ]] || fail "Unerwarteter Dateityp im Release."
  # Parse Python without importing/executing downloaded files as root.
  python3 - "$1" <<'PY'
import ast,pathlib,sys
for f in (pathlib.Path(sys.argv[1])/"endpoint-kit").glob("*.py"):
    ast.parse(f.read_bytes(),filename=str(f))
PY
}
stage_git(){
  local rev=$1 target=$APP/releases/$1 stage
  if [[ -d $target ]]; then check_release "$target"; return; fi
  verify_tree "$rev"
  stage=$(mktemp -d "$APP/releases/.stage.XXXXXX")
  if ! (git --git-dir="$APP/source.git" archive "$rev" endpoint-kit dist | tar --extract --directory="$stage" --no-same-owner --no-same-permissions); then
    rm -rf -- "$stage"; fail "Release konnte nicht entpackt werden."
  fi
  check_release "$stage"
  chown -R root:root "$stage"
  chmod -R u=rwX,go=rX "$stage"
  mv -T -- "$stage" "$target"
}
switch_release(){
  local target=$1
  [[ -d $target && $target == "$APP/releases/"* ]] || fail "Ungültiger Release-Pfad."
  ln -s "$target" "$APP/.next-$$"
  mv -Tf "$APP/.next-$$" "$APP/current"
}
health(){
  local i
  for i in {1..20}; do
    if systemctl is-active --quiet "$SERVICE" &&
      runuser -u vigilyn -- env OPENSSL_CONF="$ETC/pki/pq-openssl.cnf" python3 "$APP/deploy/healthcheck.py" "$ETC" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}
read_repo(){
  [[ -r $ETC/repository ]] || fail "Kein GitHub-Repository konfiguriert; siehe README."
  IFS= read -r REPO < "$ETC/repository"
  validate_repo "$REPO"
}
