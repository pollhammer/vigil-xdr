#!/bin/bash
# Non-root checks for Git staging and atomic switching. No APT or systemd changes.
set -Eeuo pipefail
SRC=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
source "$SRC/deploy/common.sh"
tmp=$(mktemp -d "$SRC/.deployment-test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
APP="$tmp/app"
mkdir -p "$APP/releases" "$tmp/repo"
git init --quiet -b main "$tmp/repo"
git -C "$tmp/repo" config user.email test@example.invalid
git -C "$tmp/repo" config user.name test
cp -R "$SRC/endpoint-kit" "$SRC/dist" "$tmp/repo/"
find "$tmp/repo" -type d -name __pycache__ -prune -exec rm -rf {} +
git -C "$tmp/repo" add .
git -C "$tmp/repo" commit --quiet -m initial
git clone --quiet --bare "$tmp/repo" "$APP/source.git"
first=$(git -C "$tmp/repo" rev-parse HEAD)
# chown is a privileged deployment operation: mock only this property.
chown(){ :; }
stage_git "$first"
switch_release "$APP/releases/$first"
[[ $(readlink -f "$APP/current") == "$APP/releases/$first" ]]
printf '\n<!-- test -->\n' >> "$tmp/repo/dist/index.html"
git -C "$tmp/repo" commit --quiet -am update
second=$(git -C "$tmp/repo" rev-parse HEAD)
git --git-dir="$APP/source.git" fetch --quiet "$tmp/repo" main
git --git-dir="$APP/source.git" merge-base --is-ancestor "$first" "$second"
stage_git "$second"
switch_release "$APP/releases/$second"
[[ $(readlink -f "$APP/current") == "$APP/releases/$second" ]]
switch_release "$APP/releases/$first"
[[ $(readlink -f "$APP/current") == "$APP/releases/$first" ]]
if git --git-dir="$APP/source.git" merge-base --is-ancestor "$second" "$first"; then fail "Downgrade-Prüfung fehlgeschlagen."; fi
ln -s /etc/passwd "$tmp/repo/dist/invalid"
git -C "$tmp/repo" add dist/invalid
git -C "$tmp/repo" commit --quiet -m symlink
bad=$(git -C "$tmp/repo" rev-parse HEAD)
git --git-dir="$APP/source.git" fetch --quiet "$tmp/repo" main
if verify_tree "$bad" >/dev/null 2>&1; then fail "Symlink-Prüfung fehlgeschlagen."; fi
validate_repo https://github.com/pollhammer/vigilyn-xdr.git
validate_repo git@github.com:pollhammer/vigilyn-xdr.git
if (validate_repo 'https://token@github.com/pollhammer/vigilyn-xdr.git') >/dev/null 2>&1; then fail "URL-Prüfung fehlgeschlagen."; fi
echo 'Deployment: staging, atomic switch, fallback pointer, ancestry, symlink rejection and URL validation passed.'
