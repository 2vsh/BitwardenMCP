#!/bin/bash
# Install outside the checkout. Only the pinned reviewer may publish a release.
set -euo pipefail
umask 077
base="$HOME/.local/share/bwmcp"
cd "$base"
exec 9>deploy.lock
flock -n 9 || exit 0
repo=https://github.com/2vsh/BitwardenMCP.git
export GIT_TERMINAL_PROMPT=0 GIT_NO_REPLACE_OBJECTS=1
git_store() { git --git-dir=source.git "$@"; }
switch_release() {
  ln -sfn "$1" pending
  mv -Tf pending "${2:-current}"
}
healthy() {
  for attempt in {1..20}; do
    sleep 1
    if systemctl --user is-active --quiet bwmcp.service &&
       curl -fsS --max-time 3 http://127.0.0.1:8787/.well-known/oauth-authorization-server >/dev/null &&
       [[ "$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:8787/mcp)" == 401 ]]; then return 0; fi
  done
  return 1
}
old=$(readlink last-good)
if [[ "$(readlink current || true)" != "$old" ]]; then
  switch_release "$old"
  systemctl --user restart bwmcp.service
fi
git_store fetch --depth=1 --no-tags "$repo" refs/heads/main
sha=$(git_store rev-parse FETCH_HEAD)
if [[ "$(cat "$old/.revision")" == "$sha" ]]; then
  if ! healthy; then
    systemctl --user restart bwmcp.service
    healthy
  fi
  echo "Already deployed $sha"
  exit 0
fi
tag="refs/tags/bwmcp-$sha"
if [[ -z "$(git ls-remote --refs "$repo" "$tag")" ]]; then
  echo "Waiting for signed release for $sha"
  exit 0
fi
git_store fetch --depth=2 --no-tags "$repo" "$tag"
artifact=$(git_store rev-parse 'FETCH_HEAD^{commit}')
git_store -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$base/allowed_signers" verify-commit "$artifact"
[[ "$(git_store show -s --format=%P "$artifact")" == "$sha" ]]
git_store diff --quiet "$sha" "$artifact" -- package.json package-lock.json
[[ "$(git_store ls-tree --name-only "$artifact")" == $'dist\npackage-lock.json\npackage.json' ]]
if git_store ls-tree -r "$artifact" | grep -v '^100644 blob ' > invalid-modes; then
  echo "Unexpected artifact mode" >&2
  exit 1
fi
curl --max-time 30 -fsS "https://api.github.com/repos/2vsh/BitwardenMCP/actions/workflows/ci.yml/runs?event=push&branch=main&head_sha=$sha&per_page=1" > runs.json
if ! python3 - "$sha" <<'PY'
import json,sys
runs=json.load(open("runs.json"))["workflow_runs"]
sys.exit(0 if runs and all(runs[0].get(k)==v for k,v in dict(head_sha=sys.argv[1],head_branch="main",event="push",conclusion="success",status="completed").items()) else 1)
PY
then
  echo "Waiting for successful CI for $sha"
  exit 0
fi
next=$(mktemp -d "$base/releases/$sha.XXXXXXXX")
cleanup() {
  if [[ "$(readlink "$base/current" || true)" != "$next" ]]; then rm -rf -- "$next"; fi
}
trap cleanup EXIT
git_store archive "$artifact" | tar -x -C "$next"
(cd "$next" && npm ci --ignore-scripts --omit=dev --no-fund --no-audit)
[[ "$(git ls-remote "$repo" refs/heads/main | cut -f1)" == "$sha" ]]
echo "$sha" > "$next/.revision"
echo "$artifact" > "$next/.artifact"
switch_release "$next"
if systemctl --user restart bwmcp.service && healthy; then
  switch_release "$next" last-good
  echo "Deployed $sha"
  for release in "$base"/releases/*; do
    [[ "$release" == "$next" || "$release" == "$old" ]] || rm -rf -- "$release"
  done
else
  switch_release "$old"
  systemctl --user reset-failed bwmcp.service || true
  systemctl --user restart bwmcp.service
  healthy && echo "Rolled back to $old"
  exit 1
fi
