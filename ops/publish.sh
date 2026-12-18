#!/usr/bin/env bash
# Run after reviewing and pushing main. The VPS separately requires successful CI.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
die() { echo "$*" >&2; exit 1; }
key="$HOME/.ssh/bwmcp-release"
[[ -f "$key" ]] || die "Missing release key"
sha=$(git rev-parse HEAD)
check_main() {
  [[ "$(git symbolic-ref HEAD)" == refs/heads/main && "$(git rev-parse HEAD)" == "$sha" ]] || die "Expected unchanged main"
  status=$(git status --porcelain)
  [[ -z "$status" ]] || die "Review and commit pending changes first"
  [[ "$(git remote get-url origin)" == "$(git remote get-url --push origin)" ]] || die "Unexpected push URL"
  [[ "$(git ls-remote --exit-code origin refs/heads/main | cut -f1)" == "$sha" ]] || die "Origin main differs"
}
check_main
tmp=$(mktemp -d "${TMPDIR:-/tmp}/bwmcp.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
src="$tmp/src"
mkdir "$src"
git archive "$sha" | tar -xf - -C "$src"
(
  cd "$src"
  [[ ! -e dist && ! -L dist ]] || die "Expected an empty build target"
  npm ci --ignore-scripts --no-audit --no-fund
  ./node_modules/.bin/tsc --sourceMap false
  [[ -f dist/index.js ]] || die "Missing entry point"
  [[ -z "$(find dist ! -type d ! \( -type f -name '*.js' \) -print)" ]] || die "Unexpected build output"
  if grep -rFq -- "$tmp" dist; then die "Temporary path in output"; fi
)
# Stage only generated JavaScript and the original committed manifests.
tree=$(
  export GIT_INDEX_FILE="$tmp/index"
  git read-tree --empty
  git restore --source="$sha" --staged -- package.json package-lock.json
  git --work-tree="$src" add -f -- dist
  git write-tree
)
check_main
release=$(git -c gpg.format=ssh -c user.signingkey="$key" commit-tree -S "$tree" -p "$sha" -m "Release $sha")
git push --no-follow-tags origin "$release:refs/tags/bwmcp-$sha"
