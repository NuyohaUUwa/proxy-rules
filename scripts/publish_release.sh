#!/usr/bin/env bash
set -euo pipefail
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

REGEX_FILE="${HOME}/.config/proxy-rules-forbidden.regex"
if [ -f "$REGEX_FILE" ]; then
  export FORBIDDEN_REGEX="$(tr -d '\n' < "$REGEX_FILE")"
fi

python3 scripts/check.py
python3 scripts/build.py --out dist
python3 scripts/check.py --dist dist

if [ -z "${GITHUB_TOKEN:-}" ]; then
  echo "ERROR: GITHUB_TOKEN is not set in environment." >&2
  exit 1
fi

REMOTE_URL="$(git remote get-url origin)"
AUTH_HEADER="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 -w0)"
BUILD_TS="$(date -u +'%Y-%m-%d %H:%M:%S UTC')"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT
cp -a dist/. "$TMPDIR/"
cd "$TMPDIR"
git init -b release
git config user.name "$(git -C "$ROOT" config user.name || echo 'proxy-rules')"
git config user.email "$(git -C "$ROOT" config user.email || echo 'proxy-rules@users.noreply.github.com')"
git add -A
git commit -m "chore(release): build ${BUILD_TS}"
git remote add origin "$REMOTE_URL"
git -c "http.https://github.com/.extraheader=${AUTH_HEADER}" push --force origin release
echo "[RELEASE] Published clean orphan release branch successfully."
