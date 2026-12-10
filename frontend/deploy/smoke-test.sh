#!/usr/bin/env bash
# Checks a running portal container. Usage: smoke-test.sh <base-url> <expected-keycloak-origin>
# Used by CI against the built image; also handy after a pilot deployment.
set -euo pipefail
BASE="${1:?base url}"
ORIGIN="${2:?expected Keycloak origin}"
fails=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }

h() { curl -s -D - -o /dev/null "$BASE$1"; }
body() { curl -s "$BASE$1"; }
code() { curl -s -o /dev/null -w '%{http_code}' "$BASE$1"; }

root_headers="$(h /)"
check "health endpoint"                 '[ "$(body /healthz)" = "ok" ]'
check "index served"                    'body / | grep -q "<div id=\"root\">"'
check "deep link falls back to index"   'body /events/01ABC | grep -q "<div id=\"root\">"'
check "index is not cached"             'grep -qi "^cache-control: no-store" <<<"$root_headers"'
check "CSP present and strict"          'grep -qi "^content-security-policy: default-src '"'"'self'"'"'; script-src '"'"'self'"'"';" <<<"$root_headers"'
check "CSP allows Keycloak origin"      'grep -i "^content-security-policy:" <<<"$root_headers" | grep -q "connect-src '"'"'self'"'"' $ORIGIN;"'
check "framing denied"                  'grep -qi "^x-frame-options: DENY" <<<"$root_headers"'
check "nosniff"                         'grep -qi "^x-content-type-options: nosniff" <<<"$root_headers"'
check "no referrer"                     'grep -qi "^referrer-policy: no-referrer" <<<"$root_headers"'
check "server version hidden"           '! grep -qiE "^server: nginx/[0-9]" <<<"$root_headers"'
check "config.json has authority"       'body /config.json | grep -q "\"oidcAuthority\":\"$ORIGIN"'
check "config.json is JSON, not cached" 'h /config.json | grep -qi "^content-type: application/json" && h /config.json | grep -qi "^cache-control: no-store"'
asset="$(body / | grep -oE '/assets/[^"]+\.js' | head -1)"
check "hashed assets cached long"       '[ -n "$asset" ] && h "$asset" | grep -qi "immutable"'
check "assets carry CSP too"            '[ -n "$asset" ] && h "$asset" | grep -qi "^content-security-policy:"'
check "missing asset is 404"            '[ "$(code /assets/nope.js)" = "404" ]'
check "/api is proxied (not index)"     '! body /api/v1/me | grep -q "<div id=\"root\">"'

[ "$fails" -eq 0 ] && echo "all checks passed" || { echo "$fails check(s) failed"; exit 1; }
