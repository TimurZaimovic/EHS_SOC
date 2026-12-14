#!/usr/bin/env bash
# Deploy the EHS WatchGuard Firebox decoders and rules on EHS-SOC-01, validate them, restart
# wazuh-manager and check every line in samples.txt against its expected rule with
# wazuh-logtest. Any failure restores the previous files and restarts again.
# The syslog receiver itself is set up by deploy/pilot/firebox/wazuh-syslog-receiver.sh.
#
# Usage: sudo ./deploy-watchguard.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
OSSEC=/var/ossec
DEC="$OSSEC/etc/decoders/ehs_watchguard_decoders.xml"
RULES="$OSSEC/etc/rules/ehs_watchguard_rules.xml"
TS="$(date -u +%Y%m%dT%H%M%SZ)"

echo "== backup"
for f in "$DEC" "$RULES"; do [[ -f $f ]] && cp -p "$f" "$f.bak.$TS"; done

rollback() {
  echo "!! $1 - restoring the previous files"
  for f in "$DEC" "$RULES"; do
    if [[ -f "$f.bak.$TS" ]]; then cp -p "$f.bak.$TS" "$f"; else rm -f "$f"; fi
  done
  systemctl restart wazuh-manager
  exit 2
}

echo "== install"
install -o wazuh -g wazuh -m 660 "$HERE/ehs_watchguard_decoders.xml" "$DEC"
install -o wazuh -g wazuh -m 660 "$HERE/ehs_watchguard_rules.xml" "$RULES"

echo "== validate (wazuh-analysisd -t)"
"$OSSEC/bin/wazuh-analysisd" -t || rollback "ruleset does not load"

echo "== restart wazuh-manager"
systemctl restart wazuh-manager
sleep 10
systemctl is-active --quiet wazuh-manager || rollback "wazuh-manager did not start"

echo "== wazuh-logtest against samples.txt"
fail=0
while IFS='|' read -r want line; do
  [[ -z $want || $want == \#* ]] && continue
  got="$(printf '%s\n' "$line" | timeout 30 "$OSSEC/bin/wazuh-logtest" 2>&1 \
         | grep -oE "id: '[0-9]+'" | tail -1 | grep -oE '[0-9]+' || true)"
  if [[ $got == "$want" ]]; then echo "   ok   $want"; else echo "   FAIL want $want got ${got:-none}: ${line:0:90}"; fail=1; fi
done < "$HERE/samples.txt"
[[ $fail -eq 0 ]] || rollback "a sample did not match its expected rule"

logger -t ehs-pilot "deployed WatchGuard decoders/rules by ${SUDO_USER:-root}"
echo "Done. Rules loaded: $(grep -c '<rule id="1006' "$RULES")"
