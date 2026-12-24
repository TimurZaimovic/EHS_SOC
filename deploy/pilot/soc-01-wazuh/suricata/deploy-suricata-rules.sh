#!/usr/bin/env bash
# EHS-SOC-01: install the EHS Suricata rules (ehs_suricata_rules.xml), validate them with
# wazuh-analysisd -t, then restart wazuh-manager. Rolls back if validation fails.
#
# Usage: sudo ./deploy-suricata-rules.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
OSSEC=/var/ossec
RULES="$OSSEC/etc/rules/ehs_suricata_rules.xml"
TS="$(date -u +%Y%m%dT%H%M%SZ)"

echo "== backup"
[[ -f "$RULES" ]] && cp -p "$RULES" "$RULES.bak.$TS"

echo "== install"
install -o wazuh -g wazuh -m 660 "$HERE/ehs_suricata_rules.xml" "$RULES"

echo "== validate rules (wazuh-analysisd -t)"
if ! "$OSSEC/bin/wazuh-analysisd" -t; then
  echo "!! validation failed - restoring the previous file"
  if [[ -f "$RULES.bak.$TS" ]]; then cp -p "$RULES.bak.$TS" "$RULES"; else rm -f "$RULES"; fi
  exit 2
fi

echo "== restart wazuh-manager"
systemctl restart wazuh-manager
sleep 8
systemctl is-active wazuh-manager
logger -t ehs-pilot "deployed $RULES by ${SUDO_USER:-root}"
echo "== loaded rules"
grep -c '<rule id="1007' "$RULES"
