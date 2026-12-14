#!/usr/bin/env bash
# Deploy the cloud-production FIM group config and the EHS mass-file-change rules on
# EHS-SOC-01, validate both, then restart wazuh-manager (agents reconnect on their own and
# pick up the new group config automatically).
#
# Usage: sudo ./deploy-fim.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
OSSEC=/var/ossec
GROUP=cloud-production
SHARED="$OSSEC/etc/shared/$GROUP/agent.conf"
RULES="$OSSEC/etc/rules/ehs_fim_rules.xml"
TS="$(date -u +%Y%m%dT%H%M%SZ)"

[[ -d "$OSSEC/etc/shared/$GROUP" ]] || { echo "group $GROUP does not exist"; exit 1; }

echo "== backup"
cp -p "$SHARED" "$SHARED.bak.$TS"
[[ -f "$RULES" ]] && cp -p "$RULES" "$RULES.bak.$TS"

echo "== install"
install -o wazuh -g wazuh -m 660 "$HERE/cloud-production.agent.conf" "$SHARED"
install -o wazuh -g wazuh -m 660 "$HERE/ehs_fim_rules.xml" "$RULES"

rollback() {
  echo "!! validation failed - restoring the previous files"
  cp -p "$SHARED.bak.$TS" "$SHARED"
  if [[ -f "$RULES.bak.$TS" ]]; then cp -p "$RULES.bak.$TS" "$RULES"; else rm -f "$RULES"; fi
  exit 2
}

echo "== validate group config"
"$OSSEC/bin/verify-agent-conf" -f "$SHARED" || rollback
echo "== validate rules (wazuh-analysisd -t)"
"$OSSEC/bin/wazuh-analysisd" -t || rollback

echo "== restart wazuh-manager"
systemctl restart wazuh-manager
sleep 8
systemctl is-active wazuh-manager
logger -t ehs-pilot "deployed FIM config for $GROUP and $RULES by ${SUDO_USER:-root}"
echo "== loaded rules"
grep -c '<rule id="1005' "$RULES"
echo "Done. Agents in $GROUP receive the new config within a few minutes and restart their FIM module."
