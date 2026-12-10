#!/usr/bin/env bash
# Pilot-phase agent registration on EHS-SOC-01 (until the EHS enrollment API is deployed).
# Creates the agent on the manager and prints its unique client key. No shared password.
#
# Usage: sudo ./register-agent.sh <agent-name> <group>
#   e.g. sudo ./register-agent.sh ehs-dc01 ehs-internal-hq
#
# Deliver the printed key to the endpoint over a trusted channel and import it there
# (see ../agents/). Treat the key as a secret; it identifies the agent.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
NAME="${1:?agent name}"; GROUP="${2:?group}"
[[ "$NAME" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || { echo "invalid agent name"; exit 1; }
[[ "$GROUP" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || { echo "invalid group"; exit 1; }

MA=/var/ossec/bin/manage_agents
AG=/var/ossec/bin/agent_groups
if /var/ossec/bin/agent_control -l | grep -q "Name: ${NAME},"; then
  echo "agent ${NAME} already exists"; exit 1
fi

# The group must exist before an agent can be assigned to it.
if ! "$AG" -l | grep -qE "^  ${GROUP} \("; then
  echo "== creating group ${GROUP}"
  "$AG" -a -g "$GROUP" -q
fi

"$MA" -a any -n "$NAME" >/dev/null
ID="$(/var/ossec/bin/agent_control -l | sed -n "s/.*ID: \([0-9]*\), Name: ${NAME},.*/\1/p" | head -1)"
[[ -n "$ID" ]] || { echo "registration failed"; exit 2; }

# An agent added with manage_agents while the manager runs is in client.keys but not yet
# in the manager's database; group assignment then fails ("Error 2003") and the agent
# stays "Unknown". A manager restart loads it (connected agents reconnect on their own).
echo "== restarting wazuh-manager to load the new agent (connected agents reconnect)"
systemctl restart wazuh-manager
for _ in $(seq 1 30); do
  if "$AG" -a -i "$ID" -g "$GROUP" -q >/dev/null 2>&1; then break; fi
  sleep 2
done
"$AG" -s -i "$ID" 2>/dev/null | grep -q "$GROUP" \
  || { echo "!! could not assign agent ${ID} to group ${GROUP}; run: $AG -a -i ${ID} -g ${GROUP} -q"; exit 3; }

KEY="$("$MA" -e "$ID" | tail -1)"
logger -t ehs-pilot "registered wazuh agent id=${ID} name=${NAME} group=${GROUP} by ${SUDO_USER:-root}"
echo "agent_id=${ID}"
echo "group=${GROUP}"
echo "client_key=${KEY}"
