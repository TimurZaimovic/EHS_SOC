#!/usr/bin/env bash
# Create least-privilege accounts the EHS platform uses to talk to EHS-SOC-01:
#   1. indexer user  ehs_alerts_reader  – read-only on wazuh-alerts-* (alert ingestion)
#   2. Wazuh API user ehs_enroll        – read agents, register agents and assign groups
#                                         (agent health, ADR-0004 enrollment)
#
# Run on EHS-SOC-01 after install.sh. Safe to run again: existing accounts get new passwords.
#   - Indexer security API: authenticated with the indexer admin certificate (no password).
#   - Wazuh API: the 'wazuh' password from /root/wazuh-passwords.txt if it is still there,
#     otherwise asked for (no echo). Never written to disk.
#
# Usage: sudo ./ehs-integration-accounts.sh [--out FILE]
#   Without --out the new passwords are printed once (store them in the vault).
#   With --out they are written to FILE (mode 600, owner = the sudo user) as KEY=VALUE lines
#   for set-wazuh-credentials.sh --from-file on EHS-SOC-04, and nothing secret is printed.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
OUT=""
[[ ${1:-} == --out ]] && OUT="${2:?--out needs a file}"
IDX=https://127.0.0.1:9200
API=https://127.0.0.1:55000
CERTS=/etc/wazuh-indexer/certs
CA=$CERTS/root-ca.pem
PWFILE=/root/wazuh-passwords.txt

API_ADMIN_USER=wazuh API_ADMIN=""
if [[ -r $PWFILE ]]; then
  API_ADMIN="$(awk -F"'" '/api_username: '"'"'wazuh'"'"'$/{f=1; next} f && /api_password:/{print $2; exit}' "$PWFILE")"
fi
if [[ -z $API_ADMIN ]]; then
  read -rp  "Wazuh API admin user (wazuh or wazuh-wui) [wazuh]: " API_ADMIN_USER
  API_ADMIN_USER="${API_ADMIN_USER:-wazuh}"
  read -rsp "Password of $API_ADMIN_USER: " API_ADMIN; echo
fi
READER_PW="$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-32)"
ENROLL_PW="$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-28)Aa1."   # API needs upper/lower/digit/symbol

idx() { curl -fsS --cacert "$CA" --cert "$CERTS/admin.pem" --key "$CERTS/admin-key.pem" \
          -H 'Content-Type: application/json' "$@"; }

echo "== indexer: role + user ehs_alerts_reader"
idx -X PUT "$IDX/_plugins/_security/api/roles/ehs_alerts_reader" -d '{
  "cluster_permissions": ["cluster_composite_ops_ro"],
  "index_permissions": [{"index_patterns": ["wazuh-alerts-*"], "allowed_actions": ["read"]}]
}' >/dev/null
printf '{"password": "%s", "description": "EHS platform alert ingestion (read-only)"}' "$READER_PW" \
  | idx -X PUT "$IDX/_plugins/_security/api/internalusers/ehs_alerts_reader" -d @- >/dev/null
idx -X PUT "$IDX/_plugins/_security/api/rolesmapping/ehs_alerts_reader" -d '{"users": ["ehs_alerts_reader"]}' >/dev/null
echo "   OK"

echo "== Wazuh API: policy, role, user ehs_enroll"
TOKEN="$(printf 'user = "%s:%s"\n' "$API_ADMIN_USER" "$API_ADMIN" \
  | curl -fsS --config - --cacert "$CA" -X POST "$API/security/user/authenticate?raw=true")" \
  || { echo "!! Wazuh API login as $API_ADMIN_USER failed"; exit 2; }
unset API_ADMIN
api() { curl -fsS --cacert "$CA" -H "Authorization: Bearer ${TOKEN}" -H 'Content-Type: application/json' "$@"; }

USER_ID="$(api "$API/security/users?search=ehs_enroll" \
  | jq -r '.data.affected_items[] | select(.username=="ehs_enroll") | .id' | head -1)"
if [[ -n $USER_ID ]]; then
  printf '{"password": "%s"}' "$ENROLL_PW" | api -X PUT "$API/security/users/${USER_ID}" -d @- >/dev/null
  echo "   ehs_enroll existed (id $USER_ID): password replaced"
else
  POLICY_ID="$(api -X POST "$API/security/policies" -d '{
    "name": "ehs_enroll_policy",
    "policy": {
      "actions": ["agent:create", "agent:read", "agent:delete", "agent:modify_group",
                  "group:create", "group:read", "group:modify_assignments"],
      "resources": ["*:*:*", "agent:id:*", "group:id:*"],
      "effect": "allow"
    }}' | jq -r '.data.affected_items[0].id')"
  ROLE_ID="$(api -X POST "$API/security/roles" -d '{"name": "ehs_enroll_role"}' | jq -r '.data.affected_items[0].id')"
  api -X POST "$API/security/roles/${ROLE_ID}/policies?policy_ids=${POLICY_ID}" >/dev/null
  USER_ID="$(printf '{"username": "ehs_enroll", "password": "%s"}' "$ENROLL_PW" \
    | api -X POST "$API/security/users" -d @- | jq -r '.data.affected_items[0].id')"
  api -X POST "$API/security/users/${USER_ID}/roles?role_ids=${ROLE_ID}" >/dev/null
  echo "   created (policy $POLICY_ID, role $ROLE_ID, user $USER_ID)"
fi

CREDS="EHS_WAZUH_INDEXER_USER=ehs_alerts_reader
EHS_WAZUH_INDEXER_PASSWORD=${READER_PW}
EHS_WAZUH_API_USER=ehs_enroll
EHS_WAZUH_API_PASSWORD=${ENROLL_PW}"
if [[ -n $OUT ]]; then
  (umask 077; printf '%s\n' "$CREDS" > "$OUT")
  [[ -n ${SUDO_USER:-} ]] && chown "$SUDO_USER:" "$OUT"
  echo "== credentials written to $OUT (600); move them to EHS-SOC-04 and delete this file"
else
  printf '\n== Store these in the vault NOW (shown once). Then clear the terminal scrollback.\n%s\n' "$CREDS"
fi
logger -t ehs-pilot "EHS integration accounts set on $(hostname) by ${SUDO_USER:-root}"
