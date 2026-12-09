#!/usr/bin/env bash
# Create least-privilege accounts the EHS platform uses to talk to EHS-SOC-01:
#   1. indexer user  ehs_alerts_reader  – read-only on wazuh-alerts-* (alert ingestion)
#   2. Wazuh API user ehs_enroll        – register agents and assign groups only (ADR-0004)
#
# Run on EHS-SOC-01 after install.sh. Needs the indexer 'admin' and API 'wazuh' passwords
# from the vault; they are read interactively and never written to disk.
# The new passwords are printed once: store them in the vault / secrets manager.
#
# VALIDATE IN LAB: Wazuh 4.14 RBAC action names below.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
IDX=https://127.0.0.1:9200
API=https://127.0.0.1:55000
CA=/etc/wazuh-indexer/certs/root-ca.pem

read -rsp "Indexer 'admin' password: " IDX_ADMIN; echo
read -rsp "Wazuh API 'wazuh' password: " API_ADMIN; echo
READER_PW="$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-32)"
ENROLL_PW="$(openssl rand -base64 30 | tr -d '/+=' | cut -c1-28)Aa1."   # API needs upper/lower/digit/symbol

idx() { curl -fsS --cacert "$CA" -u "admin:${IDX_ADMIN}" -H 'Content-Type: application/json' "$@"; }

echo "== indexer: role + user ehs_alerts_reader"
idx -X PUT "$IDX/_plugins/_security/api/roles/ehs_alerts_reader" -d '{
  "cluster_permissions": ["cluster_composite_ops_ro"],
  "index_permissions": [{"index_patterns": ["wazuh-alerts-*"], "allowed_actions": ["read"]}]
}' >/dev/null
idx -X PUT "$IDX/_plugins/_security/api/internalusers/ehs_alerts_reader" \
  -d "{\"password\": \"${READER_PW}\", \"description\": \"EHS platform alert ingestion (read-only)\"}" >/dev/null
idx -X PUT "$IDX/_plugins/_security/api/rolesmapping/ehs_alerts_reader" -d '{"users": ["ehs_alerts_reader"]}' >/dev/null

echo "== Wazuh API: policy, role, user ehs_enroll"
TOKEN="$(curl -fsS -k -u "wazuh:${API_ADMIN}" -X POST "$API/security/user/authenticate?raw=true")"
api() { curl -fsS -k -H "Authorization: Bearer ${TOKEN}" -H 'Content-Type: application/json' "$@"; }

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
USER_ID="$(api -X POST "$API/security/users" -d "{\"username\": \"ehs_enroll\", \"password\": \"${ENROLL_PW}\"}" \
  | jq -r '.data.affected_items[0].id')"
api -X POST "$API/security/users/${USER_ID}/roles?role_ids=${ROLE_ID}" >/dev/null

cat <<EOF

== Store these in the vault NOW (shown once). Then clear the terminal scrollback.
EHS_WAZUH_INDEXER_USER=ehs_alerts_reader
EHS_WAZUH_INDEXER_PASSWORD=${READER_PW}
EHS_WAZUH_API_USER=ehs_enroll
EHS_WAZUH_API_PASSWORD=${ENROLL_PW}
EOF
