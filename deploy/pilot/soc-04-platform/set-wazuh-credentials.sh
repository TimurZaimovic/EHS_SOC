#!/usr/bin/env bash
# EHS-SOC-04: store the Wazuh integration credentials (from soc-01-wazuh/ehs-integration-accounts.sh)
# in /etc/ehs/platform.env and start the Wazuh workers (alert ingestion, agent health).
# Passwords are read without echo and never printed.
#
# Needs /etc/ehs/wazuh-ca.pem first: the indexer's root CA plus the Wazuh API certificate
# from EHS-SOC-01 (public certificates, see deploy/pilot/README.md).
#
# Usage: sudo ./set-wazuh-credentials.sh                 (asks for the users and passwords)
#        sudo ./set-wazuh-credentials.sh --from-file F  (KEY=VALUE file from
#          ehs-integration-accounts.sh --out; the file is shredded after use)
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
ENV_FILE=/etc/ehs/platform.env
CA=/etc/ehs/wazuh-ca.pem
[[ -f $ENV_FILE ]] || { echo "missing $ENV_FILE: run install.sh first"; exit 1; }
[[ -s $CA ]] || { echo "missing $CA (Wazuh CA bundle)"; exit 1; }

if [[ ${1:-} == --from-file ]]; then
  SRC="${2:?--from-file needs a file}"
  [[ -s $SRC ]] || { echo "missing $SRC"; exit 1; }
  val() { awk -F= -v k="$1" '$1==k{sub(/^[^=]*=/, ""); print; exit}' "$SRC"; }
  API_USER="$(val EHS_WAZUH_API_USER)";     API_PW="$(val EHS_WAZUH_API_PASSWORD)"
  IDX_USER="$(val EHS_WAZUH_INDEXER_USER)"; IDX_PW="$(val EHS_WAZUH_INDEXER_PASSWORD)"
  shred -u "$SRC"
else
  read -rp  "Wazuh API user [ehs_enroll]: " API_USER; API_USER="${API_USER:-ehs_enroll}"
  read -rsp "Wazuh API password: " API_PW; echo
  read -rp  "Indexer user [ehs_alerts_reader]: " IDX_USER; IDX_USER="${IDX_USER:-ehs_alerts_reader}"
  read -rsp "Indexer password: " IDX_PW; echo
fi
[[ -n $API_PW && -n $IDX_PW ]] || { echo "empty password"; exit 1; }

# /etc/ehs/platform.env exists only on SOC-04.
# shellcheck source=/dev/null
source "$ENV_FILE"
echo "== checking the credentials against $EHS_WAZUH_HOST (TLS verified with $CA)"
printf 'user = "%s:%s"\n' "$API_USER" "$API_PW" | curl -fsS --config - --cacert "$CA" -X POST \
  "https://$EHS_WAZUH_HOST:55000/security/user/authenticate" -o /dev/null \
  || { echo "!! Wazuh API login failed (password, user, firewall or certificate)"; exit 2; }
printf 'user = "%s:%s"\n' "$IDX_USER" "$IDX_PW" | curl -fsS --config - --cacert "$CA" \
  "https://$EHS_WAZUH_HOST:9200/wazuh-alerts-*/_count" -o /dev/null \
  || { echo "!! indexer query failed (password, user, firewall or certificate)"; exit 2; }
echo "   both OK"

set_kv() {  # replace KEY=... in place without the value ever appearing in a process list
  local key="$1" val="$2" tmp
  tmp="$(mktemp /etc/ehs/.platform.env.XXXXXX)"
  KEY="$key" VAL="$val" awk 'BEGIN{FS=OFS="="} $1==ENVIRON["KEY"]{print $1, ENVIRON["VAL"]; next} {print}' \
    "$ENV_FILE" > "$tmp"
  chmod 600 "$tmp"; mv "$tmp" "$ENV_FILE"
}
set_kv EHS_WAZUH_API_USER "$API_USER"
set_kv EHS_WAZUH_API_PASSWORD "$API_PW"
set_kv EHS_WAZUH_INDEXER_USER "$IDX_USER"
set_kv EHS_WAZUH_INDEXER_PASSWORD "$IDX_PW"
unset API_PW IDX_PW

echo "== starting the Wazuh workers"
docker compose --env-file "$ENV_FILE" -f "$HERE/compose.yaml" --profile wazuh up -d
sed -i "s#^ExecStart=.*#ExecStart=docker compose --env-file $ENV_FILE -f $HERE/compose.yaml --profile wazuh up -d#" \
  /etc/systemd/system/ehs-platform.service
systemctl daemon-reload
logger -t ehs-pilot "Wazuh integration credentials set on $(hostname) by ${SUDO_USER:-root}"
echo "Done. Check: docker compose --env-file $ENV_FILE -f $HERE/compose.yaml logs --tail 20 worker-ingest worker-agent-health"
