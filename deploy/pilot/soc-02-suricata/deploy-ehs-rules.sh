#!/usr/bin/env bash
# EHS-SOC-02: install the EHS local Suricata rules (ehs-local.rules), test the configuration,
# then reload Suricata. Rolls back if the test fails. Safe to run again.
#
# Usage: sudo ./deploy-ehs-rules.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST=/etc/suricata/rules/ehs-local.rules
YAML=/etc/suricata/ehs/ehs-overrides.yaml
TS="$(date -u +%Y%m%dT%H%M%SZ)"

echo "== backup"
[[ -f $DEST ]] && cp -p "$DEST" "$DEST.bak.$TS"
cp -p "$YAML" "$YAML.bak.$TS"

echo "== install rules"
install -m 644 "$HERE/ehs-local.rules" "$DEST"
# Load them next to suricata-update's suricata.rules (in the packaged default-rule-path,
# /var/lib/suricata/rules); the absolute path keeps that default untouched. Later keys win.
if ! grep -q "ehs-local.rules" "$YAML"; then
  cat >> "$YAML" <<'YML'

rule-files:
  - suricata.rules
  - /etc/suricata/rules/ehs-local.rules
YML
fi

rollback() {
  echo "!! configuration test failed - restoring the previous files"
  if [[ -f "$DEST.bak.$TS" ]]; then cp -p "$DEST.bak.$TS" "$DEST"; else rm -f "$DEST"; fi
  cp -p "$YAML.bak.$TS" "$YAML"
  exit 2
}

echo "== test configuration (suricata -T)"
suricata -T -c /etc/suricata/suricata.yaml -v 2>&1 | tee /tmp/ehs-suricata-test.log | grep -iE "signatures processed|rules successfully|error" || true
grep -qiE "configuration provided was successfully loaded" /tmp/ehs-suricata-test.log || rollback
if grep -iE "error.*ehs-local" /tmp/ehs-suricata-test.log; then rollback; fi

echo "== restart suricata"
systemctl restart suricata
sleep 15
systemctl is-active suricata
logger -t ehs-pilot "deployed $DEST by ${SUDO_USER:-root}"
echo "== loaded EHS rules"
grep -c '^alert' "$DEST"
