#!/usr/bin/env bash
# EHS-SOC-04: switch KITSUNE to Claude by storing the Anthropic API key in /etc/ehs/platform.env.
#
#   sudo ./set-kitsune-key.sh
#
# The key is read from a hidden prompt (never echoed, never on a command line, never printed),
# replaces any earlier EHS_KITSUNE_PROVIDER / EHS_ANTHROPIC_API_KEY lines, and the API and
# worker-kitsune are recreated so they pick it up. A backup of platform.env is kept next to it.
# Needed because SOC-04 has no text editor installed, so `sudoedit` fails.
# To switch back: set EHS_KITSUNE_PROVIDER=mock and recreate the containers (README §6a).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
F=/etc/ehs/platform.env
[[ -f $F ]] || { echo "$F not found: run install.sh first"; exit 1; }

read -rsp 'Paste the Anthropic API key (it will not be shown), then press Enter: ' K; echo
K="${K//[[:space:]]/}"
if [[ ${#K} -lt 20 ]]; then echo "Nothing pasted (or too short). Nothing changed."; exit 1; fi

cp -p "$F" "$F.bak-$(date +%Y%m%d-%H%M%S)"
sed -i -e '/^EHS_KITSUNE_PROVIDER=/d' -e '/^EHS_ANTHROPIC_API_KEY=/d' -e '$a\' "$F"
printf 'EHS_KITSUNE_PROVIDER=anthropic\nEHS_ANTHROPIC_API_KEY=%s\n' "$K" >> "$F"
unset K
echo "Saved: EHS_KITSUNE_PROVIDER=anthropic, EHS_ANTHROPIC_API_KEY=<set>"

cd "$HERE"
docker compose --env-file "$F" -f compose.yaml --profile wazuh up -d api worker-kitsune
sleep 20
docker compose --env-file "$F" -f compose.yaml --profile wazuh logs --since 1m worker-kitsune 2>&1 \
  | grep -iv 'api_key\|sk-ant' | grep -i 'provider' | tail -1
