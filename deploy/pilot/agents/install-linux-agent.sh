#!/usr/bin/env bash
# Install a pinned Wazuh 4.14 agent on a Debian/Ubuntu endpoint and import its unique key.
# The key comes from soc-01-wazuh/register-agent.sh (pilot) or the EHS enrollment API (later).
#
# Usage: sudo WAZUH_MANAGER=ehs-soc-01.ehs.local ./install-linux-agent.sh
#        (prompts for the client key; it is not passed on the command line or stored in history)
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
VERSION="${WAZUH_VERSION:-4.14.11}"
MANAGER="${WAZUH_MANAGER:?set WAZUH_MANAGER}"
ARCH="$(dpkg --print-architecture)"   # amd64 | arm64

read -rsp "Client key for this agent: " KEY; echo
[[ -n "$KEY" ]] || { echo "empty key"; exit 1; }

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
PKG="wazuh-agent_${VERSION}-1_${ARCH}.deb"
curl -fsSL -o "$TMP/$PKG" "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/${PKG}"

# Install without auto-enrollment: we import a per-agent key instead.
WAZUH_MANAGER="$MANAGER" WAZUH_REGISTRATION_SERVER="" dpkg -i "$TMP/$PKG"
apt-mark hold wazuh-agent >/dev/null

CONF=/var/ossec/etc/ossec.conf
# Ensure the manager address and disable enrollment (port 1515 is closed by design).
sed -i "s|<address>.*</address>|<address>${MANAGER}</address>|" "$CONF"
if grep -q "<enrollment>" "$CONF"; then
  perl -0pi -e 's{(<enrollment>.*?<enabled>)\s*\w+\s*(</enabled>)}{$1no$2}s' "$CONF"
else
  perl -0pi -e 's{</client>}{  <enrollment>\n      <enabled>no</enabled>\n    </enrollment>\n  </client>}' "$CONF"
fi

echo "y" | /var/ossec/bin/manage_agents -i "$KEY" >/dev/null
unset KEY
systemctl daemon-reload
systemctl enable --now wazuh-agent
sleep 5
systemctl is-active --quiet wazuh-agent && echo "wazuh-agent ${VERSION} running, connected to ${MANAGER}:1514" \
  || { tail -n 30 /var/ossec/logs/ossec.log; exit 1; }
