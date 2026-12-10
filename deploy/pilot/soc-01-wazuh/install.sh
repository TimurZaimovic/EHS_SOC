#!/usr/bin/env bash
# EHS-SOC-01 – Wazuh all-in-one (manager, indexer, dashboard), pinned to 4.14.x.
# Prerequisite: ../common/00-base.sh ehs-soc-01
# Usage: sudo ./install.sh
#
# What this does beyond the official assistant:
#   * verifies the installed version matches WAZUH_VERSION (fails loudly otherwise)
#   * holds packages and disables the Wazuh APT repo (no accidental upgrades)
#   * disables password enrollment on 1515/TCP (ADR-0004: per-agent keys only)
#   * opens only the required ports, each restricted to its source network
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
source /etc/ehs/pilot.env
. /etc/os-release
# Wazuh lists Ubuntu up to 24.04 for the indexer, server and dashboard.
[[ "$ID" == "ubuntu" && "$VERSION_ID" == "24.04" ]] || { echo "Wazuh server needs Ubuntu 24.04 LTS (found $PRETTY_NAME)"; exit 1; }

WORKDIR=/root/wazuh-install
install -d -m 700 "$WORKDIR"
cd "$WORKDIR"

if ! systemctl is-active --quiet wazuh-manager; then
  echo "== downloading Wazuh installation assistant (4.14 branch)"
  curl -fsSO "https://packages.wazuh.com/4.14/wazuh-install.sh"
  echo "== running assistant (all-in-one). This takes 10-20 minutes."
  bash ./wazuh-install.sh -a | tee "$WORKDIR/install.log"
else
  echo "== wazuh-manager already running; skipping install"
fi

echo "== verifying version"
INSTALLED="$(dpkg-query -W -f='${Version}' wazuh-manager | cut -d- -f1)"
if [[ "$INSTALLED" != "$WAZUH_VERSION" ]]; then
  echo "!! Installed wazuh-manager $INSTALLED but pilot pin is $WAZUH_VERSION."
  echo "!! The 4.14 assistant installs the newest 4.14.x. Either update WAZUH_VERSION and"
  echo "!! ADR-0002 after review, or uninstall (bash wazuh-install.sh -u) and stop here."
  exit 2
fi
echo "   wazuh-manager $INSTALLED OK"

echo "== preventing unplanned upgrades"
apt-mark hold wazuh-manager wazuh-indexer wazuh-dashboard >/dev/null
if [[ -f /etc/apt/sources.list.d/wazuh.list ]]; then
  sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
fi

echo "== disabling shared-password enrollment (1515/TCP)"
OSSEC=/var/ossec/etc/ossec.conf
cp -n "$OSSEC" "$OSSEC.ehs-orig"
# Set <disabled>yes</disabled> inside the <auth> block only.
perl -0pi -e 's{(<auth>.*?<disabled>)\s*no\s*(</disabled>)}{$1yes$2}s' "$OSSEC"
grep -Pzo '(?s)<auth>.*?</auth>' "$OSSEC" | tr '\0' '\n' | grep -q '<disabled>yes</disabled>' \
  || { echo "!! could not disable authd; edit $OSSEC <auth> manually"; exit 3; }
systemctl restart wazuh-manager
sleep 5
systemctl is-active --quiet wazuh-manager || { echo "!! wazuh-manager failed to restart"; journalctl -u wazuh-manager -n 50; exit 4; }

echo "== firewall"
for net in $ENDPOINT_CIDRS; do
  ufw allow from "$net" to any port 1514 proto tcp comment 'Wazuh agents'
done
ufw allow from "$MGMT_CIDR" to any port 1514 proto tcp comment 'Wazuh agents (mgmt VLAN, incl. SOC-02/03)'
ufw allow from "$MGMT_CIDR" to any port 443 proto tcp comment 'Wazuh dashboard (management only)'
for ip in $EHS_API_IPS; do
  ufw allow from "$ip" to any port 55000 proto tcp comment 'EHS API -> Wazuh API'
  ufw allow from "$ip" to any port 9200 proto tcp comment 'EHS worker -> Wazuh indexer'
done
ufw status numbered

echo "== moving generated passwords out of the install directory"
if [[ -f wazuh-install-files.tar ]]; then
  tar -O -xf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt > /root/wazuh-passwords.txt
  chmod 600 /root/wazuh-passwords.txt
  echo "   Passwords: /root/wazuh-passwords.txt"
  echo "   ACTION: copy them into the EHS password vault, then: shred -u /root/wazuh-passwords.txt"
  echo "   Keep wazuh-install-files.tar (certificates) in the backup set, not on the VM long-term."
fi

cat <<EOF

== EHS-SOC-01 ready
   Dashboard: https://${SOC01_FQDN}  (from ${MGMT_CIDR} only)
   Agent port: 1514/TCP.  Enrollment port 1515 is DISABLED by design.
   Register agents with: ./register-agent.sh <name> <group>
   Record in the pilot register: version ${INSTALLED}, install date $(date -u +%F), cert expiry:
EOF
# The assistant names the node certificate after the node (all-in-one: wazuh-indexer.pem).
for c in /etc/wazuh-indexer/certs/wazuh-indexer.pem /etc/wazuh-indexer/certs/indexer.pem; do
  [[ -f "$c" ]] && { openssl x509 -enddate -noout -in "$c"; break; }
done
