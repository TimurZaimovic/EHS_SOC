#!/usr/bin/env bash
# Pilot lab option (Installation Guide §10): let EHS-SOC-01 receive WatchGuard Firebox
# syslog directly. Only on a trusted internal network. Production/customer sites use a
# hardened Site Sensor relay with authenticated TLS forwarding instead.
#
# Usage: sudo ./wazuh-syslog-receiver.sh            (reads FIREBOX_IP, SOC01_IP from pilot.env)
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
source /etc/ehs/pilot.env
OSSEC=/var/ossec/etc/ossec.conf

if grep -q "EHS-FIREBOX-SYSLOG" "$OSSEC"; then
  echo "Firebox syslog receiver already configured"; exit 0
fi
cp "$OSSEC" "$OSSEC.bak.$(date -u +%Y%m%dT%H%M%SZ)"

# Append a separate <ossec_config> block (Wazuh merges multiple blocks).
cat >> "$OSSEC" <<EOF

<!-- EHS-FIREBOX-SYSLOG: WatchGuard Firebox syslog (unencrypted; trusted LAN only) -->
<ossec_config>
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips>${FIREBOX_IP}</allowed-ips>
    <local_ip>${SOC01_IP}</local_ip>
  </remote>
</ossec_config>
EOF

ufw allow from "$FIREBOX_IP" to "$SOC01_IP" port 514 proto udp comment 'WatchGuard Firebox syslog'
echo "Restarting wazuh-manager (do this in an approved maintenance window)…"
systemctl restart wazuh-manager
sleep 5
systemctl is-active --quiet wazuh-manager && echo "OK" || { journalctl -u wazuh-manager -n 50; exit 1; }

cat <<EOF

Next, on the Firebox (Fireware Web UI → System → Logging → Syslog Server):
  * Enable "Send log messages to these syslog servers" → Add
  * IP ${SOC01_IP}, port 514, format: Syslog (not IBM LEEF)
  * Enable timestamp and serial number
  * Facilities: Alarm, Traffic, Event (add Diagnostic/Performance later only if needed)
Then verify packets arrive:   tcpdump -ni any udp port 514 and host ${FIREBOX_IP} -c 5
And that Wazuh parses them:   tail -f /var/ossec/logs/archives/archives.log  (if archives enabled)
                              or check Threat Hunting in the dashboard for the Firebox serial.
EOF
