#!/usr/bin/env bash
# Pilot lab option (Installation Guide §10): let EHS-SOC-01 receive WatchGuard Firebox
# syslog directly. Only on a trusted internal network. Production/customer sites use a
# hardened Site Sensor relay with authenticated TLS forwarding instead.
#
# Usage: sudo ./wazuh-syslog-receiver.sh [LISTEN_IP [IFACE]]
#   Reads FIREBOX_IP (and SOC01_IP) from /etc/ehs/pilot.env. LISTEN_IP defaults to SOC01_IP;
#   for a Firebox behind the site-to-site VPN use SOC-01's VPN address, e.g.
#   sudo ./wazuh-syslog-receiver.sh 10.50.10.234 ens192   (ufw rule then only on that interface)
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
source /etc/ehs/pilot.env
[[ -n ${FIREBOX_IP:-} ]] || { echo "set FIREBOX_IP in /etc/ehs/pilot.env"; exit 1; }
LISTEN_IP="${1:-$SOC01_IP}"
IFACE="${2:-}"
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
    <local_ip>${LISTEN_IP}</local_ip>
  </remote>
</ossec_config>
EOF

if [[ -n $IFACE ]]; then
  ufw allow in on "$IFACE" from "$FIREBOX_IP" to "$LISTEN_IP" port 514 proto udp comment 'WatchGuard Firebox syslog'
else
  ufw allow from "$FIREBOX_IP" to "$LISTEN_IP" port 514 proto udp comment 'WatchGuard Firebox syslog'
fi
echo "Restarting wazuh-manager (do this in an approved maintenance window)…"
systemctl restart wazuh-manager
sleep 5
systemctl is-active --quiet wazuh-manager && echo "OK" || { journalctl -u wazuh-manager -n 50; exit 1; }

cat <<EOF

Next, on the Firebox (Fireware Web UI → System → Logging → Syslog Server):
  * Enable "Send log messages to these syslog servers" → Add
  * IP ${LISTEN_IP}, port 514, format: Syslog (not IBM LEEF)
  * Enable timestamp and serial number
  * Facilities: Alarm, Traffic, Event (add Diagnostic/Performance later only if needed)
Then verify packets arrive:   tcpdump -ni any udp port 514 and host ${FIREBOX_IP} -c 5
And that Wazuh parses them:   tail -f /var/ossec/logs/archives/archives.log  (if archives enabled)
                              or check Threat Hunting in the dashboard for the Firebox serial.
EOF
