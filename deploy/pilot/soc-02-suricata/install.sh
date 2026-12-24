#!/usr/bin/env bash
# EHS-SOC-02 – Suricata 8.0.x passive IDS (alert-only, no inline blocking).
# Prerequisites:
#   * ../common/00-base.sh ehs-soc-02
#   * second vNIC ($SURICATA_MONITOR_IFACE) attached to a VMware vDS port-mirror destination
#     or physical SPAN/TAP. Promiscuous mode alone is NOT a mirror feed.
#   * a Wazuh agent on this VM (agents/install-linux-agent.sh) to forward EVE alerts
# Usage: sudo ./install.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
source /etc/ehs/pilot.env
IFACE="$SURICATA_MONITOR_IFACE"
ip link show "$IFACE" >/dev/null 2>&1 || { echo "monitor interface $IFACE not found"; exit 1; }

echo "== monitor NIC: up, no IP address, no default route"
cat > /etc/netplan/60-ehs-monitor.yaml <<EOF
network:
  version: 2
  ethernets:
    ${IFACE}:
      dhcp4: false
      dhcp6: false
      accept-ra: false
      link-local: []
EOF
chmod 600 /etc/netplan/60-ehs-monitor.yaml
netplan apply
ip link set "$IFACE" up promisc on
# Disable NIC offloads that break capture accuracy
# tcpdump is not in Ubuntu 26.04 server by default; needed to verify the mirror feed.
apt-get -y -q install ethtool tcpdump >/dev/null
for f in gro lro tso gso rx tx; do ethtool -K "$IFACE" "$f" off 2>/dev/null || true; done

echo "== install Suricata from the OISF stable PPA"
apt-get -y -q install software-properties-common >/dev/null
add-apt-repository -y ppa:oisf/suricata-stable
apt-get update -q
apt-get -y -q install suricata jq
INSTALLED="$(suricata -V | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')"
if [[ "$INSTALLED" != "$SURICATA_VERSION" ]]; then
  echo "!! Suricata $INSTALLED installed; pin is $SURICATA_VERSION."
  echo "!! The PPA ships the newest 8.0.x. If $INSTALLED is a newer 8.0 patch release, update"
  echo "!! SURICATA_VERSION + ADR-0002 after review and re-run. Stopping."
  exit 2
fi
apt-mark hold suricata >/dev/null

echo "== EHS configuration (overrides; the packaged suricata.yaml stays untouched)"
install -d /etc/suricata/ehs
cat > /etc/suricata/ehs/ehs-overrides.yaml <<EOF
%YAML 1.1
---
# EHS pilot: passive IDS, alerts + minimal metadata only (privacy and volume).
af-packet:
  - interface: ${IFACE}
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    tpacket-v3: yes

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      community-id: yes
      types:
        - alert:
            payload: no            # no packet payloads (may contain clinical data)
            payload-printable: no
            packet: no
            http-body: no
            tagged-packets: no
        - anomaly
        - stats:
            totals: yes
            threads: no
            deltas: yes
EOF
# Include our overrides at the end of the main config (later keys win).
grep -q "ehs-overrides.yaml" /etc/suricata/suricata.yaml || \
  echo -e "\ninclude: /etc/suricata/ehs/ehs-overrides.yaml" >> /etc/suricata/suricata.yaml
# Make sure no IPS/NFQ mode is configured: Suricata runs as plain af-packet IDS.
sed -i "s|^LISTENMODE=.*|LISTENMODE=af-packet|; s|^IFACE=.*|IFACE=${IFACE}|" /etc/default/suricata 2>/dev/null || true

echo "== rules (ET Open via suricata-update)"
suricata-update update-sources
suricata-update enable-source et/open
# Rule 2200121 "SURICATA Ethertype unknown" fired every 2 s on the VMware pilot (layer-2
# housekeeping frames on the mirror) and would flood Wazuh. Disable it; add more here as
# the pilot shows which rules are pure noise in this network.
grep -q '^2200121' /etc/suricata/disable.conf 2>/dev/null \
  || echo "2200121   # SURICATA Ethertype unknown: layer-2 housekeeping frames, noise on VMware" >> /etc/suricata/disable.conf
suricata-update
suricata -T -c /etc/suricata/suricata.yaml -v | tail -3
# EHS local rules (port-scan detection): run ./deploy-ehs-rules.sh after this script, and
# soc-01-wazuh/suricata/deploy-suricata-rules.sh on SOC-01 to give them a Wazuh level.

echo "== log rotation"
cat > /etc/logrotate.d/suricata-ehs <<'EOF'
/var/log/suricata/*.json /var/log/suricata/*.log {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
}
EOF

systemctl enable --now suricata
systemctl restart suricata
sleep 10
systemctl is-active --quiet suricata || { journalctl -u suricata -n 50; exit 3; }

echo "== forward EVE alerts with the local Wazuh agent"
if [[ -f /var/ossec/etc/ossec.conf ]] && ! grep -q "/var/log/suricata/eve.json" /var/ossec/etc/ossec.conf; then
  cat >> /var/ossec/etc/ossec.conf <<'EOF'

<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>
</ossec_config>
EOF
  systemctl restart wazuh-agent
  echo "   Wazuh agent now reads eve.json"
else
  echo "   (install the Wazuh agent first, then re-run this script to add eve.json forwarding)"
fi

cat <<EOF

== EHS-SOC-02 ready (passive IDS on ${IFACE})
Check the mirror feed and sensor health:
  sudo tcpdump -ni ${IFACE} -c 20                     # must show traffic from other hosts
  sudo tail -f /var/log/suricata/stats.log            # capture.kernel_drops should stay ~0
  sudo jq -c 'select(.event_type=="alert")' /var/log/suricata/eve.json | tail
Controlled test alert, from a host whose traffic is mirrored (rule 2100498 matches the text):
  curl -s -o /dev/null "http://example.com/uid=0(root)"
then: sudo jq -c 'select(.event_type=="alert") | .alert.signature' /var/log/suricata/eve.json | tail -3
and in Wazuh (Threat Hunting → Events): data.alert.signature_id:2100498
EOF
