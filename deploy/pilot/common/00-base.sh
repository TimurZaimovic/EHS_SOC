#!/usr/bin/env bash
# EHS pilot – base OS preparation for Ubuntu Server 24.04 LTS.
# Usage: sudo ./00-base.sh <hostname>        (reads /etc/ehs/pilot.env)
# Idempotent: safe to run again.
set -euo pipefail

HOST="${1:?usage: $0 <hostname, e.g. ehs-soc-01>}"
ENV_FILE=/etc/ehs/pilot.env
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
[[ -r $ENV_FILE ]] || { echo "missing $ENV_FILE (copy pilot.env.example)"; exit 1; }
# shellcheck disable=SC1090
source "$ENV_FILE"

. /etc/os-release
[[ "$ID" == "ubuntu" && "$VERSION_ID" == "24.04" ]] || { echo "Ubuntu 24.04 required (found $PRETTY_NAME)"; exit 1; }

echo "== hostname, timezone"
hostnamectl set-hostname "$HOST"
timedatectl set-timezone UTC     # all platform timestamps are UTC

echo "== packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get -y -q upgrade
apt-get -y -q install chrony ufw unattended-upgrades curl ca-certificates gnupg jq auditd

echo "== time sync (chrony)"
{
  echo "# managed by EHS pilot 00-base.sh"
  for s in $NTP_SERVERS; do echo "server $s iburst"; done
  echo "makestep 1.0 3"
  echo "rtcsync"
} > /etc/chrony/conf.d/ehs.conf
systemctl restart chrony
sleep 3
chronyc tracking | grep -E "Reference ID|System time" || true

echo "== automatic security updates (security pocket only)"
dpkg-reconfigure -f noninteractive unattended-upgrades

echo "== SSH hardening"
install -d /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/10-ehs.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
X11Forwarding no
MaxAuthTries 4
EOF
if ! ls /home/*/.ssh/authorized_keys >/dev/null 2>&1; then
  echo "!! No SSH authorized_keys found for any user. Password login is now disabled."
  echo "!! Add a key before closing this session, or remove 10-ehs.conf."
fi
systemctl reload ssh

echo "== firewall baseline (deny inbound; SSH from management only)"
ufw --force reset >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw allow from "$MGMT_CIDR" to any port 22 proto tcp comment 'SSH from management'
ufw --force enable
ufw status verbose

echo "== done: $HOST base preparation complete"
