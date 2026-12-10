#!/usr/bin/env bash
# EHS pilot – base OS preparation for Ubuntu Server LTS.
# EHS-SOC-01 (Wazuh server) needs 24.04: Wazuh lists Ubuntu up to 24.04 for its central
# components. EHS-SOC-02/03 also accept 26.04 (Suricata PPA and Docker support it).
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
[[ "$ID" == "ubuntu" ]] || { echo "Ubuntu required (found $PRETTY_NAME)"; exit 1; }
case "$HOST:$VERSION_ID" in
  *:24.04) ;;
  ehs-soc-01:*) echo "EHS-SOC-01 needs Ubuntu 24.04 LTS: Wazuh supports its server up to 24.04 (found $PRETTY_NAME)"; exit 1 ;;
  *:26.04) echo "== Ubuntu 26.04 accepted for $HOST" ;;
  *) echo "Ubuntu 24.04 or 26.04 LTS required (found $PRETTY_NAME)"; exit 1 ;;
esac

# ---- lock-out guards: checked before anything changes ----------------------------
# This script turns off SSH password login and allows SSH only from MGMT_CIDR. Both
# would lock the admin out if their key or address isn't covered, so refuse first.
ADMIN_USER="${SUDO_USER:-}"
if [[ -z "$ADMIN_USER" || "$ADMIN_USER" == "root" ]]; then
  echo "!! Run this with sudo from your named admin account (not as root directly)."; exit 1
fi
ADMIN_KEYS="$(getent passwd "$ADMIN_USER" | cut -d: -f6)/.ssh/authorized_keys"
if ! grep -qE '^(ssh-|ecdsa-|sk-)' "$ADMIN_KEYS" 2>/dev/null; then
  echo "!! $ADMIN_USER has no SSH key in $ADMIN_KEYS."
  echo "!! This script disables password login, so you would be locked out."
  echo "!! Add your public key first (see the pilot README, 'SSH key'), log in with it, then re-run."
  exit 1
fi
SSH_FROM="$(who -m 2>/dev/null | sed -nE 's/.*\(([0-9a-fA-F:.]+)\).*/\1/p')"
if [[ -n "$SSH_FROM" ]]; then
  if ! python3 -c 'import ipaddress,sys; sys.exit(0 if ipaddress.ip_address(sys.argv[1]) in ipaddress.ip_network(sys.argv[2], strict=False) else 1)' "$SSH_FROM" "$MGMT_CIDR"; then
    echo "!! You are connected from $SSH_FROM, which is outside MGMT_CIDR=$MGMT_CIDR."
    echo "!! After this script, SSH is only allowed from MGMT_CIDR. Fix MGMT_CIDR in $ENV_FILE first."
    exit 1
  fi
  echo "== connected from $SSH_FROM (inside MGMT_CIDR $MGMT_CIDR), key found for $ADMIN_USER"
else
  echo "== could not tell where this session comes from; make sure your address is inside MGMT_CIDR=$MGMT_CIDR"
fi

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
sshd -t || { echo "!! sshd config test failed; not reloading"; rm -f /etc/ssh/sshd_config.d/10-ehs.conf; exit 1; }
systemctl reload ssh

echo "== firewall baseline (deny inbound; SSH from management only)"
ufw --force reset >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw allow from "$MGMT_CIDR" to any port 22 proto tcp comment 'SSH from management'
ufw --force enable
ufw status verbose

echo "== done: $HOST base preparation complete"
