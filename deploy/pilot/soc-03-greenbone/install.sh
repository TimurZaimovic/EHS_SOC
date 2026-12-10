#!/usr/bin/env bash
# EHS-SOC-03 – Greenbone Community Edition via the official community containers.
# Prerequisite: ../common/00-base.sh ehs-soc-03
# Usage: sudo ./install.sh
#
# The web UI binds to 127.0.0.1 in Greenbone's compose file (nginx, HTTPS on 443). We keep it
# that way and reach it through an SSH tunnel from the management network:
#   ssh -L 8443:127.0.0.1:443 <admin>@ehs-soc-03   then browse https://127.0.0.1:8443
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
source /etc/ehs/pilot.env
GB_DIR=/opt/greenbone-community-container

echo "== Docker Engine from Docker's official APT repository"
if ! command -v docker >/dev/null; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -q
  apt-get -y -q install docker-ce docker-ce-cli containerd.io docker-compose-plugin
fi
systemctl enable --now docker

echo "== Greenbone compose file"
install -d -m 750 "$GB_DIR"
curl -fsSL -o "$GB_DIR/compose.yaml" https://greenbone.github.io/docs/latest/_static/compose.yaml
# Record exactly which compose file we run (pilot register / change control)
sha256sum "$GB_DIR/compose.yaml" | tee "$GB_DIR/compose.yaml.sha256"
# Safety check: the web UI must stay on localhost
if grep -E '^\s*-\s*"?[0-9]+:(443|9392)' "$GB_DIR/compose.yaml"; then
  echo "!! compose.yaml publishes the web UI on all interfaces. Bind it to 127.0.0.1 before continuing."
  exit 2
fi

echo "== pull images and start (first feed sync can take an hour or more)"
docker compose -f "$GB_DIR/compose.yaml" pull
docker compose -f "$GB_DIR/compose.yaml" up -d

echo "== set a strong admin password (shown once; store it in the vault)"
ADMIN_PW="$(openssl rand -base64 24 | tr -d '/+=')"
PW_SET=no
for _ in $(seq 1 30); do
  if docker compose -f "$GB_DIR/compose.yaml" exec -T -u gvmd gvmd gvmd --user=admin --new-password="$ADMIN_PW" 2>/dev/null; then
    PW_SET=yes; break
  fi
  sleep 20
done
if [[ $PW_SET != yes ]]; then
  echo "!! gvmd not ready after 10 minutes; admin password NOT changed. Re-run this script later."
  exit 3
fi

echo "== restart containers after reboot"
cat > /etc/systemd/system/greenbone-community.service <<EOF
[Unit]
Description=Greenbone Community Edition containers
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=${GB_DIR}
ExecStart=/usr/bin/docker compose -f ${GB_DIR}/compose.yaml up -d
ExecStop=/usr/bin/docker compose -f ${GB_DIR}/compose.yaml down

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable greenbone-community.service

cat <<EOF

== EHS-SOC-03 ready
GSA admin password (store in vault NOW): ${ADMIN_PW}
Access:   ssh -L 8443:127.0.0.1:443 <admin>@${SOC03_IP}   →  https://127.0.0.1:8443
          (self-signed certificate; log in as admin)
Before the first scan:
  * wait until Administration → Feed Status shows all feeds current (one to a few hours)
  * create scan targets ONLY for ranges approved in writing for the pilot
  * start with a small, low-impact scan in an agreed window
  * never scan production healthcare systems without written approval and a tested profile
EOF
