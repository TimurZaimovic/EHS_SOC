#!/usr/bin/env bash
# EHS-SOC-04: install the EHS platform (PostgreSQL, Keycloak, API, portal, workers) with
# Docker Compose. Run after common/00-base.sh, from a copy of the repository:
#
#   sudo ./install.sh                 (reads /etc/ehs/pilot.env)
#
# Idempotent: generated secrets are kept in /etc/ehs/platform.env (root only, 600) and
# reused on later runs; nothing secret is printed. Put them in the password vault with
#   sudo cat /etc/ehs/platform.env
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
source /etc/ehs/pilot.env
: "${SOC04_IP:?set SOC04_IP in /etc/ehs/pilot.env}"
: "${SOC01_IP:?set SOC01_IP in /etc/ehs/pilot.env}"
PORTAL_CIDRS="${PORTAL_CIDRS:-$MGMT_CIDR}"
ENV_FILE=/etc/ehs/platform.env
COMPOSE=(docker compose --env-file "$ENV_FILE" -f "$HERE/compose.yaml")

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
command -v jq >/dev/null || apt-get -y -q install jq
systemctl enable --now docker

echo "== secrets ($ENV_FILE)"
install -d -m 750 /etc/ehs
[[ -e /etc/ehs/wazuh-ca.pem ]] || install -m 644 /dev/null /etc/ehs/wazuh-ca.pem   # filled by set-wazuh-credentials.sh step
gen() { openssl rand -base64 36 | tr -d '/+=' | cut -c1-32; }
if [[ ! -f $ENV_FILE ]]; then
  umask 077
  cat > "$ENV_FILE" <<EOF
# EHS platform secrets on EHS-SOC-04. Generated $(date -u +%FT%TZ). Store in the vault.
EHS_PUBLIC_HOST=$SOC04_IP
EHS_WAZUH_HOST=$SOC01_IP
POSTGRES_SUPERUSER_PASSWORD=$(gen)
EHS_OWNER_PASSWORD=$(gen)
EHS_APP_PASSWORD=$(gen)
KEYCLOAK_DB_PASSWORD=$(gen)
KEYCLOAK_ADMIN_PASSWORD=$(gen)
EHS_WAZUH_API_USER=
EHS_WAZUH_API_PASSWORD=
EHS_WAZUH_INDEXER_USER=
EHS_WAZUH_INDEXER_PASSWORD=
EOF
  umask 022
fi
chmod 600 "$ENV_FILE"

echo "== Keycloak realm for https://$SOC04_IP"
jq --arg o "https://$SOC04_IP" '
  .clients |= map(if .clientId == "ehs-portal" then
      .redirectUris = [$o + "/*"]
    | .webOrigins = [$o]
    | .attributes["post.logout.redirect.uris"] = ($o + "/*")
    else . end)' "$HERE/../../keycloak/realm-ehs.json" > /etc/ehs/realm-ehs.json
chmod 644 /etc/ehs/realm-ehs.json
chmod 755 "$HERE/pg-init.sh"

echo "== firewall: portal 443 and Keycloak 8443 from $PORTAL_CIDRS only"
for net in $PORTAL_CIDRS; do
  ufw allow from "$net" to any port 443 proto tcp comment 'EHS portal'
  ufw allow from "$net" to any port 8443 proto tcp comment 'EHS Keycloak'
done

echo "== line endings: LF for everything that runs inside the containers"
# A copy taken from a Windows checkout can carry CRLF; the portal's entrypoint script then
# fails with "not found" (exit 127).
find "$HERE/../../.." -type f \( -name '*.sh' -o -name '*.envsh' -o -name '*.template' \
  -o -name 'Dockerfile' -o -name 'Caddyfile' -o -name '*.yaml' \) -exec sed -i 's/\r$//' {} +

echo "== build and start (first build takes several minutes)"
"${COMPOSE[@]}" build
"${COMPOSE[@]}" up -d

echo "== waiting for the API and Keycloak"
ok=no
for _ in $(seq 1 60); do
  if "${COMPOSE[@]}" exec -T api python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=3)" 2>/dev/null \
     && curl -fsk "https://$SOC04_IP:8443/realms/ehs/.well-known/openid-configuration" >/dev/null; then
    ok=yes; break
  fi
  sleep 10
done
"${COMPOSE[@]}" ps
[[ $ok == yes ]] || { echo "!! API or Keycloak not ready after 10 minutes; check: ${COMPOSE[*]} logs"; exit 3; }

echo "== restart the stack after reboot"
cat > /etc/systemd/system/ehs-platform.service <<EOF
[Unit]
Description=EHS platform containers
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${COMPOSE[*]} up -d
ExecStop=${COMPOSE[*]} stop

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable ehs-platform.service
logger -t ehs-pilot "EHS platform installed on $(hostname) by ${SUDO_USER:-root}"

cat <<EOF

EHS platform is running.
  Portal:   https://$SOC04_IP
  Keycloak: https://$SOC04_IP:8443/admin   (user bootstrap-admin, password KEYCLOAK_ADMIN_PASSWORD
            in $ENV_FILE; create a permanent admin, then delete bootstrap-admin)
Next:
  1. Keycloak: create your user in realm "ehs" (with e-mail); sign in to the portal once;
     then sudo ./keycloak-mfa.sh (OTP shown to the platform), sign out and in again.
  2. On EHS-SOC-01: ehs-integration-accounts.sh, and allow $SOC04_IP to 55000 and 9200.
  3. Here: sudo ./set-wazuh-credentials.sh, then the admin commands in deploy/pilot/README.md.
EOF
