#!/usr/bin/env bash
# EHS-SOC-01: reissue the Wazuh indexer and Wazuh API certificates so they also name the
# VM's IP address, signed by the Wazuh root CA. Needed before other hosts (EHS-SOC-04's
# workers) can verify TLS to ports 9200 and 55000.
#
#   - Indexer: same private key and same subject DN (plugins.security.nodes_dn keeps
#     matching); subjectAltName = the old SANs + IP:<ip>.
#   - API: same private key; the installer's self-signed certificate is replaced by one
#     signed by the root CA, so one CA file (root-ca.pem) verifies both services.
#   - The root CA key is read from wazuh-install-files.tar into a private temp dir and
#     removed afterwards. Old certificates are kept as *.pre-ip-<date>.
#   - Indexer HTTP (9200) also listens on <ip> (http.bind_host); transport stays on localhost.
#   - Restarts wazuh-indexer and wazuh-manager; on any failure restores the old
#     certificates and restarts again.
#
# Usage: sudo ./reissue-certs-with-ip.sh 10.50.30.200 [/path/to/wazuh-install-files.tar]
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
IP="${1:?usage: $0 <ip> [wazuh-install-files.tar]}"
[[ $IP =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "not an IPv4 address: $IP"; exit 1; }

TAR="${2:-}"
if [[ -z $TAR ]]; then
  TAR="$(find /root /home -maxdepth 3 -name wazuh-install-files.tar 2>/dev/null | head -1)"
fi
[[ -f $TAR ]] || { echo "wazuh-install-files.tar not found; pass its path"; exit 1; }

OS_YML=/etc/wazuh-indexer/opensearch.yml
IDX_CERT="$(awk -F': *' '$1=="plugins.security.ssl.http.pemcert_filepath"{print $2}' "$OS_YML")"
IDX_KEY="$(awk -F': *' '$1=="plugins.security.ssl.http.pemkey_filepath"{print $2}' "$OS_YML")"
IDX_DIR=/etc/wazuh-indexer
[[ $IDX_CERT = /* ]] || IDX_CERT="$IDX_DIR/$IDX_CERT"
[[ $IDX_KEY  = /* ]] || IDX_KEY="$IDX_DIR/$IDX_KEY"
ROOT_CA=/etc/wazuh-indexer/certs/root-ca.pem
API_CERT=/var/ossec/api/configuration/ssl/server.crt
API_KEY=/var/ossec/api/configuration/ssl/server.key
ADMIN=(--cert /etc/wazuh-indexer/certs/admin.pem --key /etc/wazuh-indexer/certs/admin-key.pem)
for f in "$IDX_CERT" "$IDX_KEY" "$ROOT_CA" "$API_CERT" "$API_KEY"; do
  [[ -s $f ]] || { echo "missing $f"; exit 1; }
done

STAMP="pre-ip-$(date +%Y%m%d%H%M%S)"
WORK="$(mktemp -d)"; chmod 700 "$WORK"
cleanup() { find "$WORK" -type f -exec shred -u {} + 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT

echo "== root CA key from $TAR"
CAKEY_MEMBER="$(tar -tf "$TAR" | grep -E '(^|/)root-ca\.key$' | head -1)"
[[ -n $CAKEY_MEMBER ]] || { echo "no root-ca.key in $TAR"; exit 1; }
(umask 077; tar -xOf "$TAR" "$CAKEY_MEMBER" > "$WORK/root-ca.key")
# The CA key must belong to the CA that signed the indexer certificate.
openssl verify -CAfile "$ROOT_CA" "$IDX_CERT" >/dev/null
[[ "$(openssl x509 -noout -pubkey -in "$ROOT_CA" | sha256sum)" == \
   "$(openssl pkey -pubout -in "$WORK/root-ca.key" | sha256sum)" ]] \
  || { echo "root-ca.key does not match $ROOT_CA"; exit 1; }

sans_plus_ip() {  # existing SANs of a certificate, in extfile syntax, plus IP:$IP and 127.0.0.1
  local s
  s="$(openssl x509 -noout -ext subjectAltName -in "$1" 2>/dev/null | tail -n +2 \
       | sed -e 's/IP Address:/IP:/g' -e 's/ //g')"
  for extra in "IP:$IP" "IP:127.0.0.1" "DNS:localhost"; do
    [[ ",$s," == *",$extra,"* ]] || s="${s:+$s,}$extra"
  done
  printf '%s' "$s"
}

reissue() {  # <cert> <key> <out>: same key and subject, new SANs, signed by the root CA
  local cert="$1" key="$2" out="$3"
  openssl x509 -x509toreq -in "$cert" -signkey "$key" -out "$WORK/req.csr" 2>/dev/null
  cat > "$WORK/ext.cnf" <<EOF
basicConstraints = CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = $(sans_plus_ip "$cert")
EOF
  openssl x509 -req -in "$WORK/req.csr" -CA "$ROOT_CA" -CAkey "$WORK/root-ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -days 3650 -sha256 -extfile "$WORK/ext.cnf" \
    -out "$out" 2>/dev/null
  openssl verify -CAfile "$ROOT_CA" "$out" >/dev/null
  echo "   $(basename "$cert"): $(openssl x509 -noout -subject -in "$out")"
  echo "   SAN: $(openssl x509 -noout -ext subjectAltName -in "$out" | tail -n +2 | sed 's/^ *//')"
}

echo "== new certificates"
reissue "$IDX_CERT" "$IDX_KEY" "$WORK/indexer.pem"
reissue "$API_CERT" "$API_KEY" "$WORK/api.crt"

wait_indexer() {
  for _ in $(seq 1 60); do
    if curl -fsS --cacert "$ROOT_CA" "${ADMIN[@]}" "https://127.0.0.1:9200/_cluster/health" \
         2>/dev/null | grep -Eq '"status":"(green|yellow)"'; then return 0; fi
    sleep 5
  done
  return 1
}
wait_api() {
  for _ in $(seq 1 36); do
    curl -s -o /dev/null --cacert "$ROOT_CA" "https://$IP:55000/" && return 0
    sleep 5
  done
  return 1
}
tls_ok() {  # <port>: the certificate verifies against the root CA for this IP
  openssl s_client -connect "$IP:$1" -CAfile "$ROOT_CA" -verify_ip "$IP" -verify_return_error \
    </dev/null >/dev/null 2>&1
}

rollback() {
  echo "!! $1 - restoring the old certificates"
  cp -p "$IDX_CERT.$STAMP" "$IDX_CERT"
  cp -p "$API_CERT.$STAMP" "$API_CERT"
  cp -p "$OS_YML.$STAMP" "$OS_YML"
  systemctl restart wazuh-indexer; wait_indexer || true
  systemctl restart wazuh-manager
  echo "!! rolled back; nothing else changed"
  exit 2
}

echo "== installing (backups: *.$STAMP)"
cp -p "$IDX_CERT" "$IDX_CERT.$STAMP"
cp -p "$API_CERT" "$API_CERT.$STAMP"
cp -p "$OS_YML" "$OS_YML.$STAMP"
# The all-in-one installer binds the indexer to 127.0.0.1 only. Let its HTTP port (9200) also
# listen on $IP; the cluster transport port (9300) stays on localhost. ufw decides who may connect.
if ! grep -q '^http.bind_host:' "$OS_YML"; then
  printf '\n# EHS: HTTP also on %s for the EHS platform (ufw allows EHS-SOC-04 only)\nhttp.bind_host: ["127.0.0.1", "%s"]\nhttp.publish_host: 127.0.0.1\n' \
    "$IP" "$IP" >> "$OS_YML"
  echo "   opensearch.yml: http.bind_host 127.0.0.1 + $IP"
fi
install -m "$(stat -c %a "$IDX_CERT")" -o "$(stat -c %U "$IDX_CERT")" -g "$(stat -c %G "$IDX_CERT")" \
  "$WORK/indexer.pem" "$IDX_CERT"
install -m "$(stat -c %a "$API_CERT")" -o "$(stat -c %U "$API_CERT")" -g "$(stat -c %G "$API_CERT")" \
  "$WORK/api.crt" "$API_CERT"

echo "== restarting wazuh-indexer (about a minute)"
systemctl restart wazuh-indexer
wait_indexer || rollback "indexer did not come back"
tls_ok 9200 || rollback "indexer TLS does not verify for $IP"
echo "   indexer OK, TLS verifies for $IP"

echo "== restarting wazuh-manager (API)"
systemctl restart wazuh-manager
wait_api || rollback "API did not come back"
tls_ok 55000 || rollback "API TLS does not verify for $IP"
echo "   API OK, TLS verifies for $IP"

systemctl is-active --quiet wazuh-dashboard && systemctl restart wazuh-dashboard || true
systemctl is-active --quiet filebeat && systemctl restart filebeat || true
logger -t ehs-pilot "Wazuh indexer/API certificates reissued with IP $IP by ${SUDO_USER:-root}"
echo "Done. Clients verify with $ROOT_CA (public)."
