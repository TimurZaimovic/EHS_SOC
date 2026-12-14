#!/usr/bin/env bash
# EHS-SOC-04: make Keycloak tell the platform that a user signed in with OTP.
#
# The API grants privileged roles (tenant_admin, platform_super_admin) only to tokens that show
# MFA in the "amr" claim. Keycloak fills "amr" only from flow steps that carry an
# "authentication reference", and the built-in "browser" flow cannot be given one. This script
# (safe to run again), in realm "ehs":
#   - adds the AMR protocol mapper to client ehs-portal (if missing),
#   - copies "browser" to "ehs browser", sets references pwd (password) and otp (OTP form),
#     and binds it as the realm's browser flow,
#   - lists the users and marks those without an OTP credential for OTP setup at next sign-in.
# Asks for a Keycloak master-realm admin and its password (kcadm prompt, never echoed); the
# kcadm login is removed from the container afterwards.
#
# Usage: sudo ./keycloak-mfa.sh      (then users sign out of the portal and in again)
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
DC=(docker compose --env-file /etc/ehs/platform.env -f "$HERE/compose.yaml")
KC=("${DC[@]}" exec -T keycloak /opt/keycloak/bin/kcadm.sh)
trap '"${DC[@]}" exec -T keycloak rm -f /opt/keycloak/.keycloak/kcadm.config >/dev/null 2>&1 || true' EXIT
read -rp "Keycloak master admin user: " KUSER
echo "== sign in (Keycloak asks for the password)"
"${DC[@]}" exec keycloak /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://localhost:8080 --realm master --user "$KUSER"

echo "== AMR mapper on client ehs-portal"
CID="$("${KC[@]}" get clients -r ehs -q clientId=ehs-portal --fields id | jq -r '.[0].id')"
if "${KC[@]}" get "clients/$CID/protocol-mappers/models" -r ehs | jq -e '.[] | select(.protocolMapper=="oidc-amr-mapper")' >/dev/null; then
  echo "   present"
else
  "${KC[@]}" create "clients/$CID/protocol-mappers/models" -r ehs -s name=amr -s protocol=openid-connect \
    -s protocolMapper=oidc-amr-mapper -s 'config."access.token.claim"=true' -s 'config."id.token.claim"=true' \
    -s 'config."introspection.token.claim"=true'
  echo "   added"
fi

echo "== flow 'ehs browser'"
if ! "${KC[@]}" get authentication/flows -r ehs | jq -e '.[] | select(.alias=="ehs browser")' >/dev/null; then
  "${KC[@]}" create authentication/flows/browser/copy -r ehs -s 'newName=ehs browser'
  echo "   copied from browser"
fi
EX="$("${KC[@]}" get 'authentication/flows/ehs%20browser/executions' -r ehs)"
setref() {  # <providerId> <alias> <reference>
  local row id cfg
  row="$(jq -c --arg p "$1" '.[] | select(.providerId==$p)' <<<"$EX" | head -1)"
  [[ -n $row ]] || { echo "   !! no $1 step in the flow"; return; }
  id="$(jq -r .id <<<"$row")"; cfg="$(jq -r '.authenticationConfig // empty' <<<"$row")"
  if [[ -n $cfg ]]; then
    "${KC[@]}" update "authentication/config/$cfg" -r ehs -s "config.\"default.reference.value\"=$3"
  else
    "${KC[@]}" create "authentication/executions/$id/config" -r ehs -s "alias=$2" \
      -s "config.\"default.reference.value\"=$3"
  fi
  echo "   $1 -> reference $3"
}
setref auth-username-password-form pwd-ref pwd
setref auth-otp-form otp-ref otp
"${KC[@]}" update realms/ehs -s 'browserFlow=ehs browser'
echo "   bound as browser flow: $("${KC[@]}" get realms/ehs --fields browserFlow | jq -r .browserFlow)"

echo "== users in realm ehs: OTP set up?"
"${KC[@]}" get users -r ehs --fields id,username,email,requiredActions | jq -c '.[]' | while read -r u; do
  uid="$(jq -r .id <<<"$u")"
  types="$("${KC[@]}" get "users/$uid/credentials" -r ehs | jq -r '[.[].type] | join(",")')"
  echo "   $(jq -r .username <<<"$u"): credentials=$types requiredActions=$(jq -c '.requiredActions' <<<"$u")"
  if [[ ",$types," != *",otp,"* ]]; then
    "${KC[@]}" update "users/$uid" -r ehs -s 'requiredActions=["CONFIGURE_TOTP"]'
    echo "     -> no OTP yet: set up at next sign-in"
  fi
done
echo "== ALL DONE"
