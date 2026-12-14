#!/usr/bin/env bash
# EHS-SOC-04: make Keycloak tell the platform that a user signed in with OTP.
#
# The API grants privileged roles (tenant_admin, platform_super_admin) only to tokens that show
# MFA: acr "mfa" or "otp" in amr. Keycloak's plain flows lose that on every silent re-sign-in
# (page reload, token refresh: acr=0, no amr). This script (safe to run again), in realm "ehs":
#   - adds the AMR protocol mapper to client ehs-portal (if missing),
#   - builds the flow "ehs loa browser": session cookie, or password (level 1) + OTP (level 2),
#     with levels of authentication kept for 10 h, maps level 2 to acr "mfa", makes ehs-portal
#     always request it and binds the flow as the realm's browser flow,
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

# Level of Authentication (step-up): password = level 1, OTP = level 2 ("mfa"). Keycloak keeps
# the reached level in its session (LOA_MAX_AGE), so tokens after a reload (session cookie) or a
# token refresh still carry acr=mfa. Without it they carry acr=0 and lose the second factor.
FLOW="ehs loa browser"
FLOW_URL="authentication/flows/ehs%20loa%20browser"
LOA_MAX_AGE=36000   # 10 h: after that the next sign-in asks for OTP again
echo "== flow '$FLOW' (cookie | password [level 1] + OTP [level 2])"
# An incomplete flow (e.g. from an interrupted run) is rebuilt; it is unbound while it happens.
FID="$("${KC[@]}" get authentication/flows -r ehs | jq -r --arg a "$FLOW" '.[] | select(.alias==$a) | .id')"
if [[ -n $FID ]] && [[ "$("${KC[@]}" get "$FLOW_URL/executions" -r ehs | jq length)" -lt 8 ]]; then
  [[ "$("${KC[@]}" get realms/ehs --fields browserFlow | jq -r .browserFlow)" != "$FLOW" ]] \
    || "${KC[@]}" update realms/ehs -s browserFlow=browser
  "${KC[@]}" delete "authentication/flows/$FID" -r ehs
  echo "   incomplete flow removed, rebuilding"
fi
if ! "${KC[@]}" get authentication/flows -r ehs | jq -e --arg a "$FLOW" '.[] | select(.alias==$a)' >/dev/null; then
  "${KC[@]}" create authentication/flows -r ehs -s "alias=$FLOW" -s providerId=basic-flow \
    -s topLevel=true -s builtIn=false -s 'description=EHS: cookie or password + OTP with levels of authentication'
  add_exec() { "${KC[@]}" create "authentication/flows/$1/executions/execution" -r ehs -s "provider=$2" >/dev/null; }
  add_flow() { "${KC[@]}" create "authentication/flows/$1/executions/flow" -r ehs -s "alias=$2" \
                 -s type=basic-flow -s provider=registration-page-form >/dev/null; }
  add_exec "ehs%20loa%20browser" auth-cookie
  add_flow "ehs%20loa%20browser" "ehs loa forms"
  add_flow "ehs%20loa%20forms" "ehs loa level 1"
  add_exec "ehs%20loa%20level%201" conditional-level-of-authentication
  add_exec "ehs%20loa%20level%201" auth-username-password-form
  add_flow "ehs%20loa%20forms" "ehs loa level 2"
  add_exec "ehs%20loa%20level%202" conditional-level-of-authentication
  add_exec "ehs%20loa%20level%202" auth-otp-form
  echo "   created"
fi
EX="$("${KC[@]}" get "$FLOW_URL/executions" -r ehs)"
req() {  # <displayName or providerId> <requirement>
  local id
  id="$(jq -r --arg n "$1" '[.[] | select(.displayName==$n or .providerId==$n)][0].id' <<<"$EX")"
  "${KC[@]}" update "$FLOW_URL/executions" -r ehs -b "{\"id\":\"$id\",\"requirement\":\"$2\"}"
}
req auth-cookie ALTERNATIVE
req "ehs loa forms" ALTERNATIVE
req "ehs loa level 1" CONDITIONAL
req "ehs loa level 2" CONDITIONAL
req auth-username-password-form REQUIRED
req auth-otp-form REQUIRED
# both conditions: REQUIRED (index 0 = level 1, index 1 = level 2)
mapfile -t CONDS < <(jq -r '.[] | select(.providerId=="conditional-level-of-authentication") | .id' <<<"$EX")
for i in 0 1; do
  "${KC[@]}" update "$FLOW_URL/executions" -r ehs -b "{\"id\":\"${CONDS[$i]}\",\"requirement\":\"REQUIRED\"}"
done
EX="$("${KC[@]}" get "$FLOW_URL/executions" -r ehs)"
cfg() {  # <execution id> <alias> <key=value>...
  local id="$1" alias="$2" cid args=(); shift 2
  for kv in "$@"; do args+=(-s "config.\"${kv%%=*}\"=${kv#*=}"); done
  cid="$(jq -r --arg i "$id" '.[] | select(.id==$i) | .authenticationConfig // empty' <<<"$EX")"
  if [[ -n $cid ]]; then "${KC[@]}" update "authentication/config/$cid" -r ehs "${args[@]}"
  else "${KC[@]}" create "authentication/executions/$id/config" -r ehs -s "alias=$alias" "${args[@]}" >/dev/null; fi
}
mapfile -t CONDS < <(jq -r '.[] | select(.providerId=="conditional-level-of-authentication") | .id' <<<"$EX")
cfg "${CONDS[0]}" ehs-loa-1 loa-condition-level=1 loa-max-age=$LOA_MAX_AGE
cfg "${CONDS[1]}" ehs-loa-2 loa-condition-level=2 loa-max-age=$LOA_MAX_AGE
# amr references as well (first sign-in shows pwd + otp)
cfg "$(jq -r '.[] | select(.providerId=="auth-username-password-form") | .id' <<<"$EX")" ehs-loa-pwd-ref default.reference.value=pwd
cfg "$(jq -r '.[] | select(.providerId=="auth-otp-form") | .id' <<<"$EX")" ehs-loa-otp-ref default.reference.value=otp
echo "   steps:"
"${KC[@]}" get "$FLOW_URL/executions" -r ehs | jq -r '.[] | "     \("  " * .level)\(.displayName) [\(.requirement)]"'

echo "== acr mapping: level 2 = \"mfa\"; ehs-portal always asks for it"
"${KC[@]}" update realms/ehs -b '{"attributes":{"acr.loa.map":"{\"mfa\":2}"}}'
"${KC[@]}" update "clients/$CID" -r ehs -b '{"attributes":{"default.acr.values":"mfa","acr.loa.map":"{\"mfa\":2}"}}'
"${KC[@]}" update realms/ehs -s "browserFlow=$FLOW"
echo "   bound as browser flow: $("${KC[@]}" get realms/ehs --fields browserFlow | jq -r .browserFlow)"
echo "   (fallback: kcadm.sh update realms/ehs -s 'browserFlow=browser')"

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
