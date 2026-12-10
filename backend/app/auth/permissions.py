"""Role → permission mapping. Deny by default: a permission not listed is not granted."""
from enum import StrEnum


class P(StrEnum):
    SITES_READ = "sites:read"
    SITES_WRITE = "sites:write"
    ASSETS_READ = "assets:read"
    ENROLLMENT_READ = "enrollment:read"
    ENROLLMENT_WRITE = "enrollment:write"
    EVENTS_READ = "events:read"
    AUDIT_READ = "audit:read"
    KITSUNE_READ = "kitsune:read"
    KITSUNE_REVIEW = "kitsune:review"
    KITSUNE_CONTROL = "kitsune:control"
    ACCESS_REQUEST = "access:request"   # ask a tenant for time-limited support access
    ACCESS_APPROVE = "access:approve"   # approve, reject or revoke such requests


_VIEW = {P.SITES_READ, P.ASSETS_READ, P.EVENTS_READ, P.KITSUNE_READ}

ROLE_PERMISSIONS: dict[str, frozenset[P]] = {
    "tenant_admin": frozenset(_VIEW | {P.SITES_WRITE, P.ENROLLMENT_READ, P.ENROLLMENT_WRITE,
                                       P.AUDIT_READ, P.KITSUNE_REVIEW, P.KITSUNE_CONTROL,
                                       P.ACCESS_APPROVE}),
    "tenant_security_operator": frozenset(_VIEW | {P.ENROLLMENT_READ, P.KITSUNE_REVIEW}),
    "tenant_viewer": frozenset(_VIEW | {P.AUDIT_READ}),
    "ehs_soc_manager": frozenset(_VIEW | {P.AUDIT_READ, P.KITSUNE_REVIEW, P.KITSUNE_CONTROL}),
    "ehs_soc_analyst": frozenset(_VIEW | {P.KITSUNE_REVIEW}),
    # Support engineers see sites and assets. Anything more needs a time-limited access
    # grant approved by the tenant (GRANT_SCOPES below).
    "ehs_support_engineer": frozenset({P.SITES_READ, P.ASSETS_READ, P.ACCESS_REQUEST}),
}

# What an approved, unexpired access grant adds on top of the grantee's role.
GRANT_SCOPES: dict[str, frozenset[P]] = {
    "view": frozenset({P.SITES_READ, P.ASSETS_READ, P.EVENTS_READ, P.KITSUNE_READ, P.ENROLLMENT_READ}),
    "enrollment": frozenset({P.SITES_READ, P.ASSETS_READ, P.EVENTS_READ, P.KITSUNE_READ,
                             P.ENROLLMENT_READ, P.ENROLLMENT_WRITE}),
}
# Roles that may hold access grants.
GRANTEE_ROLES = frozenset({"ehs_support_engineer"})

PRIVILEGED_ROLES = frozenset(
    {"tenant_admin", "ehs_soc_manager", "ehs_soc_analyst", "ehs_support_engineer"}
)


def permissions_for(roles: set[str]) -> frozenset[P]:
    out: set[P] = set()
    for r in roles:
        out |= ROLE_PERMISSIONS.get(r, frozenset())
    return frozenset(out)
