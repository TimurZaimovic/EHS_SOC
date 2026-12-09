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


_VIEW = {P.SITES_READ, P.ASSETS_READ, P.EVENTS_READ, P.KITSUNE_READ}

ROLE_PERMISSIONS: dict[str, frozenset[P]] = {
    "tenant_admin": frozenset(_VIEW | {P.SITES_WRITE, P.ENROLLMENT_READ, P.ENROLLMENT_WRITE,
                                       P.AUDIT_READ, P.KITSUNE_REVIEW, P.KITSUNE_CONTROL}),
    "tenant_security_operator": frozenset(_VIEW | {P.ENROLLMENT_READ, P.KITSUNE_REVIEW}),
    "tenant_viewer": frozenset(_VIEW | {P.AUDIT_READ}),
    "ehs_soc_manager": frozenset(_VIEW | {P.AUDIT_READ, P.KITSUNE_REVIEW, P.KITSUNE_CONTROL}),
    "ehs_soc_analyst": frozenset(_VIEW | {P.KITSUNE_REVIEW}),
    # Support engineers get time-limited technical access via access grants (later sprint);
    # a plain membership only lets them see sites and assets.
    "ehs_support_engineer": frozenset({P.SITES_READ, P.ASSETS_READ}),
}

PRIVILEGED_ROLES = frozenset(
    {"tenant_admin", "ehs_soc_manager", "ehs_soc_analyst", "ehs_support_engineer"}
)


def permissions_for(roles: set[str]) -> frozenset[P]:
    out: set[P] = set()
    for r in roles:
        out |= ROLE_PERMISSIONS.get(r, frozenset())
    return frozenset(out)
