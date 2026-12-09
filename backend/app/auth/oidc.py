"""OIDC access-token verification (Keycloak)."""
from dataclasses import dataclass
from functools import lru_cache

import jwt

from app.config import Settings, get_settings


class TokenError(Exception):
    pass


@dataclass(frozen=True)
class VerifiedToken:
    issuer: str
    subject: str
    email: str | None
    name: str | None
    amr: tuple[str, ...]
    acr: str | None


@lru_cache
def _jwks_client(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url, cache_keys=True, lifespan=300)


def _signing_key(token: str, settings: Settings):
    if settings.oidc_static_public_key_pem:
        return settings.oidc_static_public_key_pem
    url = settings.oidc_jwks_url or f"{settings.oidc_issuer}/protocol/openid-connect/certs"
    return _jwks_client(url).get_signing_key_from_jwt(token).key


def verify_access_token(token: str, settings: Settings | None = None) -> VerifiedToken:
    settings = settings or get_settings()
    try:
        claims = jwt.decode(
            token,
            key=_signing_key(token, settings),
            algorithms=settings.oidc_algorithms,
            audience=settings.oidc_audience,
            issuer=settings.oidc_issuer,
            options={"require": ["exp", "iat", "iss", "sub", "aud"]},
            leeway=30,
        )
    except jwt.PyJWTError as exc:
        raise TokenError(str(exc)) from exc
    amr = claims.get("amr") or []
    if isinstance(amr, str):
        amr = [amr]
    return VerifiedToken(
        issuer=claims["iss"],
        subject=claims["sub"],
        email=claims.get("email"),
        name=claims.get("name") or claims.get("preferred_username"),
        amr=tuple(amr),
        acr=claims.get("acr"),
    )


def has_mfa(token: VerifiedToken, settings: Settings | None = None) -> bool:
    settings = settings or get_settings()
    return bool(set(token.amr) & set(settings.mfa_amr_values)) or (token.acr in settings.mfa_acr_values)
