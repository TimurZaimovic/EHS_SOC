from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All settings come from environment variables prefixed EHS_. Secrets are injected
    by the deployment (secrets manager / Docker secrets), never committed."""

    model_config = SettingsConfigDict(env_prefix="EHS_", env_file=None)

    # Application role connection (ehs_app). Must NOT be the schema owner.
    database_url: str = "postgresql+psycopg://ehs_app@localhost/ehs"

    # OIDC (Keycloak realm "ehs")
    oidc_issuer: str = "http://localhost:8080/realms/ehs"
    oidc_audience: str = "ehs-api"
    oidc_jwks_url: str | None = None          # defaults to <issuer>/protocol/openid-connect/certs
    oidc_static_public_key_pem: str | None = None  # tests / air-gapped on-prem only
    oidc_algorithms: list[str] = ["RS256"]

    # MFA is required for EHS staff, tenant admins and platform admins (System Design §5.1).
    # Keycloak puts the authentication methods in "amr" (or a step-up level in "acr").
    require_mfa_for_privileged: bool = True
    mfa_amr_values: list[str] = ["otp", "mfa", "hwk", "webauthn"]
    mfa_acr_values: list[str] = ["mfa", "2", "gold"]

    # Enrollment
    enrollment_token_ttl_minutes: int = 60
    enrollment_token_max_ttl_minutes: int = 1440

    # Wazuh (pilot: one manager = one security domain)
    wazuh_instance_name: str = "ehs-soc-01"
    wazuh_manager_address: str = "ehs-soc-01.internal"
    wazuh_api_url: str = "https://ehs-soc-01.internal:55000"
    wazuh_api_user: str | None = None
    wazuh_api_password: str | None = None
    wazuh_ca_bundle: str | None = None
    wazuh_indexer_url: str = "https://ehs-soc-01.internal:9200"
    wazuh_indexer_user: str | None = None
    wazuh_indexer_password: str | None = None
    wazuh_alerts_index: str = "wazuh-alerts-4.x-*"

    # Agent health. Wazuh agents send a keep-alive every 10 s; the manager marks them
    # disconnected after 10 min by default, so the same threshold is used here.
    agent_offline_after_seconds: int = 600
    agent_never_connected_after_seconds: int = 3600
    agent_health_interval_seconds: int = 60

    # KITSUNE model provider: "none" (not configured -> Unavailable) or "mock" (v0.1).
    # A real provider is selected after the provider/data-processing review.
    kitsune_provider: str = "none"


@lru_cache
def get_settings() -> Settings:
    return Settings()
