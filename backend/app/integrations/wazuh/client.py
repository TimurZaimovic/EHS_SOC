"""Wazuh 4.14 integration: server API (agent registration) and indexer (alert retrieval).

VALIDATE IN LAB against Wazuh 4.14.11 before the pilot:
  * POST /security/user/authenticate      (basic auth -> JWT)
  * POST /agents  {"name", "ip"}          -> data.id, data.key
  * GET  /agents?select=id,status,lastKeepAlive,version&limit=&offset=   (agent health)
  * GET  /agents?select=id,name,group,os.name,os.version,version          (agent import)
  * POST /groups  {"group_id"}            (create if missing)
  * PUT  /agents/{id}/group/{group_id}
  * DELETE /agents?agents_list=<id>&status=all&older_than=0s
  * indexer search on wazuh-alerts-4.x-* with search_after on (timestamp, _id)
"""
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

import httpx

from app.config import Settings


@dataclass(frozen=True)
class RegisteredAgent:
    engine_agent_id: str
    client_key: str


@dataclass(frozen=True)
class AgentKeepalive:
    engine_agent_id: str
    last_keepalive: datetime | None
    version: str | None


@dataclass(frozen=True)
class WazuhAgentInfo:
    engine_agent_id: str
    name: str
    groups: list[str]
    os_name: str | None
    os_version: str | None
    version: str | None


class WazuhError(Exception):
    pass


def parse_keepalive(value: Any, now: datetime | None = None) -> datetime | None:
    """Wazuh reports lastKeepAlive as ISO 8601. Never-connected agents have none, and the
    manager itself reports a far-future placeholder: both mean "no keep-alive"."""
    if not value:
        return None
    try:
        ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    if ts > (now or datetime.now(UTC)) + timedelta(days=1):
        return None
    return ts.astimezone(UTC)


class WazuhAgentRegistry(Protocol):
    instance_name: str
    manager_address: str

    def register_agent(self, name: str, group: str) -> RegisteredAgent: ...
    def remove_agent(self, engine_agent_id: str) -> None: ...


class WazuhAgentStatusSource(Protocol):
    instance_name: str

    def list_agent_keepalives(self) -> list[AgentKeepalive]: ...


class WazuhAlertSource(Protocol):
    instance_name: str

    def fetch_alerts(self, after: list[Any] | None, size: int = 500) -> list[dict[str, Any]]: ...


def _verify(settings: Settings) -> str | bool:
    # TLS verification is always on; a private CA bundle can be supplied.
    return settings.wazuh_ca_bundle or True


class WazuhApiClient:
    """Wazuh server API client (port 55000, internal only)."""

    def __init__(self, settings: Settings):
        if not settings.wazuh_api_user or not settings.wazuh_api_password:
            raise WazuhError("Wazuh API credentials not configured")
        self.instance_name = settings.wazuh_instance_name
        self.manager_address = settings.wazuh_manager_address
        self._s = settings
        self._http = httpx.Client(base_url=settings.wazuh_api_url, verify=_verify(settings), timeout=15)

    def _token(self) -> str:
        r = self._http.post(
            "/security/user/authenticate",
            auth=(self._s.wazuh_api_user, self._s.wazuh_api_password),
        )
        if r.status_code != 200:
            raise WazuhError(f"Wazuh API authentication failed ({r.status_code})")
        return r.json()["data"]["token"]

    def _call(self, method: str, path: str, **kw) -> dict:
        r = self._http.request(method, path, headers={"Authorization": f"Bearer {self._token()}"}, **kw)
        if r.status_code >= 400:
            raise WazuhError(f"Wazuh API {method} {path} -> {r.status_code}")
        body = r.json()
        if body.get("error") not in (0, None):
            raise WazuhError(f"Wazuh API {method} {path} error={body.get('error')}")
        return body

    def register_agent(self, name: str, group: str) -> RegisteredAgent:
        data = self._call("POST", "/agents", json={"name": name, "ip": "any"})["data"]
        agent_id, key = data["id"], data["key"]
        try:
            self._call("POST", "/groups", json={"group_id": group})
        except WazuhError:
            pass  # group already exists
        self._call("PUT", f"/agents/{agent_id}/group/{group}")
        return RegisteredAgent(engine_agent_id=agent_id, client_key=key)

    def remove_agent(self, engine_agent_id: str) -> None:
        self._call("DELETE", "/agents",
                   params={"agents_list": engine_agent_id, "status": "all", "older_than": "0s"})

    def _agent_pages(self, select: str, page_size: int):
        offset = 0
        try:
            while True:
                data = self._call("GET", "/agents", params={
                    "select": select, "limit": page_size, "offset": offset})["data"]
                items = data.get("affected_items") or []
                yield from items
                offset += len(items)
                if not items or offset >= int(data.get("total_affected_items", 0)):
                    return
        except httpx.HTTPError as exc:
            raise WazuhError(f"Wazuh API unreachable: {exc.__class__.__name__}") from exc
        except (KeyError, TypeError, ValueError) as exc:
            raise WazuhError("Unexpected Wazuh API response for /agents") from exc

    def list_agent_keepalives(self, page_size: int = 500) -> list[AgentKeepalive]:
        """Every agent's last keep-alive. Raises WazuhError on any failure, so a partial list
        is never mistaken for agents having gone quiet. The manager's own agent (000) reports
        a placeholder instead of a keep-alive; it is alive exactly when its API answers, so it
        is reported as seen now."""
        out: list[AgentKeepalive] = []
        now = datetime.now(UTC)
        try:
            for it in self._agent_pages("id,status,lastKeepAlive,version", page_size):
                agent_id = str(it["id"])
                seen = now if agent_id == "000" else parse_keepalive(it.get("lastKeepAlive"))
                out.append(AgentKeepalive(agent_id, seen, it.get("version")))
        except (KeyError, TypeError) as exc:
            raise WazuhError("Unexpected Wazuh API response for /agents") from exc
        return out

    def list_agents(self, page_size: int = 500) -> list[WazuhAgentInfo]:
        """Every agent registered on the manager, with its groups and OS (for importing agents
        that were registered outside the platform)."""
        out: list[WazuhAgentInfo] = []
        try:
            for it in self._agent_pages("id,name,group,os.name,os.version,version", page_size):
                os_ = it.get("os") or {}
                out.append(WazuhAgentInfo(str(it["id"]), str(it["name"]), list(it.get("group") or []),
                                          os_.get("name"), os_.get("version"), it.get("version")))
        except (KeyError, TypeError) as exc:
            raise WazuhError("Unexpected Wazuh API response for /agents") from exc
        return out


class WazuhIndexerClient:
    """Read-only alert retrieval from the Wazuh indexer (port 9200, internal only).
    Uses a dedicated indexer user with read access to wazuh-alerts-* only."""

    def __init__(self, settings: Settings):
        if not settings.wazuh_indexer_user or not settings.wazuh_indexer_password:
            raise WazuhError("Wazuh indexer credentials not configured")
        self.instance_name = settings.wazuh_instance_name
        self._index = settings.wazuh_alerts_index
        self._http = httpx.Client(
            base_url=settings.wazuh_indexer_url,
            auth=(settings.wazuh_indexer_user, settings.wazuh_indexer_password),
            verify=_verify(settings),
            timeout=30,
        )

    def fetch_alerts(self, after: list[Any] | None, size: int = 500) -> list[dict[str, Any]]:
        body: dict[str, Any] = {
            "size": size,
            "sort": [{"timestamp": "asc"}, {"_id": "asc"}],
            "query": {"range": {"timestamp": {"gte": "now-1d"}}} if after is None else {"match_all": {}},
        }
        if after is not None:
            body["search_after"] = after
        r = self._http.post(f"/{self._index}/_search", json=body)
        if r.status_code != 200:
            raise WazuhError(f"Indexer search failed ({r.status_code})")
        return r.json()["hits"]["hits"]
