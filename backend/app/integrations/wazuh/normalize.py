"""Wazuh alert -> EHS Common Event Schema v1.

Deliberately NOT copied into the platform: full_log, data.* free text, command lines,
URLs. They may contain personal or clinical data. The normalized event keeps a
raw_reference pointer to the restricted source record instead.
"""
import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

SCHEMA_VERSION = "1.0"
MANAGER_AGENT_ID = "000"

# Wazuh rule levels are 0-15. Initial mapping; tune after the pilot.
def severity_from_level(level: int) -> str:
    if level >= 15:
        return "critical"
    if level >= 12:
        return "high"
    if level >= 7:
        return "medium"
    return "low"


_CATEGORY_BY_GROUP = [
    ({"authentication_success", "authentication_failed", "authentication_failures",
      "win_authentication_failed", "sshd", "pam", "invalid_login"}, "authentication"),
    ({"syscheck", "syscheck_file", "syscheck_registry", "fim"}, "integrity"),
    ({"vulnerability-detector", "vulnerability_detector"}, "vulnerability"),
    ({"firewall", "ids", "suricata", "web", "attack", "network"}, "network"),
    ({"process", "audit_command", "sysmon_event1", "execve"}, "process"),
    ({"ossec", "wazuh", "agent", "rootcheck", "sca"}, "platform"),
]


def category_from_groups(groups: list[str]) -> str:
    g = {x.lower() for x in groups}
    for keys, cat in _CATEGORY_BY_GROUP:
        if g & keys:
            return cat
    return "other"


def _ip(value: Any) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def _remote_ip(value: Any) -> str | None:
    """An IP from a Windows event field. Loopback and unspecified addresses mean "this machine",
    not a remote source, so they are dropped."""
    ip = _ip(value)
    if ip is None:
        return None
    addr = ipaddress.ip_address(ip)
    return None if addr.is_loopback or addr.is_unspecified else ip


def _addresses(data: dict[str, Any]) -> tuple[str | None, str | None]:
    """Source and destination IP. Wazuh decoders use different field names:
    srcip/dstip (syslog, firewall decoders), src_ip/dest_ip (Suricata eve.json),
    win.eventdata.ipAddress (Windows logon events 4624/4625/4771/4776...) and
    win.eventdata.sourceIp/destinationIp (Sysmon network events)."""
    win = data.get("win")
    win = win.get("eventdata") if isinstance(win, dict) else None
    if not isinstance(win, dict):
        win = {}
    src = (_ip(data.get("srcip")) or _ip(data.get("src_ip"))
           or _remote_ip(win.get("ipAddress")) or _remote_ip(win.get("sourceIp")))
    dst = _ip(data.get("dstip")) or _ip(data.get("dest_ip")) or _remote_ip(win.get("destinationIp"))
    return src, dst


def _ts(value: str) -> datetime:
    # Wazuh: "2026-12-09T13:00:00.123+0000"
    v = value.replace("Z", "+00:00")
    if len(v) >= 5 and v[-5] in "+-" and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    return datetime.fromisoformat(v).astimezone(UTC)


@dataclass(frozen=True)
class NormalizedAlert:
    engine_agent_id: str | None
    dedup_key: str
    event_time: datetime
    category: str
    severity: str
    original_severity: str
    src_ip: str | None
    dst_ip: str | None
    rule_id: str | None
    title: str | None
    raw_reference: str
    # Set for syslog received by the manager itself (agent 000): Wazuh puts the sender's IP
    # in `location`. Ingest uses it to find the device's own tenant/site.
    syslog_source_ip: str | None = None
    schema_version: str = SCHEMA_VERSION


class InvalidAlert(ValueError):
    pass


def normalize_wazuh_hit(hit: dict[str, Any], instance: str) -> NormalizedAlert:
    src = hit.get("_source") or {}
    doc_id = hit.get("_id")
    index = hit.get("_index", "")
    if not doc_id or "timestamp" not in src:
        raise InvalidAlert("missing _id or timestamp")
    rule = src.get("rule") or {}
    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        raise InvalidAlert("invalid rule.level") from None
    data = src.get("data") or {}
    agent = src.get("agent") or {}
    title = rule.get("description")
    if title:
        title = str(title)[:300]
    engine_agent_id = str(agent["id"]) if agent.get("id") is not None else None
    src_ip, dst_ip = _addresses(data if isinstance(data, dict) else {})
    return NormalizedAlert(
        engine_agent_id=engine_agent_id,
        syslog_source_ip=_ip(src.get("location")) if engine_agent_id == MANAGER_AGENT_ID else None,
        dedup_key=f"wazuh:{instance}:{doc_id}",
        event_time=_ts(src["timestamp"]),
        category=category_from_groups(list(rule.get("groups") or [])),
        severity=severity_from_level(level),
        original_severity=f"wazuh_level:{level}",
        src_ip=src_ip,
        dst_ip=dst_ip,
        rule_id=str(rule["id"]) if rule.get("id") is not None else None,
        title=title,
        raw_reference=f"wazuh-indexer://{instance}/{index}/{doc_id}",
    )
