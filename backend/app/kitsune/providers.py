"""KITSUNE analysis providers.

A provider gets one queued event and the tenant-bound ToolBox, and returns a finding as
plain data (what a model would return as JSON). The worker validates it; the provider
is never trusted to have done so.

Providers: "mock" (deterministic, no model) and "anthropic" (Claude API, see
anthropic_provider.py). Both implement the same interface.
"""
from collections import Counter
from typing import Any, Protocol

from app.config import Settings, get_settings
from app.kitsune.tools import ToolBox

PROMPT_TEMPLATE_VERSION = "kitsune-triage-v1"


class Provider(Protocol):
    name: str
    model_id: str

    def analyze(self, event_id: str, tools: ToolBox) -> dict[str, Any]: ...


_HYPOTHESES = {
    "authentication": ("Someone may be trying to guess a password for this account or host.",
                       "Check whether the source address is expected, and whether any logon succeeded afterwards."),
    "network": ("This may be reconnaissance or unwanted traffic to or from this host.",
                "Confirm whether the traffic is expected for this host; block the address at the firewall if not."),
    "integrity": ("A protected file or setting changed; this may be an unapproved change or tampering.",
                  "Compare the change with approved change tickets for this host."),
    "process": ("An unusual program ran on this host.",
                "Check who started the program and whether it is approved software."),
    "vulnerability": ("This host has a known weakness that attackers could use.",
                      "Plan the vendor patch, and check whether the affected service is reachable from untrusted networks."),
    "platform": ("Monitoring of this host may be interrupted.",
                 "Check that the host is powered on and the monitoring agent service is running."),
}
_SEVERITY_ORDER = ["low", "medium", "high", "critical"]


class MockProvider:
    """Deterministic stand-in for a model. It uses the same tools and output format a real
    model will, so the whole pipeline (tools, validation, audit, review) runs for real."""

    name = "mock"
    model_id = "mock-deterministic-1"

    def analyze(self, event_id: str, tools: ToolBox) -> dict[str, Any]:
        ev = tools.call("get_event", event_id=event_id)
        if ev is None:
            raise LookupError("queued event not found in this tenant")
        host = "an unknown host"
        related: list[dict] = []
        if ev["asset_id"]:
            asset = tools.call("get_asset", asset_id=ev["asset_id"])
            if asset:
                host = asset["hostname"]
            related = [e for e in tools.call("recent_events_for_asset", asset_id=ev["asset_id"], hours=24)
                       if e["event_id"] != event_id]
        by_ip: list[dict] = []
        if ev["src_ip"]:
            by_ip = [e for e in tools.call("recent_events_by_source_ip", ip=ev["src_ip"], hours=24)
                     if e["event_id"] != event_id]

        what = ev["title"] or f"A {ev['category']} event"
        facts = [{
            "statement": f"{what} was detected on {host} at {ev['event_time']} "
                         f"(source {ev['source_type']}, rule {ev['rule_id'] or 'n/a'}, severity {ev['severity']}).",
            "evidence": [event_id],
        }]
        if related:
            cats = Counter(e["category"] for e in related)
            mix = ", ".join(f"{n} {c}" for c, n in cats.most_common(3))
            facts.append({"statement": f"{host} had {len(related)} other event{'s' if len(related) != 1 else ''} "
                                       f"in the last 24 hours ({mix}).",
                          "evidence": [e["event_id"] for e in related[:10]]})
        if by_ip:
            hosts = {e["asset_id"] for e in by_ip if e["asset_id"]}
            where = f", on {len(hosts)} host{'s' if len(hosts) != 1 else ''}" if hosts else ""
            n = len(by_ip)
            facts.append({"statement": f"Address {ev['src_ip']} appears in {n} other event{'s' if n != 1 else ''} "
                                       f"in the last 24 hours{where}.",
                          "evidence": [e["event_id"] for e in by_ip[:10]]})

        hypotheses, recommendations = [], []
        if ev["category"] in _HYPOTHESES:
            statement, action = _HYPOTHESES[ev["category"]]
            same = [e for e in related if e["category"] == ev["category"]]
            confidence = "medium" if len(same) >= 3 or len(by_ip) >= 3 else "low"
            hypotheses.append({"statement": statement, "confidence": confidence,
                               "evidence": [event_id] + [e["event_id"] for e in same[:5]]})
            recommendations.append({"action": action,
                                    "rationale": "Separates expected activity from a real problem before anyone acts."})

        # Escalate one step when the same kind of activity repeats on the host.
        sev = ev["severity"]
        if hypotheses and hypotheses[0]["confidence"] == "medium" and sev != "critical":
            sev = _SEVERITY_ORDER[_SEVERITY_ORDER.index(sev) + 1]

        summary = f"{what} on {host}."
        if related:
            summary += (f" {len(related)} related event{'s' if len(related) != 1 else ''} on the same host "
                        "in the last 24 hours.")
        summary += " Generated by the test provider; no AI model was used."
        return {"summary": summary[:600], "assessed_severity": sev, "facts": facts,
                "hypotheses": hypotheses, "recommendations": recommendations}


KNOWN_PROVIDERS = ("mock", "anthropic")


def is_configured(name: str) -> bool:
    """For status pages: the API container doesn't hold the model key, only the worker does."""
    return name in KNOWN_PROVIDERS


def get_provider(name: str, settings: Settings | None = None) -> Provider | None:
    """None means KITSUNE is unavailable: nothing is analysed and status says so."""
    if name == "mock":
        return MockProvider()
    if name == "anthropic":
        s = settings or get_settings()
        key = s.anthropic_api_key.get_secret_value() if s.anthropic_api_key else ""
        if not key:
            return None
        from app.kitsune.anthropic_provider import AnthropicProvider

        return AnthropicProvider(api_key=key, model_id=s.kitsune_model, effort=s.kitsune_effort,
                                 max_tokens=s.kitsune_max_tokens)
    return None
