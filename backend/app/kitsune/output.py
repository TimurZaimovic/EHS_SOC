"""What a KITSUNE analysis must look like (acceptance criterion 17).

Facts and hypotheses are kept apart, and every one of them must cite evidence: the ids
of security events that the run actually looked at (its input or a tool result). An
output that cites anything else, adds fields, or misses required parts is rejected and
never shown as a finding.
"""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

Severity = Literal["critical", "high", "medium", "low"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Fact(_Strict):
    statement: str = Field(min_length=1, max_length=400)
    evidence: list[str] = Field(min_length=1, max_length=50)


class Hypothesis(_Strict):
    statement: str = Field(min_length=1, max_length=400)
    confidence: Literal["low", "medium", "high"]
    evidence: list[str] = Field(min_length=1, max_length=50)


class Recommendation(_Strict):
    # Suggestions for a person to consider. KITSUNE cannot act on them itself.
    action: str = Field(min_length=1, max_length=300)
    rationale: str = Field(min_length=1, max_length=400)


class Finding(_Strict):
    summary: str = Field(min_length=1, max_length=600)
    assessed_severity: Severity
    facts: list[Fact] = Field(min_length=1, max_length=20)
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=10)
    recommendations: list[Recommendation] = Field(default_factory=list, max_length=10)


def validate_finding(raw: object, seen_event_ids: set[str]) -> tuple[Finding | None, list[str]]:
    """Returns (finding, []) if valid, else (None, reasons)."""
    try:
        f = Finding.model_validate(raw)
    except ValidationError as exc:
        return None, [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()][:20]
    errors: list[str] = []
    for kind, items in (("fact", f.facts), ("hypothesis", f.hypotheses)):
        for n, item in enumerate(items, 1):
            unseen = [e for e in item.evidence if e not in seen_event_ids]
            if unseen:
                errors.append(f"{kind} {n} cites events the run never looked at: {', '.join(unseen[:5])}")
    return (None, errors) if errors else (f, [])
