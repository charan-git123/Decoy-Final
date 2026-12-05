"""Explainable threat classification and additive risk scoring."""
from __future__ import annotations

import re
from typing import Any

BASE: dict[str, tuple[int, str]] = {
    "page_probe": (25, "Visitor requested a decoy page that no real user needs"),
    "login_attempt": (40, "Credential attempt against the decoy admin login"),
    "malformed_input": (45, "Input was malformed or exceeded expected limits"),
    "terminal_command": (35, "Command typed into the simulated terminal"),
    "db_query": (50, "Query sent to the decoy database"),
    "canary_access": (90, "A bait file or canary token with a unique ID was triggered"),
    "honeyuser_auth": (95, "Authentication attempt with a planted honey-user account"),
}

PATTERNS: list[tuple[re.Pattern[str], int, str]] = [
    (re.compile(r"\b(wget|curl)\b", re.I), 20, "Download tool used to fetch remote content"),
    (re.compile(r"/etc/(passwd|shadow)", re.I), 25, "Reads system credential files"),
    (re.compile(r"(\bnc\b|\bncat\b|bash\s+-i|/dev/tcp)", re.I), 30, "Reverse-shell pattern"),
    (
        re.compile(r"(union\s+select|or\s+1\s*=\s*1|;\s*drop\s|--\s*$)", re.I),
        30,
        "SQL injection pattern",
    ),
    (re.compile(r"\.\./"), 20, "Path traversal pattern"),
    (
        re.compile(r"\b(sudo|chmod|chown|useradd)\b", re.I),
        10,
        "Privilege or permission change attempt",
    ),
]


def severity_for(score: int) -> str:
    """Map a 0-100 numerical score to a severity tier."""
    if score >= 85:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def normalize(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate and clamp untrusted ingest payloads. Raises ValueError on bad input."""
    if not isinstance(raw, dict):
        raise ValueError("event payload must be a JSON object")
    event_type = raw.get("event_type")
    if event_type not in BASE:
        raise ValueError("unsupported event_type")
    source = str(raw.get("source", "")).strip()[:64]
    if not source:
        raise ValueError("source required")
    details = raw.get("details", {})
    if not isinstance(details, dict):
        details = {"value": str(details)}
    clean_details = {
        str(k)[:40]: str(v)[:500]
        for k, v in list(details.items())[:20]
    }
    canary_raw = raw.get("canary_id")
    canary_id = str(canary_raw).strip()[:40] if canary_raw else None
    asset = str(raw.get("asset", "unknown")).strip()[:80] or "unknown"
    return {
        "event_type": event_type,
        "source": source,
        "asset": asset,
        "details": clean_details,
        "canary_id": canary_id,
    }


def classify(
    event: dict[str, Any],
    recent_count: int = 0,
    intel: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute an explainable score, severity tier, and factor list for *event*."""
    base_score, base_reason = BASE[event["event_type"]]
    factors: list[dict[str, Any]] = [{"label": base_reason, "points": base_score}]
    combined_text = " ".join(event["details"].values())
    for regex, points, label in PATTERNS:
        if regex.search(combined_text):
            factors.append({"label": label, "points": points})
    if recent_count > 0:
        factors.append(
            {
                "label": f"{recent_count} earlier event(s) from this source recently",
                "points": min(recent_count * 5, 25),
            }
        )
    abuse = (intel or {}).get("abuse_score")
    if isinstance(abuse, (int, float)) and abuse >= 50:
        factors.append(
            {
                "label": f"Source has a bad reputation (AbuseIPDB confidence {int(abuse)}%)",
                "points": 20 if abuse >= 80 else 10,
            }
        )
    score = min(sum(item["points"] for item in factors), 100)
    reason = "; ".join(item["label"] for item in factors)
    return {
        "score": score,
        "severity": severity_for(score),
        "reason": reason,
        "factors": factors,
    }
