"""Explainable attacker skill profiling based on timing and technique heuristics."""
from __future__ import annotations

import statistics
from datetime import datetime
from typing import Any

from .detection import PATTERNS

RECON_COMMANDS = frozenset(
    {"whoami", "id", "uname", "ls", "pwd", "hostname", "ps", "ss", "netstat", "ip"}
)
MIN_EVENTS_FOR_PROFILE = 3


def _event_timestamp(event: dict[str, Any]) -> float:
    return datetime.fromisoformat(event["ts"]).timestamp()


def _timing_stats(events: list[dict[str, Any]]) -> tuple[list[float], float, float]:
    timestamps = [_event_timestamp(ev) for ev in events]
    gaps = [later - earlier for earlier, later in zip(timestamps, timestamps[1:])]
    mean_gap = statistics.mean(gaps)
    variation = (statistics.pstdev(gaps) / mean_gap) if mean_gap > 0 else 0.0
    return gaps, statistics.median(gaps), variation


def _matched_techniques(events: list[dict[str, Any]]) -> set[str]:
    texts = [" ".join(ev["details"].values()) for ev in events]
    matched: set[str] = set()
    for text in texts:
        for regex, _, label in PATTERNS:
            if regex.search(text):
                matched.add(label)
    return matched


def _command_stats(events: list[dict[str, Any]], gaps: list[float]) -> tuple[int, float]:
    recon_count = 0
    chars_per_sec: list[float] = []
    for idx, ev in enumerate(events):
        if ev["event_type"] != "terminal_command":
            continue
        cmd = ev["details"].get("command", "")
        parts = cmd.split()
        if parts and parts[0] in RECON_COMMANDS:
            recon_count += 1
        if idx > 0 and gaps[idx - 1] > 0:
            chars_per_sec.append(len(cmd) / gaps[idx - 1])
    median_cps = statistics.median(chars_per_sec) if chars_per_sec else 0.0
    return recon_count, median_cps


def _extract_session_features(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute timing statistics, technique matches, and behavioral counters."""
    gaps, median_gap, variation = _timing_stats(events)
    recon_count, median_cps = _command_stats(events, gaps)
    return {
        "count": len(events),
        "median_gap": median_gap,
        "variation": variation,
        "techniques": _matched_techniques(events),
        "assets": {ev["asset"] for ev in events},
        "logins": sum(ev["event_type"] in ("login_attempt", "honeyuser_auth") for ev in events),
        "recon_count": recon_count,
        "reached_high_value": any(
            ev["event_type"] in ("canary_access", "honeyuser_auth") for ev in events
        ),
        "median_cps": median_cps,
    }


def _score_bot(feat: dict[str, Any]) -> list[tuple[int, str]]:
    """Evaluate indicators of automated bot activity."""
    evidence: list[tuple[int, str]] = []
    if feat["median_gap"] < 1.0:
        evidence.append(
            (3, f"Median {feat['median_gap']:.1f}s between actions is faster than a human")
        )
    if feat["count"] >= 5 and feat["variation"] < 0.35:
        evidence.append((2, f"Very regular timing (variation {feat['variation']:.2f})"))
    if feat["logins"] >= 4:
        evidence.append((2, f"{feat['logins']} credential attempts looks like password spraying"))
    if feat["median_cps"] > 15:
        evidence.append((1, "Commands arrive faster than anyone types"))
    return evidence


def _score_script_kiddie(feat: dict[str, Any]) -> list[tuple[int, str]]:
    """Evaluate indicators of opportunistic script-kiddie tooling."""
    evidence: list[tuple[int, str]] = []
    techniques: set[str] = feat["techniques"]
    if 1 <= len(techniques) <= 3:
        tech_list = ", ".join(sorted(techniques))
        evidence.append(
            (2, f"Uses {len(techniques)} well-known attack pattern(s): {tech_list}")
        )
    if any("Download tool" in t or "Reverse-shell" in t for t in techniques):
        evidence.append((1, "Fetches or runs a public tool"))
    if 1.0 <= feat["median_gap"] < 6.0 and feat["variation"] < 0.8:
        evidence.append((1, "Moderate, fairly steady pace"))
    return evidence


def _score_human_operator(feat: dict[str, Any]) -> list[tuple[int, str]]:
    """Evaluate indicators of a deliberate, human-paced operator."""
    evidence: list[tuple[int, str]] = []
    if 1.5 <= feat["median_gap"] <= 180.0 and feat["variation"] >= 0.5:
        evidence.append(
            (
                3,
                f"Human-paced and irregular timing "
                f"(median {feat['median_gap']:.1f}s, variation {feat['variation']:.2f})",
            )
        )
    if len(feat["techniques"]) >= 3:
        evidence.append((2, f"Combines {len(feat['techniques'])} different techniques"))
    if len(feat["assets"]) >= 3:
        evidence.append((1, f"Explored {len(feat['assets'])} different decoy assets"))
    if feat["recon_count"] >= 2:
        evidence.append((1, "Runs reconnaissance commands before acting"))
    if feat["reached_high_value"] and len(feat["assets"]) >= 3:
        evidence.append((1, "Moved on to credentials or bait data after exploring"))
    return evidence


def profile(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Classify an attacker session into Automated Bot, Script Kiddie, or Targeted Operator."""
    count = len(events)
    if count < MIN_EVENTS_FOR_PROFILE:
        return {
            "label": "Insufficient data",
            "confidence": 0,
            "evidence": ["Fewer than 3 events from this source"],
            "events": count,
        }

    features = _extract_session_features(events)
    buckets = {
        "Automated Bot": _score_bot(features),
        "Script Kiddie": _score_script_kiddie(features),
        "Targeted Human Operator": _score_human_operator(features),
    }
    points = {label: sum(weight for weight, _ in items) for label, items in buckets.items()}
    best_label = max(points, key=lambda key: points[key])
    total_points = sum(points.values()) or 1

    return {
        "label": best_label if points[best_label] else "Unclassified",
        "confidence": round(points[best_label] / total_points, 2),
        "evidence": [reason for _, reason in buckets[best_label]],
        "events": count,
        "scores": points,
    }
