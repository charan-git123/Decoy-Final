"""Read-only SQL aggregations feeding the dashboard visualisations."""
from __future__ import annotations

import json
from typing import Any

from . import db
from .profiling import profile as _profile


def score_wave(limit: int = 120) -> list[dict[str, Any]]:
    """Return the most recent events in chronological order for the attack wavelength chart."""
    rows = db.q(
        "SELECT ts, score, severity, source FROM events ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    rows.reverse()
    return [
        {
            "ts": row["ts"],
            "score": row["score"],
            "severity": row["severity"],
            "source": row["source"],
        }
        for row in rows
    ]


def timeseries(minutes: int = 30) -> list[dict[str, Any]]:
    """Return per-minute event counts and average/maximum scores for recent buckets."""
    rows = db.q(
        """SELECT substr(ts, 1, 16) AS bucket,
                  COUNT(*) AS n,
                  AVG(score) AS avg_score,
                  MAX(score) AS max_score
           FROM events
           GROUP BY bucket
           ORDER BY bucket DESC
           LIMIT ?""",
        (minutes,),
    )
    rows.reverse()
    return [
        {
            "minute": row["bucket"][11:16],
            "events": row["n"],
            "avg_score": round(row["avg_score"] or 0, 1),
            "max_score": row["max_score"],
        }
        for row in rows
    ]


def profile_distribution() -> dict[str, int]:
    """Bucket every observed source using the shared attacker profiler in a single query."""
    rows = db.q("SELECT ts, source, asset, event_type, details FROM events ORDER BY id")
    by_source: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        row["details"] = json.loads(row["details"])
        by_source.setdefault(row["source"], []).append(row)

    counts = {
        "Automated Bot": 0,
        "Script Kiddie": 0,
        "Targeted Human Operator": 0,
        "Unclassified": 0,
        "Insufficient data": 0,
    }
    for source_events in by_source.values():
        label = _profile(source_events)["label"]
        counts[label] = counts.get(label, 0) + 1
    return counts


def severity_funnel() -> dict[str, int]:
    """Count distinct attacker sources by the highest severity tier each source reached."""
    rows = db.q(
        """SELECT source,
                  MAX(CASE severity
                      WHEN 'Critical' THEN 4
                      WHEN 'High' THEN 3
                      WHEN 'Medium' THEN 2
                      ELSE 1
                  END) AS tier
           FROM events
           GROUP BY source"""
    )
    tier_names = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
    counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for row in rows:
        counts[tier_names[row["tier"]]] += 1
    return counts


def summary() -> dict[str, Any]:
    """Assemble all dashboard visualisation payloads."""
    return {
        "wave": score_wave(),
        "timeseries": timeseries(),
        "profiles": profile_distribution(),
        "funnel": severity_funnel(),
    }
