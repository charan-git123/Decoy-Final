"""Tests for event normalisation, explainable risk scoring, and firewall rule safety."""
from __future__ import annotations

import pytest

from app import detection, response


def ev(event_type: str, **details):
    return detection.normalize(
        {"event_type": event_type, "source": "203.0.113.5", "details": details}
    )


def test_canary_is_critical():
    assert detection.classify(ev("canary_access", file="x"))["severity"] == "Critical"


def test_honeyuser_is_critical():
    assert detection.classify(ev("honeyuser_auth", username="x"))["score"] >= 95


def test_factors_sum_to_score():
    result = detection.classify(ev("terminal_command", command="cat /etc/passwd"))
    assert result["score"] == sum(f["points"] for f in result["factors"]) == 60


def test_repeat_raises_score():
    baseline = detection.classify(ev("login_attempt", username="a"), 0)["score"]
    assert detection.classify(ev("login_attempt", username="a"), 3)["score"] == baseline + 15


def test_bad_reputation_adds_factor():
    result = detection.classify(ev("page_probe", path="/"), 0, {"abuse_score": 90})
    assert result["score"] == 45
    assert "reputation" in result["reason"]


def test_score_capped():
    result = detection.classify(
        ev("db_query", query="union select 1 -- ; /etc/passwd ../"),
        9,
    )
    assert result["score"] == 100


def test_unknown_type_rejected():
    with pytest.raises(ValueError):
        detection.normalize({"event_type": "rm -rf", "source": "x"})


def test_long_input_clamped():
    normalized = detection.normalize(
        {"event_type": "db_query", "source": "a" * 500, "details": {"q": "x" * 9999}}
    )
    assert len(normalized["details"]["q"]) == 500


def test_rule_injection_blocked():
    with pytest.raises(ValueError):
        response.build_rules("1.2.3.4; rm -rf /")
