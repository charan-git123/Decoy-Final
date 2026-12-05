"""Chart-feeding aggregation: shape and access control, not exact numbers."""
from app import metrics


def _ingest(c, source, event_type="login_attempt", details=None):
    H = {"X-Requested-With": "decoyx", "X-Ingest-Key": "k"}
    payload = {
        "event_type": event_type,
        "source": source,
        "asset": "Fake Portal",
        "details": details or {"username": "root"},
    }
    return c.post("/api/ingest", json=payload, headers=H)


def test_metrics_requires_login(app):
    c = app.test_client()
    assert c.get("/api/metrics").status_code == 401


def test_metrics_shape_with_no_data(analyst):
    r = analyst.get("/api/metrics")
    assert r.status_code == 200
    j = r.get_json()
    assert set(j) == {"wave", "timeseries", "profiles", "funnel"}
    assert j["wave"] == [] and j["timeseries"] == []
    assert set(j["funnel"]) == {"Low", "Medium", "High", "Critical"}
    assert all(v == 0 for v in j["funnel"].values())


def test_metrics_after_events(app, analyst):
    c = app.test_client()
    for i in range(4):
        assert _ingest(c, "203.0.113.9", details={"username": f"user{i}"}).status_code == 201
    r = analyst.get("/api/metrics")
    j = r.get_json()
    assert len(j["wave"]) == 4
    assert all("score" in w and "ts" in w for w in j["wave"])
    assert sum(j["funnel"].values()) == 1  # one distinct source
    assert sum(j["profiles"].values()) >= 1


def test_score_wave_is_chronological(app):
    c = app.test_client()
    for i in range(3):
        _ingest(c, "203.0.113.10", details={"username": f"u{i}"})
    wave = metrics.score_wave()
    assert [w["ts"] for w in wave] == sorted(w["ts"] for w in wave)
