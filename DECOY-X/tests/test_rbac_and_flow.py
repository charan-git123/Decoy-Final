"""End-to-end RBAC, CSRF, canary token, honey-user, and review workflow tests."""
from __future__ import annotations

import io
import json
import xml.dom.minidom
import zipfile

from conftest import H

BODY = {"event_type": "canary_access", "source": "203.0.113.9", "details": {"file": "a"}}


def test_anonymous_blocked(app):
    client = app.test_client()
    assert client.get("/api/events").status_code == 401
    assert client.get("/", follow_redirects=False).status_code == 302
    assert client.post("/api/login", json={"username": "admin", "password": "x"}).status_code == 403


def test_login_lockout(app):
    client = app.test_client()
    for _ in range(5):
        resp = client.post("/api/login", json={"username": "admin", "password": "bad"}, headers=H)
        assert resp.status_code == 401
    resp = client.post(
        "/api/login",
        json={"username": "admin", "password": "adminpass1"},
        headers=H,
    )
    assert resp.status_code == 429


def test_analyst_read_only(analyst):
    assert analyst.get("/api/events").status_code == 200
    resp = analyst.post("/api/tokens", json={"kind": "web", "label": "x"}, headers=H)
    assert resp.status_code == 403
    assert analyst.post("/api/decoys/rebuild", headers=H).status_code == 403
    assert (
        analyst.post(
            "/api/recommendations/1/review",
            json={"decision": "approve"},
            headers=H,
        ).status_code
        == 403
    )
    assert analyst.get("/api/users").status_code == 403


def test_admin_needs_csrf_header(admin):
    assert admin.post("/api/tokens", json={"kind": "web", "label": "x"}).status_code == 403


def test_ingest_review_and_audit(app, admin):
    client = app.test_client()
    assert client.post("/api/ingest", json=BODY).status_code == 401
    assert client.post("/api/ingest", json=BODY, headers={"X-Ingest-Key": "k"}).status_code == 201
    rec = admin.get("/api/recommendations").get_json()[0]
    assert rec["status"] == "pending"
    assert "203.0.113.9" in rec["ufw"]
    approved = admin.post(
        f"/api/recommendations/{rec['id']}/review",
        json={"decision": "approve"},
        headers=H,
    ).get_json()
    assert approved["status"] == "approved"
    assert (
        admin.post(
            f"/api/recommendations/{rec['id']}/review",
            json={"decision": "approve"},
            headers=H,
        ).status_code
        == 404
    )
    assert any(d["status"] == "active" for d in admin.get("/api/decoys").get_json())
    ev = admin.get("/api/events").get_json()[0]
    detail = admin.get(f"/api/events/{ev['id']}").get_json()
    assert "profile" in detail
    assert detail["history"]


def test_honey_user_and_ad_ingest(app, admin):
    resp = admin.post("/api/honeyusers", json={"username": "Svc-Admin"}, headers=H)
    assert resp.status_code == 201
    client = app.test_client()
    ingest_headers = {"X-Ingest-Key": "k"}
    res = client.post(
        "/api/ingest",
        json={
            "event_type": "login_attempt",
            "source": "203.0.113.4",
            "details": {"username": "SVC-ADMIN"},
        },
        headers=ingest_headers,
    ).get_json()
    assert res["event_type"] == "honeyuser_auth"
    assert res["severity"] == "Critical"
    assert (
        client.post(
            "/api/ingest/ad",
            json={"event_id": 4625, "target_user": "CORP\\svc-admin", "source_ip": "10.0.0.9"},
            headers=ingest_headers,
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/ingest/ad",
            json={"event_id": 4625, "target_user": "CORP\\bob", "source_ip": "10.0.0.9"},
            headers=ingest_headers,
        ).status_code
        == 204
    )


def test_canary_tokens_end_to_end(app, admin):
    for kind in ("web", "apikey", "docx", "pdf"):
        resp = admin.post("/api/tokens", json={"kind": kind, "label": f"Test {kind}"}, headers=H)
        assert resp.status_code == 201
    toks = {t["kind"]: t for t in admin.get("/api/tokens").get_json()}
    pub = app.test_client()
    beacon_resp = pub.get(
        f"/c/{toks['web']['token']}.gif",
        headers={"User-Agent": "TestUA/1.0"},
        environ_base={"REMOTE_ADDR": "198.51.100.77"},
    )
    assert beacon_resp.mimetype == "image/gif"
    assert pub.get("/c/nonexistent").mimetype == "image/gif"
    ev = admin.get("/api/events").get_json()
    assert len(ev) == 1
    assert ev[0]["source"] == "198.51.100.77"
    assert ev[0]["details"]["user_agent"] == "TestUA/1.0"

    client = app.test_client()
    out = client.post(
        "/api/ingest",
        json={
            "event_type": "page_probe",
            "source": "203.0.113.8",
            "details": {"api_key": "dxk_live_" + toks["apikey"]["token"]},
        },
        headers={"X-Ingest-Key": "k"},
    ).get_json()
    assert out["event_type"] == "canary_access"
    assert toks["apikey"]["token"] not in json.dumps(out["details"])

    docx = admin.get(f"/api/tokens/{toks['docx']['id']}/download")
    pdf = admin.get(f"/api/tokens/{toks['pdf']['id']}/download")
    archive = zipfile.ZipFile(io.BytesIO(docx.data))
    assert toks["docx"]["token"] in archive.read("word/_rels/document.xml.rels").decode()
    for member in archive.namelist():
        xml.dom.minidom.parseString(archive.read(member))
    assert pdf.data.startswith(b"%PDF")
    assert toks["pdf"]["token"].encode() in pdf.data
    assert b"startxref" in pdf.data


def test_simulate_scenarios_validate(admin):
    assert admin.post("/api/simulate", json={"scenario": "nope"}, headers=H).status_code == 400
