"""Shared pytest fixtures for DECOY-X."""
from __future__ import annotations

import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "decoys"))

from app import auth, create_app  # noqa: E402

H = {"X-Requested-With": "decoyx"}


@pytest.fixture
def app(tmp_path):
    from app import adaptive, util

    util._hits.clear()
    adaptive._cache.clear()
    application = create_app(
        {
            "DB_PATH": str(tmp_path / "t.db"),
            "INGEST_KEY": "k",
            "ADMIN_PASSWORD": "adminpass1",
            "TESTING": True,
            "PUBLIC_BASE_URL": "https://decoy.example.test",
            "SLACK_SIGNING_SECRET": "sss",
            "SLACK_ALLOWED_USERS": "U1",
        }
    )
    auth.create_user("ana", "analystpw1", "analyst")
    return application


def _login(app, username: str, password: str):
    client = app.test_client()
    resp = client.post(
        "/api/login",
        json={"username": username, "password": password},
        headers=H,
    )
    assert resp.status_code == 200
    return client


@pytest.fixture
def admin(app):
    return _login(app, "admin", "adminpass1")


@pytest.fixture
def analyst(app):
    return _login(app, "ana", "analystpw1")
