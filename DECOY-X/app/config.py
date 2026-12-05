"""Application configuration loaded from environment variables."""
from __future__ import annotations

import logging
import os
import secrets
from datetime import timedelta
from pathlib import Path

logger = logging.getLogger(__name__)


def _env(name: str, default: str | None = None) -> str | None:
    """Return an environment variable value or a default."""
    return os.environ.get(name, default)


def _env_int(name: str, default: int) -> int:
    """Parse an integer environment variable with a safe fallback."""
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        logger.warning("Invalid integer for %s=%r; using default %d", name, raw, default)
        return default


def _env_secret(name: str, length: int = 32) -> tuple[str, bool]:
    """Return a secret from the environment or generate an ephemeral random value."""
    val = os.environ.get(name, "").strip()
    if val:
        return val, False
    return secrets.token_urlsafe(length), True


_INGEST_KEY, _INGEST_GENERATED = _env_secret("INGEST_KEY", 32)
_SECRET_KEY, _SECRET_GENERATED = _env_secret("SECRET_KEY", 32)


class Config:
    """Default configuration for the DECOY-X monitor application."""

    DB_PATH: str = _env(
        "DB_PATH",
        str(Path(__file__).resolve().parent.parent / "data" / "decoyx.db"),
    ) or str(Path(__file__).resolve().parent.parent / "data" / "decoyx.db")
    INGEST_KEY: str = _INGEST_KEY
    SECRET_KEY: str = _SECRET_KEY
    INGEST_KEY_GENERATED: bool = _INGEST_GENERATED
    SECRET_KEY_GENERATED: bool = _SECRET_GENERATED

    ADMIN_PASSWORD: str | None = _env("ADMIN_PASSWORD")
    PUBLIC_BASE_URL: str = (
        _env("PUBLIC_BASE_URL", "http://127.0.0.1:5000") or "http://127.0.0.1:5000"
    )
    TRUST_PROXY: bool = _env("TRUST_PROXY") == "1"
    SOCKETIO_CORS_ORIGINS: str = _env("SOCKETIO_CORS_ORIGINS", "") or ""

    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Lax"
    SESSION_COOKIE_SECURE: bool = _env("SESSION_COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME: timedelta = timedelta(
        hours=_env_int("SESSION_LIFETIME_HOURS", 8)
    )

    REPEAT_WINDOW_MIN: int = _env_int("REPEAT_WINDOW_MIN", 10)
    RECOMMEND_THRESHOLD: int = _env_int("RECOMMEND_THRESHOLD", 65)
    ALERT_MIN_SCORE: int = _env_int("ALERT_MIN_SCORE", 65)

    SYSLOG_HOST: str | None = _env("SYSLOG_HOST")
    SYSLOG_PORT: int = _env_int("SYSLOG_PORT", 514)
    WEBHOOK_URL: str | None = _env("WEBHOOK_URL")
    WEBHOOK_SECRET: str = _env("WEBHOOK_SECRET", "") or ""
    SLACK_WEBHOOK_URL: str | None = _env("SLACK_WEBHOOK_URL")
    SLACK_SIGNING_SECRET: str = _env("SLACK_SIGNING_SECRET", "") or ""
    SLACK_ALLOWED_USERS: str = _env("SLACK_ALLOWED_USERS", "") or ""
    TEAMS_WEBHOOK_URL: str | None = _env("TEAMS_WEBHOOK_URL")

    ABUSEIPDB_KEY: str | None = _env("ABUSEIPDB_KEY")
    VT_KEY: str | None = _env("VT_KEY")
    SHODAN_KEY: str | None = _env("SHODAN_KEY")

    ANTHROPIC_API_KEY: str | None = _env("ANTHROPIC_API_KEY")
    ADAPTIVE_MODEL: str = _env("ADAPTIVE_MODEL", "claude-haiku-5-5") or "claude-haiku-5-5"

    LIFECYCLE_BACKEND: str = _env("LIFECYCLE_BACKEND", "noop") or "noop"
    DECOY_NAME: str = _env("DECOY_NAME", "decoyx-decoy") or "decoyx-decoy"
    DECOY_IMAGE: str = _env("DECOY_IMAGE", "decoyx-decoy") or "decoyx-decoy"
    DECOY_NETWORKS: str = (
        _env("DECOY_NETWORKS", "decoyx_exposed,decoyx_deception_net")
        or "decoyx_exposed,decoyx_deception_net"
    )
    DECOY_ENV_FILE: str = _env("DECOY_ENV_FILE", ".env") or ".env"
    DECOY_PUBLISH: str = _env("DECOY_PUBLISH", "8080:8080") or "8080:8080"
    DECOY_IP_POOL: str = _env("DECOY_IP_POOL", "") or ""
    IDLE_BURN_MIN: int = _env_int("IDLE_BURN_MIN", 15)
    AUTO_BURN_ON_APPROVE: bool = _env("AUTO_BURN_ON_APPROVE", "1") == "1"
