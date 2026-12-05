"""Role-based access control, session auth, CSRF protection, and ingest verification."""
from __future__ import annotations

import hmac
import logging
import re
import secrets
from functools import wraps
from typing import Any, Callable, Mapping

from flask import Blueprint, current_app, jsonify, redirect, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from . import db
from .util import client_ip, hits, now, record

logger = logging.getLogger(__name__)

bp = Blueprint("auth", __name__)

RANK: dict[str, int] = {"analyst": 1, "admin": 2}
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")
CSRF_HEADER = "X-Requested-With"
CSRF_VALUE = "decoyx"
MAX_LOGIN_FAILURES = 5
LOCKOUT_WINDOW_SEC = 300

_DUMMY_HASH = generate_password_hash("not-a-real-password")


def has_valid_csrf() -> bool:
    """Verify the custom CSRF header on state-changing console requests."""
    return request.headers.get(CSRF_HEADER) == CSRF_VALUE


def verify_ingest_key() -> bool:
    """Constant-time verification of the decoy/SIEM ingest shared key."""
    expected = str(current_app.config.get("INGEST_KEY", ""))
    provided = request.headers.get("X-Ingest-Key", "")
    return bool(expected) and hmac.compare_digest(provided, expected)


def create_user(username: str, password: str, role: str) -> None:
    """Validate credentials and create a console user account."""
    clean_user = username.strip()
    if role not in RANK:
        raise ValueError("role must be analyst or admin")
    if not USERNAME_RE.fullmatch(clean_user):
        raise ValueError("username must be 3-64 characters of letters, digits, '.', '_', or '-'")
    if len(password) < 8 or len(password) > 256:
        raise ValueError("password must be between 8 and 256 characters")
    db.x(
        "INSERT INTO users(username, pw_hash, role, created_ts) VALUES(?, ?, ?, ?)",
        (clean_user, generate_password_hash(password), role, now()),
    )


def bootstrap_admin(cfg: Mapping[str, Any]) -> None:
    """Ensure at least one admin account exists on initial startup."""
    if db.q("SELECT 1 FROM users LIMIT 1"):
        return
    configured_pw = cfg.get("ADMIN_PASSWORD")
    password = configured_pw or secrets.token_urlsafe(14)
    create_user("admin", password, "admin")
    if not configured_pw and not cfg.get("TESTING"):
        logger.warning(
            "First run: bootstrapped admin user 'admin' with generated password '%s'. "
            "Set ADMIN_PASSWORD in your environment for production.",
            password,
        )


def actor() -> str:
    """Return the authenticated username for audit logs."""
    return str(session.get("user", "system"))


def require(role: str = "analyst", page: bool = False) -> Callable[..., Any]:
    """Enforce session authentication, RBAC rank, and CSRF header on mutating methods."""
    if role not in RANK:
        raise ValueError(f"unknown role: {role!r}")

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            current_rank = RANK.get(str(session.get("role", "")), 0)
            if not current_rank:
                return redirect("/login") if page else (jsonify(error="login required"), 401)
            if current_rank < RANK[role]:
                return jsonify(error=f"forbidden: requires {role}"), 403
            if request.method not in ("GET", "HEAD", "OPTIONS") and not has_valid_csrf():
                return jsonify(error="missing CSRF header"), 403
            return func(*args, **kwargs)

        return wrapper

    return decorator


def _is_login_locked(ip_key: str, user_key: str) -> bool:
    if hits(ip_key, LOCKOUT_WINDOW_SEC) >= MAX_LOGIN_FAILURES:
        return True
    return bool(user_key and hits(user_key, LOCKOUT_WINDOW_SEC) >= MAX_LOGIN_FAILURES * 2)


def _record_login_failure(ip: str, ip_key: str, user_key: str) -> None:
    record(ip_key)
    if user_key:
        record(user_key)
    db.audit("auth", "login_failed", f"from {ip}")


@bp.post("/api/login")
def login() -> Any:
    """Authenticate a console user with rate limiting and timing-safe password checks."""
    if not has_valid_csrf():
        return jsonify(error="missing CSRF header"), 403
    ip = client_ip()
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip()[:64]
    password = str(payload.get("password", ""))[:256]

    ip_key = f"login:{ip}"
    user_key = f"login_user:{username.lower()}" if username else ""
    if _is_login_locked(ip_key, user_key):
        return jsonify(error="too many failed attempts, try again in a few minutes"), 429

    rows = db.q("SELECT * FROM users WHERE username=?", (username,))
    stored_hash = rows[0]["pw_hash"] if rows else _DUMMY_HASH
    if not (check_password_hash(stored_hash, password) and rows):
        _record_login_failure(ip, ip_key, user_key)
        return jsonify(error="invalid username or password"), 401

    session.clear()
    session.permanent = True
    session["user"] = rows[0]["username"]
    session["role"] = rows[0]["role"]
    db.audit("auth", "login", f"from {ip}", rows[0]["username"])
    return jsonify(user=rows[0]["username"], role=rows[0]["role"])


@bp.post("/api/logout")
def logout() -> Any:
    """Clear the active session with CSRF protection and audit logging."""
    if not has_valid_csrf():
        return jsonify(error="missing CSRF header"), 403
    user = session.get("user")
    session.clear()
    if user:
        db.audit("auth", "logout", f"from {client_ip()}", str(user))
    return jsonify(ok=True)


@bp.get("/api/me")
@require("analyst")
def me() -> Any:
    """Return the signed-in user's identity and role."""
    return jsonify(user=session["user"], role=session["role"])
