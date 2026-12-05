"""Administrative endpoints: canary tokens, honey users, fleet lifecycle, ChatOps, users."""
from __future__ import annotations

import json
import logging
import re
import sqlite3
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request

from . import adaptive, auth, canary_tokens as ct, db, integrations, lifecycle, response
from .auth import actor, require, verify_ingest_key
from .routes import process
from .util import client_ip, hits, now, record

logger = logging.getLogger(__name__)

bp = Blueprint("admin", __name__)

HONEY_USER_RE = re.compile(r"^[a-z0-9._-]{3,40}$")


def _slack_reply(text: str) -> Any:
    return jsonify({"response_type": "ephemeral", "text": text})


@bp.get("/api/tokens")
@require("analyst")
def tokens() -> Any:
    """List deployed canary tokens along with hit counts and computed trigger values."""
    rows = db.q(
        """SELECT t.*,
                  (SELECT COUNT(*) FROM events e WHERE e.canary_id = t.token) AS hits,
                  (SELECT MAX(ts) FROM events e WHERE e.canary_id = t.token) AS last_hit
           FROM canary_tokens t
           ORDER BY id DESC"""
    )
    base_url = current_app.config["PUBLIC_BASE_URL"]
    for row in rows:
        if row["kind"] == "apikey":
            row["value"] = ct.api_key(row["token"])
        else:
            row["value"] = ct.url_for(base_url, row["token"])
    return jsonify(rows)


@bp.post("/api/tokens")
@require("admin")
def token_create() -> Any:
    """Create a new canary token (web beacon, fake API key, Word doc, or PDF)."""
    payload = request.get_json(silent=True) or {}
    kind = payload.get("kind")
    label = str(payload.get("label", "")).strip()[:80]
    if kind not in ct.KINDS or not label:
        allowed = ", ".join(ct.KINDS)
        return jsonify(error=f"kind must be one of {allowed} and label is required"), 400
    token_value = ct.new_token()
    token_id = db.x(
        "INSERT INTO canary_tokens(token, kind, label, created_by, created_ts) "
        "VALUES(?, ?, ?, ?, ?)",
        (token_value, kind, label, actor(), now()),
    )
    db.audit(f"token:{token_id}", "created", f"{kind}: {label}", actor())
    return jsonify(id=token_id, token=token_value, kind=kind), 201


@bp.delete("/api/tokens/<int:tid>")
@require("admin")
def token_delete(tid: int) -> Any:
    """Delete a canary token by ID."""
    db.x("DELETE FROM canary_tokens WHERE id=?", (tid,))
    db.audit(f"token:{tid}", "deleted", "", actor())
    return jsonify(ok=True)


@bp.get("/api/tokens/<int:tid>/download")
@require("admin")
def token_download(tid: int) -> Any:
    """Download a canary document (.docx / .pdf) or plain-text token payload."""
    rows = db.q("SELECT * FROM canary_tokens WHERE id=?", (tid,))
    if not rows:
        return jsonify(error="not found"), 404
    token_row = rows[0]
    base_url = current_app.config["PUBLIC_BASE_URL"]
    safe_stem = re.sub(r"[^A-Za-z0-9_-]", "_", token_row["label"]).strip("_")[:40] or "canary"

    if token_row["kind"] == "docx":
        data = ct.build_docx(ct.url_for(base_url, token_row["token"], ".gif"), token_row["label"])
        return Response(
            data,
            mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": f'attachment; filename="{safe_stem}.docx"'},
        )
    if token_row["kind"] == "pdf":
        data = ct.build_pdf(ct.url_for(base_url, token_row["token"]), token_row["label"])
        return Response(
            data,
            mimetype="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{safe_stem}.pdf"'},
        )
    text_value = (
        ct.api_key(token_row["token"])
        if token_row["kind"] == "apikey"
        else ct.url_for(base_url, token_row["token"])
    )
    return Response(text_value, mimetype="text/plain")


@bp.get("/c/<path:token>")
def beacon(token: str) -> Response:
    """Public canary callback returning a constant 1x1 GIF to prevent token enumeration."""
    clean_token = token.removesuffix(".gif")[:40]
    ip = client_ip()
    row = db.q("SELECT kind, label FROM canary_tokens WHERE token=?", (clean_token,))
    if row and hits(f"beacon:{ip}", 60) < 30:
        record(f"beacon:{ip}")
        process(
            {
                "event_type": "canary_access",
                "source": ip,
                "asset": f"Canary {row[0]['kind']}: {row[0]['label']}"[:80],
                "canary_id": clean_token,
                "details": {
                    "user_agent": request.headers.get("User-Agent", ""),
                    "referer": request.headers.get("Referer", ""),
                    "token_kind": row[0]["kind"],
                    "origin": "outside-the-network beacon",
                },
            }
        )
    return Response(ct.GIF, mimetype="image/gif", headers={"Cache-Control": "no-store"})


@bp.get("/api/honeyusers")
@require("analyst")
def honey_list() -> Any:
    """List configured honey-user accounts."""
    return jsonify(db.q("SELECT * FROM honey_users ORDER BY id DESC"))


@bp.post("/api/honeyusers")
@require("admin")
def honey_add() -> Any:
    """Register a honey-user account name that triggers critical alerts on auth attempts."""
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip().lower()
    if not HONEY_USER_RE.fullmatch(username):
        return jsonify(error="username: 3-40 chars of a-z 0-9 . _ -"), 400
    note = str(payload.get("note", "")).strip()[:120]
    db.x(
        "INSERT OR IGNORE INTO honey_users(username, note, created_ts) VALUES(?, ?, ?)",
        (username, note, now()),
    )
    db.audit("honeyuser", "added", username, actor())
    return jsonify(ok=True), 201


@bp.delete("/api/honeyusers/<int:hid>")
@require("admin")
def honey_del(hid: int) -> Any:
    """Remove a honey-user account."""
    db.x("DELETE FROM honey_users WHERE id=?", (hid,))
    db.audit("honeyuser", "removed", str(hid), actor())
    return jsonify(ok=True)


@bp.post("/api/ingest/ad")
def ingest_ad() -> Any:
    """Ingest Active Directory authentication events (4625, 4624, 4768, 4769, 4776)."""
    if not verify_ingest_key():
        return jsonify(error="unauthorized"), 401
    payload = request.get_json(silent=True) or {}
    raw_target = str(payload.get("target_user", "")).strip().lower()
    parts = re.split(r"[\\@]", raw_target)
    username = parts[1] if "\\" in raw_target and len(parts) > 1 else parts[0]
    if not username or not db.q("SELECT 1 FROM honey_users WHERE username=?", (username,)):
        return "", 204
    ev = process(
        {
            "event_type": "honeyuser_auth",
            "source": str(payload.get("source_ip", "unknown")),
            "asset": "Active Directory honey account",
            "details": {
                "event_id": payload.get("event_id", ""),
                "target_user": username,
                "host": payload.get("host", ""),
            },
        }
    )
    return jsonify(ev), 201


@bp.get("/api/decoys")
@require("analyst")
def decoys() -> Any:
    """Return recent decoy instances and burn history."""
    return jsonify(db.q("SELECT * FROM decoys ORDER BY id DESC LIMIT 20"))


@bp.post("/api/decoys/rebuild")
@require("admin")
def rebuild() -> Any:
    """Trigger a manual burn-and-rebuild of the decoy container."""
    try:
        decoy_id = lifecycle.burn_and_rebuild(current_app.config, "manual rebuild", actor())
    except RuntimeError as exc:
        return jsonify(error=str(exc)), 502
    return jsonify(id=decoy_id, backend=current_app.config["LIFECYCLE_BACKEND"]), 201


@bp.get("/api/integrations")
@require("analyst")
def integ() -> Any:
    """Return enabled/disabled status of external integrations."""
    return jsonify(integrations.status(current_app.config))


def _dispatch_slack_action(cfg: dict[str, Any], action_val: dict[str, Any], who: str) -> Any:
    action_name = action_val["a"]
    if action_name in ("approve_block", "reject"):
        rid = int(action_val["rid"])
        decision = "approve" if action_name == "approve_block" else "reject"
        status = response.review(rid, decision, who)
        if status == "approved":
            lifecycle.on_block_approved(cfg, rid, who)
        return _slack_reply(
            f"Recommendation {rid} {status}. No firewall was changed; apply the rule yourself."
        )
    if action_name == "isolate":
        lifecycle.burn_and_rebuild(cfg, "requested from Slack", who)
        return _slack_reply("Decoy burned and rebuilt.")
    return _slack_reply("Unknown action.")


@bp.post("/integrations/slack/actions")
def slack_actions() -> Any:
    """Handle HMAC-verified interactive button callbacks from Slack."""
    cfg = current_app.config
    secret = cfg["SLACK_SIGNING_SECRET"]
    if not integrations.verify_slack(request.headers, request.get_data(), secret):
        return "", 401
    try:
        payload = json.loads(request.form.get("payload", "{}"))
    except json.JSONDecodeError:
        return jsonify(error="invalid Slack payload"), 400
    if not isinstance(payload, dict):
        return jsonify(error="invalid Slack payload"), 400

    user = str((payload.get("user") or {}).get("id", ""))
    allowed_users = {u.strip() for u in cfg["SLACK_ALLOWED_USERS"].split(",") if u.strip()}
    if user not in allowed_users:
        db.audit("slack", "denied", user)
        return _slack_reply("You are not authorised to act on DECOY-X alerts.")

    handled_errors = (
        LookupError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        json.JSONDecodeError,
        RuntimeError,
    )
    try:
        action_val = json.loads((payload.get("actions") or [])[0]["value"])
        return _dispatch_slack_action(cfg, action_val, f"slack:{user}")
    except handled_errors as exc:
        logger.warning("Slack action failed for user %s: %s", user, exc)
        return _slack_reply(f"Could not do that: {exc}")


@bp.post("/api/adaptive")
def adaptive_api() -> Any:
    """Generate simulated shell output for unknown commands via the monitor's LLM client."""
    if not verify_ingest_key():
        return jsonify(error="unauthorized"), 401
    payload = request.get_json(silent=True) or {}
    profile = payload.get("profile")
    if not isinstance(profile, dict):
        profile = {}
    output = adaptive.generate(current_app.config, str(payload.get("command", "")), profile)
    return jsonify(output=output)


@bp.get("/api/users")
@require("admin")
def users() -> Any:
    """List console users without exposing password hashes."""
    return jsonify(db.q("SELECT id, username, role, created_ts FROM users ORDER BY id"))


@bp.post("/api/users")
@require("admin")
def user_add() -> Any:
    """Create a new analyst or admin account."""
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip()
    role = str(payload.get("role", "analyst"))
    try:
        auth.create_user(username, str(payload.get("password", "")), role)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except sqlite3.IntegrityError:
        return jsonify(error="username already exists"), 409
    db.audit("user", "created", f"{username} as {role}", actor())
    return jsonify(ok=True), 201
