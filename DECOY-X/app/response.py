"""Human-in-the-loop firewall block recommendations."""
from __future__ import annotations

import ipaddress

from flask import current_app, has_app_context

from . import db
from .config import Config
from .util import now


def build_rules(source: str) -> dict[str, str]:
    """Validate *source* as an IP address and generate ufw/iptables block commands."""
    ip = ipaddress.ip_address(source)
    return {
        "ufw": f"sudo ufw deny from {ip} to any",
        "iptables": f"sudo iptables -I INPUT -s {ip} -j DROP",
    }


def _threshold() -> int:
    if has_app_context():
        return int(current_app.config.get("RECOMMEND_THRESHOLD", Config.RECOMMEND_THRESHOLD))
    return Config.RECOMMEND_THRESHOLD


def maybe_recommend(source: str, event_id: int, score: int) -> int | None:
    """Create a pending block recommendation if *score* meets the threshold."""
    threshold = _threshold()
    if score < threshold:
        return None
    try:
        rules = build_rules(source)
    except ValueError:
        return None
    existing = db.q(
        "SELECT id FROM recommendations WHERE source=? AND status IN ('pending', 'approved')",
        (source,),
    )
    if existing:
        return None
    reason = f"Risk score {score} reached the {threshold} threshold"
    rid = db.x(
        "INSERT INTO recommendations(ts, source, score, reason, ufw, iptables, event_id) "
        "VALUES(?, ?, ?, ?, ?, ?, ?)",
        (now(), source, score, reason, rules["ufw"], rules["iptables"], event_id),
    )
    db.audit(f"rec:{rid}", "recommended", source)
    return rid


def review(rid: int, decision: str, actor: str = "system") -> str:
    """Approve or reject a pending recommendation and write an audit entry."""
    if decision not in ("approve", "reject"):
        raise ValueError("decision must be approve or reject")
    rows = db.q("SELECT status FROM recommendations WHERE id=?", (rid,))
    if not rows or rows[0]["status"] != "pending":
        raise LookupError("recommendation not found or already reviewed")
    status = "approved" if decision == "approve" else "rejected"
    db.x(
        "UPDATE recommendations SET status=?, reviewed_ts=? WHERE id=?",
        (status, now(), rid),
    )
    db.audit(f"rec:{rid}", status, "reviewed by administrator", actor)
    return status
