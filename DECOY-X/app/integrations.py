"""SIEM (CEF over UDP syslog, HMAC-signed JSON webhooks) and ChatOps (Slack, Teams)."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import socket
import threading
import time
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from .util import validate_http_url

logger = logging.getLogger(__name__)

SEV_CEF: dict[str, int] = {"Low": 3, "Medium": 5, "High": 8, "Critical": 10}
SEV_SYSLOG: dict[str, int] = {"Low": 6, "Medium": 5, "High": 4, "Critical": 2}


def _escape_cef_header(value: Any) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _escape_cef_ext(value: Any) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def cef(event: Mapping[str, Any]) -> str:
    """Format an event as an ArcSight Common Event Format (CEF) string."""
    ext = (
        f"src={_escape_cef_ext(event['source'])} "
        f"cs1Label=asset cs1={_escape_cef_ext(event['asset'])} "
        f"cs2Label=riskScore cs2={event['score']} "
        f"cs3Label=canaryId cs3={_escape_cef_ext(event.get('canary_id') or '')} "
        f"rt={_escape_cef_ext(event['ts'])} "
        f"msg={_escape_cef_ext(event['reason'][:400])} "
        f"cs4Label=details cs4={_escape_cef_ext(json.dumps(event['details'])[:500])}"
    )
    event_type = event["event_type"]
    return (
        f"CEF:0|DECOY-X|Deception Platform|2.0|{_escape_cef_header(event_type)}|"
        f"{_escape_cef_header(event_type.replace('_', ' '))}|{SEV_CEF[event['severity']]}|{ext}"
    )


def syslog_line(event: Mapping[str, Any], host: str = "decoyx") -> str:
    """Wrap a CEF payload in an RFC 5424 syslog message (facility local4)."""
    priority = 20 * 8 + SEV_SYSLOG[event["severity"]]
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return f"<{priority}>1 {stamp} {host} decoyx - - - {cef(event)}"


def _post_json(url: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> None:
    safe_url = validate_http_url(url)
    req = urllib.request.Request(
        safe_url,
        json.dumps(body).encode("utf-8"),
        {"Content-Type": "application/json", **(headers or {})},
    )
    with urllib.request.urlopen(req, timeout=4) as resp:  # nosec B310
        resp.read()


def _escape_mrkdwn(text: Any, limit: int = 200) -> str:
    """Escape Slack mrkdwn special characters so attacker text cannot inject mentions."""
    return str(text)[:limit].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_payload(event: Mapping[str, Any], rid: int | None, base_url: str) -> dict[str, Any]:
    """Build a Slack Block Kit interactive alert payload."""
    buttons: list[dict[str, Any]] = []
    if rid:
        buttons.extend(
            [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Approve block rule"},
                    "style": "danger",
                    "action_id": "approve_block",
                    "value": json.dumps({"a": "approve_block", "rid": rid}),
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Reject"},
                    "action_id": "reject",
                    "value": json.dumps({"a": "reject", "rid": rid}),
                },
            ]
        )
    buttons.extend(
        [
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Burn and rebuild decoy"},
                "action_id": "isolate",
                "value": json.dumps({"a": "isolate"}),
            },
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Open dashboard"},
                "url": base_url,
                "action_id": "open",
            },
        ]
    )
    return {
        "text": f"{event['severity']} deception alert from {_escape_mrkdwn(event['source'])}",
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{event['severity']} alert: {event['event_type'].replace('_', ' ')}",
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Source*\n`{_escape_mrkdwn(event['source'])}`"},
                    {"type": "mrkdwn", "text": f"*Risk score*\n{event['score']}/100"},
                    {"type": "mrkdwn", "text": f"*Asset*\n{_escape_mrkdwn(event['asset'])}"},
                    {
                        "type": "mrkdwn",
                        "text": f"*Canary*\n`{_escape_mrkdwn(event.get('canary_id') or 'none')}`",
                    },
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Why:* {_escape_mrkdwn(event['reason'], 400)}",
                },
            },
            {"type": "actions", "elements": buttons},
        ],
    }


def teams_payload(event: Mapping[str, Any], base_url: str) -> dict[str, Any]:
    """Build a Microsoft Teams Adaptive Card alert payload."""
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "weight": "Bolder",
                            "size": "Medium",
                            "text": (
                                f"{event['severity']} alert: "
                                f"{event['event_type'].replace('_', ' ')}"
                            ),
                        },
                        {
                            "type": "FactSet",
                            "facts": [
                                {"title": "Source", "value": str(event["source"])[:64]},
                                {"title": "Asset", "value": str(event["asset"])[:80]},
                                {"title": "Risk score", "value": f"{event['score']}/100"},
                            ],
                        },
                        {"type": "TextBlock", "wrap": True, "text": event["reason"][:400]},
                    ],
                    "actions": [
                        {
                            "type": "Action.OpenUrl",
                            "title": "Review in DECOY-X",
                            "url": base_url,
                        }
                    ],
                },
            }
        ],
    }


def verify_slack(
    headers: Mapping[str, str],
    body: bytes,
    secret: str,
    now: float | None = None,
) -> bool:
    """Verify Slack v0 HMAC-SHA256 signature and 5-minute replay window."""
    if not secret:
        return False
    ts = headers.get("X-Slack-Request-Timestamp", "")
    try:
        if abs((now or time.time()) - int(ts)) > 300:
            return False
    except ValueError:
        return False
    expected = (
        "v0="
        + hmac.new(
            secret.encode("utf-8"),
            f"v0:{ts}:".encode("utf-8") + body,
            hashlib.sha256,
        ).hexdigest()
    )
    return hmac.compare_digest(expected, headers.get("X-Slack-Signature", ""))


def status(cfg: Mapping[str, Any]) -> dict[str, Any]:
    """Summarize which external integrations are configured."""
    return {
        "syslog_cef": bool(cfg.get("SYSLOG_HOST")),
        "json_webhook": bool(cfg.get("WEBHOOK_URL")),
        "slack": bool(cfg.get("SLACK_WEBHOOK_URL")),
        "slack_buttons": bool(cfg.get("SLACK_SIGNING_SECRET") and cfg.get("SLACK_ALLOWED_USERS")),
        "teams": bool(cfg.get("TEAMS_WEBHOOK_URL")),
        "abuseipdb": bool(cfg.get("ABUSEIPDB_KEY")),
        "virustotal": bool(cfg.get("VT_KEY")),
        "shodan": bool(cfg.get("SHODAN_KEY")),
        "adaptive_ai": bool(cfg.get("ANTHROPIC_API_KEY")),
        "lifecycle_backend": cfg.get("LIFECYCLE_BACKEND"),
    }


def dispatch(
    app: Any,
    event: Mapping[str, Any],
    rid: int | None = None,
    senders: str | None = None,
) -> None:
    """Fire-and-forget dispatch to configured SIEM and ChatOps sinks."""
    cfg = app.config
    jobs: list[tuple[str, Callable[[], None]]] = []

    if cfg.get("SYSLOG_HOST"):
        def send_syslog() -> None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                packet = syslog_line(event).encode("utf-8")[:1400]
                sock.sendto(packet, (cfg["SYSLOG_HOST"], int(cfg["SYSLOG_PORT"])))
            finally:
                sock.close()

        jobs.append(("syslog", send_syslog))

    if cfg.get("WEBHOOK_URL"):
        def send_webhook() -> None:
            safe_url = validate_http_url(cfg["WEBHOOK_URL"])
            body = json.dumps({"source": "decoyx", "event": event}).encode("utf-8")
            sig = hmac.new(
                str(cfg.get("WEBHOOK_SECRET", "")).encode("utf-8"),
                body,
                hashlib.sha256,
            ).hexdigest()
            req = urllib.request.Request(
                safe_url,
                body,
                {"Content-Type": "application/json", "X-DecoyX-Signature": sig},
            )
            with urllib.request.urlopen(req, timeout=4) as resp:  # nosec B310
                resp.read()

        jobs.append(("webhook", send_webhook))

    if int(event["score"]) >= int(cfg.get("ALERT_MIN_SCORE", 65)):
        if cfg.get("SLACK_WEBHOOK_URL"):
            jobs.append(
                (
                    "slack",
                    lambda: _post_json(
                        cfg["SLACK_WEBHOOK_URL"],
                        slack_payload(event, rid, cfg["PUBLIC_BASE_URL"]),
                    ),
                )
            )
        if cfg.get("TEAMS_WEBHOOK_URL"):
            jobs.append(
                (
                    "teams",
                    lambda: _post_json(
                        cfg["TEAMS_WEBHOOK_URL"],
                        teams_payload(event, cfg["PUBLIC_BASE_URL"]),
                    ),
                )
            )

    for sink_name, job in jobs:
        def runner(name: str = sink_name, fn: Callable[[], None] = job) -> None:
            try:
                fn()
            except Exception as exc:
                logger.warning("Integration sink %s failed: %s", name, exc)

        if senders == "sync":
            runner()
        else:
            threading.Thread(target=runner, daemon=True).start()
