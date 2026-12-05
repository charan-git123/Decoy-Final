"""Attacker-facing deception server."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import random
import secrets
import urllib.request
from typing import Any
from urllib.parse import urlparse

from flask import Flask, Response, request
from markupsafe import escape
from werkzeug.serving import WSGIRequestHandler

from fakehost import Profile

logger = logging.getLogger(__name__)


def _validate_internal_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid monitor URL: {url!r}")
    return url


MONITOR_URL = _validate_internal_url(
    os.environ.get("MONITOR_URL", "http://monitor:5000/api/ingest")
)
ADAPTIVE_URL = _validate_internal_url(
    MONITOR_URL.replace("/api/ingest", "/api/adaptive")
)
INGEST_KEY = os.environ.get("INGEST_KEY", "").strip() or secrets.token_urlsafe(32)
CANARY_SECRET = (
    os.environ.get("CANARY_SECRET", "").strip() or secrets.token_urlsafe(32)
).encode("utf-8")
TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"
SEED = os.environ.get("DECOY_SEED") or secrets.token_hex(8)

P = Profile(SEED)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024

POOL: dict[str, str] = {
    "customer_export.csv": "id,name,email\n1,Test User,test@example.invalid\n",
    "passwords_backup.txt": "# fake credentials, not real\nadmin:not-a-real-password\n",
    "finance_Q3.csv": "account,amount\nFAKE-001,1000.00\n",
    "vpn_config.ovpn": "# fake VPN profile\nremote vpn.example.invalid 1194\n",
    "hr_salaries.csv": "employee,band\nTest Person,B4\n",
}
BAIT: dict[str, str] = {
    name: POOL[name] for name in random.Random(SEED).sample(sorted(POOL), 3)
}


def canary_id(name: str) -> str:
    """Derive a deterministic per-seed canary token identifier for a bait file."""
    digest = hmac.new(CANARY_SECRET, f"{SEED}:{name}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"CNY-{digest[:12].upper()}"


def _source_ip() -> str:
    """Resolve client IP, trusting X-Real-IP only when TRUST_PROXY=1."""
    if TRUST_PROXY:
        forwarded = request.headers.get("X-Real-IP", "").strip()
        try:
            return str(ipaddress.ip_address(forwarded))
        except ValueError:
            pass
    return request.remote_addr or "0.0.0.0"


def _post_monitor(url: str, payload: dict[str, Any], timeout: int) -> bytes:
    req = urllib.request.Request(
        url,
        json.dumps(payload).encode("utf-8"),
        {"Content-Type": "application/json", "X-Ingest-Key": INGEST_KEY},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        return resp.read(200_000)


def report(
    event_type: str,
    asset: str,
    details: dict[str, Any],
    canary: str | None = None,
) -> None:
    """Send telemetry to the monitor; keep the decoy responsive if the monitor is unreachable."""
    try:
        _post_monitor(
            MONITOR_URL,
            {
                "event_type": event_type,
                "asset": asset,
                "details": details,
                "source": _source_ip(),
                "canary_id": canary,
            },
            timeout=2,
        )
    except Exception as exc:
        logger.debug("Telemetry delivery failed (%s): %s", event_type, exc)


@app.after_request
def set_server_banner(response: Response) -> Response:
    """Replace Werkzeug server banner with the fake host's nginx banner."""
    response.headers["Server"] = P.server_banner
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    return response


NOT_FOUND_HTML = (
    '<!doctype html>\r\n<html lang="en">\r\n'
    '<head><meta charset="utf-8"><title>404 Not Found</title></head>\r\n'
    '<body>\r\n<main style="text-align:center"><h1>404 Not Found</h1>'
    f"<hr><p>{P.server_banner}</p></main>\r\n"
    "</body>\r\n</html>\r\n"
)


@app.errorhandler(404)
def not_found(_exc: Exception) -> Response:
    """Return a synthetic nginx-styled 404 page."""
    return Response(NOT_FOUND_HTML, 404, mimetype="text/html")


ADMIN_PORTAL_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Acme Corp Admin</title>
</head>
<body style="font-family:sans-serif;max-width:340px;margin:80px auto">
  <main>
    <h1>Acme Corp Admin</h1>
    <form method="post" action="/admin/login">
      <label for="decoy-user">Username</label><br>
      <input id="decoy-user" name="username" autocomplete="username"><br><br>
      <label for="decoy-pass">Password</label><br>
      <input id="decoy-pass" name="password" type="password"
        autocomplete="current-password"><br><br>
      <button type="submit">Sign in</button>
    </form>
    <nav aria-label="Portal sections">
      <p><a href="/db">Database console</a> | <a href="/files/">Backups</a></p>
    </nav>
  </main>
</body>
</html>"""


DB_CONSOLE_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Database Console</title>
</head>
<body style="font-family:sans-serif;max-width:520px;margin:60px auto">
  <main>
    <h1>Database Console</h1>
    <form method="post">
      <label for="db-query">SQL Query</label><br>
      <input id="db-query" name="query" size="50">
      <button type="submit">Run</button>
    </form>
  </main>
</body>
</html>"""


@app.get("/")
@app.get("/admin")
def admin() -> str:
    """Serve the decoy admin login portal."""
    report("page_probe", "Fake Admin Portal", {"path": request.path})
    return ADMIN_PORTAL_HTML


@app.post("/admin/login")
def login() -> Response:
    """Record login attempts without storing submitted passwords."""
    username = request.form.get("username", "")[:60]
    password_length = len(request.form.get("password", ""))
    report(
        "login_attempt",
        "Fake Admin Portal",
        {"username": username, "password_length": password_length},
    )
    return Response("Invalid credentials", 401)


@app.route("/db", methods=["GET", "POST"])
def database() -> Any:
    """Serve the decoy SQL console and log submitted queries."""
    if request.method == "POST":
        report("db_query", "Fake Database", {"query": request.form.get("query", "")})
        return {"rows": [{"id": 1, "user": P.users[0]}], "note": "synthetic"}
    report("page_probe", "Fake Database", {"path": "/db"})
    return DB_CONSOLE_HTML


@app.post("/terminal")
def terminal() -> Response:
    """Simulate a Linux shell using FakeHost and adaptive fallback."""
    body = request.get_json(silent=True) or {}
    raw_cmd = request.form.get("cmd") or (body.get("cmd", "") if isinstance(body, dict) else "")
    cmd = str(raw_cmd)[:300]
    report("terminal_command", "Simulated Terminal", {"command": cmd})
    output = P.execute(cmd)
    if output is None:
        try:
            raw_resp = _post_monitor(
                ADAPTIVE_URL,
                {
                    "command": cmd,
                    "profile": {
                        "hostname": P.hostname,
                        "os": P.os["pretty"],
                        "user": P.users[0],
                    },
                },
                timeout=4,
            )
            output = json.loads(raw_resp).get("output")
        except Exception as exc:
            logger.debug("Adaptive fallback failed: %s", exc)
            output = None
        if not output:
            first_token = (cmd.split() or [""])[0]
            output = f"bash: {first_token[:40]}: command not found"
    return Response(output, mimetype="text/plain")


@app.get("/api/v1/status")
def api_status() -> Response:
    """Expose a decoy API endpoint that detects canary API keys."""
    auth_header = request.headers.get("Authorization", "")
    key = auth_header.removeprefix("Bearer ").strip()[:80]
    details = {"path": "/api/v1/status", "api_key": key} if key else {"path": "/api/v1/status"}
    report("page_probe", "Fake API", details)
    return Response('{"error":"invalid token"}', 401, mimetype="application/json")


@app.get("/files/")
def files() -> str:
    """List synthetic bait backup files."""
    report("page_probe", "Bait Files", {"path": "/files/"})
    links = "".join(
        f'<li><a href="/files/{escape(name)}">{escape(name)}</a></li>'
        for name in sorted(BAIT)
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        "<title>Backups</title></head><body><main><h1>Backups</h1>"
        f"<ul>{links}</ul></main></body></html>"
    )


@app.get("/files/<name>")
def bait(name: str) -> Response:
    """Serve a seeded bait file stamped with a canary reference."""
    if name not in BAIT:
        report("malformed_input", "Bait Files", {"path": name})
        return not_found(Exception("missing"))
    cid = canary_id(name)
    report("canary_access", "Bait File", {"file": name}, canary=cid)
    return Response(f"{BAIT[name]}\n# ref: {cid}\n", mimetype="text/plain")


@app.errorhandler(413)
def too_big(_exc: Exception) -> tuple[str, int]:
    """Log oversized request bodies and return HTTP 413."""
    report("malformed_input", "Decoy Services", {"issue": "oversized request body"})
    return "Payload too large", 413


class Handler(WSGIRequestHandler):
    """Custom WSGI handler that conceals the default Werkzeug/Python server version."""

    def version_string(self) -> str:
        """Return the fake nginx banner instead of Werkzeug."""
        return P.server_banner


if __name__ == "__main__":
    bind_host = os.environ.get("DECOY_HOST", "127.0.0.1")
    bind_port = int(os.environ.get("DECOY_PORT", "8080"))
    app.run(host=bind_host, port=bind_port, request_handler=Handler)
