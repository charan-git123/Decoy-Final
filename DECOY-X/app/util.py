"""Shared timestamp, rate-limiting, URL validation, and IP helpers."""
from __future__ import annotations

import ipaddress
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

from flask import current_app, request

_HITS_LOCK = threading.Lock()
_MAX_TRACKED_KEYS = 4096
_hits: dict[str, list[float]] = {}


def now() -> str:
    """Return the current UTC timestamp in ISO-8601 format with millisecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def hits(key: str, window: float) -> int:
    """Return the number of recorded hits for *key* inside the sliding *window* (seconds)."""
    cutoff = time.time() - window
    with _HITS_LOCK:
        entries = [ts for ts in _hits.get(key, []) if ts > cutoff]
        if entries:
            _hits[key] = entries
        else:
            _hits.pop(key, None)
        return len(entries)


def record(key: str) -> None:
    """Record a timestamped hit for *key*, bounding memory growth under abuse."""
    ts = time.time()
    with _HITS_LOCK:
        if key not in _hits and len(_hits) >= _MAX_TRACKED_KEYS:
            oldest_key = min(_hits, key=lambda k: _hits[k][-1] if _hits[k] else 0.0)
            _hits.pop(oldest_key, None)
        _hits.setdefault(key, []).append(ts)


def validate_http_url(url: str | None, *, require_https: bool = False) -> str:
    """Validate that *url* uses an allowed HTTP(S) scheme and includes a network host."""
    if not url or not isinstance(url, str):
        raise ValueError("URL must be a non-empty string")
    parsed = urlparse(url.strip())
    allowed = ("https",) if require_https else ("http", "https")
    if parsed.scheme.lower() not in allowed or not parsed.netloc:
        raise ValueError(f"Unsupported or invalid URL scheme: {parsed.scheme!r}")
    return url.strip()


def client_ip() -> str:
    """Resolve the client IP address, only trusting X-Forwarded-For when TRUST_PROXY is set."""
    if current_app.config.get("TRUST_PROXY"):
        first = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(first))
        except ValueError:
            pass
    return request.remote_addr or "0.0.0.0"
