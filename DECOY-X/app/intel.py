"""OSINT IP enrichment with 24-hour SQLite caching."""
from __future__ import annotations

import ipaddress
import json
import logging
import threading
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from . import db, socketio
from .util import now, validate_http_url

logger = logging.getLogger(__name__)

DEMO: dict[str, dict[str, Any]] = {
    "203.0.113.77": {
        "country": "NL",
        "isp": "Sample Hosting B.V.",
        "asn": "AS64500",
        "abuse_score": 92,
        "vt_malicious": 14,
        "ports": [22, 80, 3389],
        "demo": True,
    },
    "198.51.100.23": {
        "country": "RO",
        "isp": "Sample Telecom SRL",
        "asn": "AS64501",
        "abuse_score": 35,
        "vt_malicious": 2,
        "ports": [443],
        "demo": True,
    },
}


def is_public(ip: str) -> bool:
    """Return True only if *ip* parses as a globally routable public IP address."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def cached(ip: str, max_age_h: int = 24) -> dict[str, Any] | None:
    """Return cached enrichment data for *ip*, or sample data for demo addresses."""
    if ip in DEMO:
        return {"ip": ip, **DEMO[ip]}
    rows = db.q("SELECT data, fetched_ts FROM intel WHERE ip=?", (ip,))
    if not rows:
        return None
    fetched = datetime.fromisoformat(rows[0]["fetched_ts"])
    if fetched < datetime.now(timezone.utc) - timedelta(hours=max_age_h):
        return None
    return json.loads(rows[0]["data"])


def http_get(url: str, headers: dict[str, str], timeout: int = 5) -> dict[str, Any]:
    """Perform an HTTPS GET request and parse up to 200 KB of JSON."""
    safe_url = validate_http_url(url, require_https=True)
    req = urllib.request.Request(safe_url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        return json.loads(resp.read(200_000))


def parse_abuseipdb(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract key reputation fields from an AbuseIPDB v2 response."""
    data = payload.get("data", {})
    return {
        "abuse_score": data.get("abuseConfidenceScore"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "usage": data.get("usageType"),
    }


def parse_virustotal(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract ASN, owner, country, and verdict counts from a VirusTotal v3 response."""
    attrs = payload.get("data", {}).get("attributes", {})
    return {
        "asn": f"AS{attrs['asn']}" if attrs.get("asn") else None,
        "org": attrs.get("as_owner"),
        "country": attrs.get("country"),
        "vt_malicious": attrs.get("last_analysis_stats", {}).get("malicious"),
        "vt_reputation": attrs.get("reputation"),
    }


def parse_shodan(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract organisation and exposed port fields from a Shodan host response."""
    return {
        "org": payload.get("org"),
        "isp": payload.get("isp"),
        "asn": payload.get("asn"),
        "country": payload.get("country_name"),
        "ports": (payload.get("ports") or [])[:20],
    }


def enrich(
    ip: str,
    cfg: Mapping[str, Any],
    get: Callable[[str, dict[str, str]], dict[str, Any]] = http_get,
) -> dict[str, Any] | None:
    """Query configured OSINT providers for a public *ip* and cache merged results."""
    if ip in DEMO or not is_public(ip):
        return None
    encoded_ip = urllib.parse.quote(ip, safe="")
    shodan_key = urllib.parse.quote(str(cfg.get("SHODAN_KEY") or ""), safe="")
    sources = [
        (
            "AbuseIPDB",
            cfg.get("ABUSEIPDB_KEY"),
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={encoded_ip}&maxAgeInDays=90",
            lambda key: {"Key": str(key), "Accept": "application/json"},
            parse_abuseipdb,
        ),
        (
            "VirusTotal",
            cfg.get("VT_KEY"),
            f"https://www.virustotal.com/api/v3/ip_addresses/{encoded_ip}",
            lambda key: {"x-apikey": str(key)},
            parse_virustotal,
        ),
        (
            "Shodan",
            cfg.get("SHODAN_KEY"),
            f"https://api.shodan.io/shodan/host/{encoded_ip}?key={shodan_key}",
            lambda _key: {},
            parse_shodan,
        ),
    ]
    data: dict[str, Any] = {"ip": ip, "sources": []}
    for name, api_key, url, header_builder, parser in sources:
        if not api_key:
            continue
        try:
            parsed = parser(get(url, header_builder(api_key)))
            data.update({k: v for k, v in parsed.items() if v is not None})
            data["sources"].append(name)
        except Exception as exc:
            logger.debug("Threat intel lookup failed for %s via %s: %s", ip, name, exc)
            data.setdefault("errors", []).append(name)

    if data["sources"]:
        db.x(
            "INSERT OR REPLACE INTO intel(ip, data, fetched_ts) VALUES(?, ?, ?)",
            (ip, json.dumps(data), now()),
        )
    return data


def enrich_async(app: Any, ip: str) -> None:
    """Start a background enrichment lookup when at least one provider key is configured."""
    cfg = app.config
    has_provider = bool(cfg.get("ABUSEIPDB_KEY") or cfg.get("VT_KEY") or cfg.get("SHODAN_KEY"))
    if not has_provider or not is_public(ip):
        return

    def worker() -> None:
        with app.app_context():
            if enrich(ip, cfg):
                socketio.emit("intel", {"ip": ip})

    threading.Thread(target=worker, daemon=True).start()
