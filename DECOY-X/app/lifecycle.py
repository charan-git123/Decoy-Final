"""Decoy burn-and-rebuild lifecycle management."""
from __future__ import annotations

import ipaddress
import logging
import re
import secrets
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from . import db
from .util import now

logger = logging.getLogger(__name__)

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
PUBLISH_RE = re.compile(r"^(?:[0-9a-fA-F.:]+:)?\d{1,5}:\d{1,5}(?:/(?:tcp|udp))?$")
ENV_FILE_RE = re.compile(r"^[A-Za-z0-9._/][A-Za-z0-9._/-]{0,127}$")
SEED_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _check_identifier(value: str, pattern: re.Pattern[str], label: str) -> None:
    if not pattern.match(value) or ".." in value:
        raise ValueError(f"unsafe docker {label}: {value!r}")


def _validate_docker_params(
    cfg: Mapping[str, Any],
    seed: str,
) -> tuple[str, str, list[str], str, str]:
    """Validate Docker identifiers and flags before building CLI argv lists."""
    name = str(cfg["DECOY_NAME"])
    image = str(cfg["DECOY_IMAGE"])
    nets = [n.strip() for n in str(cfg["DECOY_NETWORKS"]).split(",") if n.strip()]
    publish = str(cfg["DECOY_PUBLISH"]).strip()
    env_file = str(cfg["DECOY_ENV_FILE"]).strip()

    if not nets or not all(CONTAINER_RE.match(net) for net in nets):
        raise ValueError("DECOY_NETWORKS must contain valid Docker network identifiers")
    _check_identifier(name, CONTAINER_RE, "container name")
    _check_identifier(image, NAME_RE, "image identifier")
    _check_identifier(publish, PUBLISH_RE, "publish mapping")
    _check_identifier(env_file, ENV_FILE_RE, "env-file path")
    if env_file.startswith("-"):
        raise ValueError(f"unsafe docker env-file path: {env_file!r}")
    if not SEED_RE.fullmatch(str(seed)):
        raise ValueError(f"unsafe decoy seed: {seed!r}")
    return name, image, nets, publish, env_file


def plan(
    cfg: Mapping[str, Any],
    seed: str,
    ip: str | None = None,
) -> list[list[str]]:
    """Build a validated sequence of Docker CLI argv commands to recreate the decoy."""
    name, image, nets, publish, env_file = _validate_docker_params(cfg, seed)
    run_cmd = [
        "docker", "run", "-d", "--name", name, "--restart", "no",
        "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--pids-limit", "64", "--memory", "128m", "--cpus", "0.5",
        "--network", nets[0],
    ]
    if ip:
        run_cmd.extend(["--ip", str(ipaddress.ip_address(ip))])
    run_cmd.extend(
        ["-p", publish, "--env-file", env_file, "-e", f"DECOY_SEED={seed}", image]
    )
    commands: list[list[str]] = [["docker", "rm", "-f", name], run_cmd]
    commands.extend(["docker", "network", "connect", net, name] for net in nets[1:])
    return commands


def _run(argv: list[str]) -> None:
    subprocess.run(argv, check=True, capture_output=True, timeout=60)  # nosec B603


def _next_ip(cfg: Mapping[str, Any], prev: list[dict[str, Any]]) -> str | None:
    pool = [item.strip() for item in str(cfg["DECOY_IP_POOL"]).split(",") if item.strip()]
    previous_ip = prev[0].get("ip") if prev else None
    candidates = [addr for addr in pool if addr != previous_ip]
    return candidates[0] if candidates else None


def current() -> list[dict[str, Any]]:
    """Return the currently active decoy record, if any."""
    return db.q("SELECT * FROM decoys WHERE status='active' ORDER BY id DESC LIMIT 1")


def burn_and_rebuild(
    cfg: Mapping[str, Any],
    reason: str,
    actor: str = "system",
    runner: Callable[[list[str]], Any] = _run,
) -> int:
    """Replace the active decoy with a fresh seed/IP and record the lifecycle audit."""
    prev = current()
    seed = secrets.token_hex(8)
    ip = _next_ip(cfg, prev)

    if cfg["LIFECYCLE_BACKEND"] == "docker":
        try:
            for argv in plan(cfg, seed, ip):
                runner(argv)
        except Exception as exc:
            db.audit("lifecycle", "rebuild_failed", str(exc)[:200], actor)
            raise RuntimeError("docker rebuild failed; see audit log") from exc

    if prev:
        db.x(
            "UPDATE decoys SET status='burned', burned_ts=?, reason=? WHERE id=?",
            (now(), reason, prev[0]["id"]),
        )
    decoy_id = db.x(
        "INSERT INTO decoys(name, seed, ip, status, created_ts) VALUES(?, ?, ?, ?, ?)",
        (cfg["DECOY_NAME"], seed, ip, "active", now()),
    )
    db.audit(
        f"decoy:{decoy_id}",
        "burn_and_rebuild",
        f"{reason} (backend={cfg['LIFECYCLE_BACKEND']})",
        actor,
    )
    return decoy_id


def on_block_approved(cfg: Mapping[str, Any], rid: int, actor: str) -> None:
    """Optionally burn and rebuild the decoy when an admin approves a block recommendation."""
    if cfg.get("AUTO_BURN_ON_APPROVE"):
        try:
            burn_and_rebuild(cfg, f"block recommendation {rid} approved", actor)
        except RuntimeError as exc:
            logger.warning("Auto-burn after recommendation %s failed: %s", rid, exc)


def idle_sweep(
    cfg: Mapping[str, Any],
    runner: Callable[[list[str]], Any] = _run,
    clock: datetime | None = None,
) -> bool:
    """Burn and rebuild a tainted decoy once attacker activity has gone quiet."""
    active = current()
    if not active:
        return False
    rows = db.q(
        "SELECT MAX(ts) AS latest FROM events WHERE ts>=? AND asset NOT LIKE 'Canary %'",
        (active[0]["created_ts"],),
    )
    latest = rows[0]["latest"]
    if not latest:
        return False
    current_time = clock or datetime.now(timezone.utc)
    idle_limit = timedelta(minutes=int(cfg["IDLE_BURN_MIN"]))
    if current_time - datetime.fromisoformat(latest) < idle_limit:
        return False
    burn_and_rebuild(cfg, "session idle, tainted decoy replaced", "system", runner)
    return True
