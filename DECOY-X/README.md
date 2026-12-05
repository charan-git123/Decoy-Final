# DECOY-X 2.0

**Active cyber-deception platform.** Decoys lure attackers into a sealed, disposable container, every move is recorded and scored with an explainable rule engine, attackers are automatically profiled and enriched with threat intel, alerts stream to your SIEM and chat tools, and firewall-block recommendations are generated for a human to review. Nothing here ever changes a firewall by itself — a human always approves containment.

[![tests](https://img.shields.io/badge/tests-53%20passing-4fd1a1)](#testing) [![python](https://img.shields.io/badge/python-3.12-4fa8d8)](Dockerfile) [![license](https://img.shields.io/badge/license-MIT-8196ab)](LICENSE) [![deps](https://img.shields.io/badge/runtime%20deps-2-7c5cff)](requirements.txt)

## Problem statement

Perimeter tools (firewalls, WAFs, EDR) tell you an attack was *blocked*. They almost never tell you who the attacker is, what they were after, or how skilled they are — because a blocked attacker stops talking to you. Security teams are left triaging alerts with no attacker-side signal, and classic honeypots that do exist are usually static, easy to fingerprint (hostnames like `honeypot-01`, hypervisor artifacts in `/proc`), and bolt on little more than a packet log.

**DECOY-X turns the attacker's own actions into intelligence.** It serves a decoy that is *let in*, not blocked — a believable fake server with a fake admin portal, fake database, and a simulated shell — and watches everything that happens inside it: commands typed, credentials tried, files touched. That data feeds an explainable scoring engine, an automated skill profiler, and an accessible SOC console built for rapid triage.

## Why DECOY-X

| | |
|---|---|
| **Deceives, not just detects** | Realistic per-seed machine identity (real vendor hardware strings, MAC prefixes, live-looking `auth.log`/`syslog`) so the decoy survives a casual look before an attacker commits |
| **Explainable, not a black box** | Every score is a sum of named factors (`+30 SQL injection pattern`, `+20 bad AbuseIPDB reputation`); every profile label lists its evidence |
| **Human-in-the-loop containment** | The system recommends `ufw`/`iptables` rules; it never applies them — an admin reviews and approves, with a full audit trail |
| **Hardened and self-contained** | Two runtime dependencies (Flask, Flask-SocketIO); all CSS, JS, Chart.js, and Socket.IO assets are served locally under a strict `style-src 'self'` Content-Security-Policy with zero `'unsafe-inline'` and zero external CDNs |
| **Accessible by design** | WCAG 2.1 AA contrast in light and dark modes, WAI-ARIA tabs with full keyboard navigation, screen-reader chart summaries, skip navigation, native `<dialog>` confirmations, `prefers-reduced-motion`, and `forced-colors` support |
| **Thoroughly tested** | 53 automated tests cover detection, scoring, profiling, RBAC, CSRF, security hardening, WCAG accessibility, intel caching, SIEM/ChatOps payloads, and lifecycle rebuilds |

## Quick start
```bash
pip install -r requirements.txt
python run.py          # logs a first-run admin password, or set ADMIN_PASSWORD
                       # open http://127.0.0.1:5000, sign in, pick a demo scenario, click "Run safe demo"
pytest                 # 53 tests
```
Docker: `cp .env.example .env`, set strong secrets, then run `docker compose up --build`. Decoy listens on `:8080` (`/admin`, `/db`, `/files/`, `/api/v1/status`, `POST /terminal`).

## Security measures
- **Strict Content-Security-Policy with zero `'unsafe-inline'`:** all stylesheets (`/static/css/*.css`), scripts (`/static/js/*.js`), Chart.js, and Socket.IO are local; `form-action 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, and `base-uri 'none'` are enforced alongside `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, optional `Strict-Transport-Security`, and `Cache-Control: no-store` on `/api/*`.
- **No hardcoded production secrets:** `SECRET_KEY`, `INGEST_KEY`, and `CANARY_SECRET` fall back to cryptographically random ephemeral values via `secrets.token_urlsafe(32)` when unset.
- **Session, CSRF & WebSocket hardening:** `HttpOnly`, `SameSite=Lax`, bounded `PERMANENT_SESSION_LIFETIME`, optional `SESSION_COOKIE_SECURE`, CSRF header enforcement on all state-changing routes including `/api/login` and `/api/logout`, timing-safe password checks, bounded thread-safe rate limiting, and explicit `cors_allowed_origins` on Socket.IO to prevent CSWSH.
- **Input, SSRF, and command safety:** outbound HTTP clients enforce allowed URL schemes (`https` for APIs, `http`/`https` for webhooks); `X-Forwarded-For` and `X-Real-IP` are ignored unless `TRUST_PROXY=1`; Docker rebuilds validate container names, images, networks, port mappings, seeds, and env-file paths before running argv lists without a shell; adaptive LLM prompts neutralize closing `</command>` tags.
- **Container isolation:** decoy runs read-only, non-root, with `cap_drop: ALL`, `no-new-privileges`, PID/memory/CPU caps, and isolated Docker networks.

## Accessibility features
- **WCAG 2.1 AA contrast:** verified >= 4.5:1 contrast across dark mode, light mode (`prefers-color-scheme: light`), and Windows High Contrast (`forced-colors: active`).
- **Keyboard & screen-reader navigation:** skip-to-main-content link, single `<main>` landmark, WAI-ARIA `tablist`/`tab`/`tabpanel` pattern with Arrow/Home/End keyboard navigation, Enter/Space table row selection, explicit `<label for>` bindings on every control, `<caption class="sr-only">` and `<th scope="col">` on every table.
- **Accessible data visualisations & feedback:** dynamic `role="img"` + `aria-label` data summaries on all five charts, `role="status"` / `role="alert"` live regions, native `<dialog>` modals replacing blocking `alert()`/`confirm()`/`prompt()`, and full `prefers-reduced-motion` support.

## Testing
`pytest` runs **53 automated tests** across 7 suites (`test_detection.py`, `test_rbac_and_flow.py`, `test_profiling_intel.py`, `test_ops.py`, `test_metrics.py`, `test_security.py`, `test_accessibility.py`).
