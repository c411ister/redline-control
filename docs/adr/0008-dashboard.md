# ADR 0008: Dashboard

- **Status:** Accepted
- **Date:** 2026-11-11
- **Decision:** A dependency-free single-page dashboard served by the Control Plane API on localhost, using the same bearer-token authorization, with a strict Content Security Policy and no HTML parsing of data.

## Context
Stage 11 asks for a view of operations and security events; the guideline defines the Dashboard as the user interface of the Control Plane. The API is bound to localhost (REQ-13) and already enforces roles, customer scoping and access logging (ADR 0007). Every string the dashboard shows may come from a system under test: targets, reasons and tool output can carry markup crafted by a hostile target.

## Decision
- **Served by the API** at `/dashboard/` (three files, fixed allowlist, no directory serving) on the same origin, so it inherits localhost binding, roles and customer scoping. No build step, framework or external resources.
- **Authentication:** the operator pastes a token; it is kept in `sessionStorage` for the tab only and sent as a bearer header (no cookies, so cross-site request forgery does not apply). `GET /me` returns the operator's role and customer scope.
- **Untrusted data:** the DOM is built with `textContent` and `createElement` only; no `innerHTML`, `eval` or inline handlers (enforced by `tests/test_dashboard.py`).
- **Headers on every response:** `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- **Views:** operations per customer; for an operation its agents, scope versions (compiled rules, preview hash, second-person approval), tool use without the Tool Gateway (correlation) and the security event stream with decision and type filters and auto-refresh; audit chain verification and checkpoints for admins and unscoped auditors.
- **Actions** (admins and operators only): cut network or kill an agent, kill an operation, ingest OpenShell logs, approve a scope. Every action asks for confirmation and goes through the same API as the CLI, so it is recorded the same way.

## Evidence
- `tests/test_dashboard.py` (8 tests): no HTML sinks or inline code, headers, file allowlist, `/me`.
- Browser test in headless Chromium (`tests/integration/dashboard_browser.py`, `evidence/stage11-dashboard-browser.json`, 14/14; screenshot `evidence/stage11-dashboard.png`): events carrying `<img onerror>`, `<script>` and `<svg onload>` payloads render as text and create no elements; no alert ran and the CSP reported no violation; wrong token refused; scope approved by a second person after reviewing the compiled rules; an agent killed from the dashboard (network cut before kill); a customer-scoped operator sees only her customer; an auditor gets no action controls; the token is gone after sign-out.

## Findings during this stage
1. **Shared database connection under concurrent requests.** The dashboard's parallel requests made the API's worker threads use the single SQLite connection at the same time (`sqlite3.InterfaceError`); sequential unit tests had never exercised this. Fixed in `redline/db.py`: every statement runs under a lock and a transaction keeps it until commit or rollback; a regression test with eight concurrent writers was added.
2. **`hidden` attribute overridden by CSS.** The main view was visible before sign-in because a `display` rule beat the `hidden` attribute. Fixed with `[hidden] { display: none !important; }` and a test.
3. **Private-range warning on documentation addresses.** Python's `is_private` also covers documentation and reserved ranges; the scope warning now checks RFC 1918, CGNAT and IPv6 ULA explicitly.

## Consequences
- The dashboard is reachable only where the API is: on the enforcement host or through an SSH tunnel.
- Auto-refresh polls every 5 s; the event view shows the newest 200 events of the selection.
