# ADR 0007: Audit log integrity, access and retention

- **Status:** Accepted
- **Date:** 2026-11-10
- **Decision:** One SHA-256 hash chain per customer/operation stream over the event body hash, HMAC-authenticated checkpoints with a key outside the database, OpenShell decisions ingested into the same log, customer-scoped access with access logging, and retention by body erasure.

## Context
Stage 10 of the guideline requires an append-only audit log with a hash chain, separation per customer and operation, and authorized access; section 10 adds protection against unauthorized deletion or modification and KVKK-aware retention, deletion and access. The final threat model assigns REQ-11 (TH-25, TH-26, TH-33) and REQ-16 (TH-28). ADR 0004 left open how to detect tool use that bypasses the Tool Gateway.

## Decision
- **Append-only storage.** Events, chain rows, checkpoints and redactions are protected by SQLite triggers. The only change ever allowed to an event is replacing its body with the redaction marker after a redaction row was written.
- **Hash chain per stream** (`customer_id/operation_id`): `hash = sha256(prev | position | stream | sha256(body))`, written in the same transaction as the event. Streams can be exported and verified independently (`GET /audit/export`, `audit.verify_export`); chaining the body hash lets retention erase a body without breaking the chain.
- **Checkpoints** (`python -m redline audit checkpoint [--export-to FILE]`, `POST /audit/checkpoint`): all stream heads with an HMAC-SHA256 over them, using a key in a 0600 file outside the database (`<db>.auditkey` or `REDLINE_AUDIT_KEY_FILE`). The optional export file is meant to be shipped off the host.
- **Verification** (`python -m redline audit verify`, `GET /audit/verify`) reports edited bodies, removed or reordered events, events moved between streams, unchained events, a truncated tail (heads in a checkpoint missing) and a rewritten chain (checkpoint MAC invalid).
- **OpenShell ingestion** (`audit ingest --operation`, `POST /operations/{id}/audit/ingest`): OCSF decision lines of each agent's sandbox become Event Schema events (`network.connect`, `network.dns`) with the binary, destination, decision, policy and the scope version active at that time. Event ids are derived from the line, so ingestion is idempotent. OpenShell's own exec channel (`SSH:*`) is not agent egress and is skipped.
- **Correlation** (`GET /operations/{id}/audit/correlation`): network decisions of an agent with no allowed tool call in the 10 s before are reported: tools run without the Tool Gateway.
- **Access.** Operators can be limited to customers (`PUT /operators/{name}/customers`); limited operators see and export only those customers, and denied attempts are logged. Full verification needs an admin or an unlimited auditor. Every read of audit data is itself recorded in the stream that was read.
- **Retention (REQ-16).** Per-customer retention in days (minimum 30, default 730). `audit retention` erases bodies of events older than the retention, only for closed operations; the erasure is recorded per event and as an event in the platform stream.

## Evidence
- Unit tests: `tests/test_audit.py` (18 tests; nine deliberate defects all detected), including tampering with the database with triggers removed, as an attacker with file access would.
- End to end in the spike VM (`evidence/stage10-audit-openshell.json`, 9/9): OpenShell decisions ingested with scope version `v1`; ingestion idempotent; the direct `nmap` and the out-of-scope `curl` flagged by correlation while the same tool run through the gateway is not; chain and checkpoint verified; the customer export verified on its own; a body edited directly in the database file detected by `audit verify`.
- Regression after stages 9 and 10: Tool Gateway 9/9 (`evidence/stage10-regression-tool-gateway.json`), scope enforcement 30/30 (`evidence/stage10-regression-scope.json`).

## Consequences
- An attacker who holds both the Control Plane account and the audit key can rewrite history up to the last checkpoint shipped off the host; checkpoints must leave the host regularly (deployment, stage 12).
- Retention values are technical defaults; the actual periods and the data inventory need a KVKK review by the firm.
- Ingestion reads `openshell logs` (last 5000 lines per sandbox); it must run often enough, and before a sandbox is deleted, so that no decision is lost. The Kill Switch's helper log (`/var/log/redline-killhelper.log`) is not ingested yet.
