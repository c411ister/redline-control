# ADR 0002: Implementation stack for the Control Plane

- **Status:** Accepted
- **Date:** 2026-11-08
- **Decision:** Python 3.12+ with FastAPI, SQLite (stdlib `sqlite3`), unittest

## Context
Stage 5 starts the first product code. The guideline left language, framework, database and event storage open until after the spike. ADR 0001 fixed the enforcement layer (OpenShell plus nftables and runtime kill helpers); the final threat model requires the Control Plane API to be bound to localhost on a dedicated enforcement host (REQ-13). The team has two people; the spike runner and all consistency tests are already Python.

## Options
| Option | For | Against |
|---|---|---|
| Python + SQLite | Same language as the spike and tests; few dependencies; single-host deployment matches REQ-13 | Weaker typing; SQLite has one writer at a time |
| Go + SQLite | Single binary; good fit for the privileged helper | Slower prototyping; spike tooling stays separate |
| Python + PostgreSQL | Concurrent writers from day one | Extra service on the enforcement host; not needed for one Control Plane process |

## Decision
- Python ≥ 3.12, FastAPI for the HTTP API, Pydantic for input validation, uvicorn as server.
- SQLite through the standard library, one database file on the enforcement host. Append-only tables are protected with triggers.
- Tests with `unittest` (FastAPI `TestClient`).
- Exact dependency versions pinned in `requirements.txt`.
- The privileged kill-switch helper (REQ-02) may be written in a different language; it is decided in stage 9.

## Consequences
- Moving to PostgreSQL later requires replacing the storage module only; SQL stays in one module.
- Dependency upgrades are explicit changes to `requirements.txt`.
