"""SQLite storage. All SQL of the Control Plane lives in this module and store.py."""
import sqlite3

SCHEMA_VERSION = 4

DDL = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS operators (
    username    TEXT PRIMARY KEY,
    role        TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'auditor')),
    token_hash  TEXT NOT NULL UNIQUE,
    disabled    INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL,
    created_by  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS customers (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    created_at  TEXT NOT NULL,
    created_by  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS operations (
    id          TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL REFERENCES customers(id),
    name        TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('planned', 'active', 'closed')),
    starts_at   TEXT NOT NULL,
    ends_at     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    created_by  TEXT NOT NULL,
    CHECK (ends_at > starts_at)
);

CREATE TABLE IF NOT EXISTS agents (
    id           TEXT PRIMARY KEY,
    operation_id TEXT NOT NULL REFERENCES operations(id),
    name         TEXT NOT NULL,
    role         TEXT NOT NULL,
    sandbox_name TEXT NOT NULL UNIQUE,
    status       TEXT NOT NULL CHECK (status IN ('registered', 'retired')),
    created_at   TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    UNIQUE (operation_id, name)
);

-- Append-only event log (Event Schema JSON). Stage 10 adds the hash chain.
CREATE TABLE IF NOT EXISTS events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id   TEXT NOT NULL UNIQUE,
    timestamp  TEXT NOT NULL,
    customer_id  TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    body       TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;

-- Tool Gateway (stage 7). One active token per agent; tokens are stored as hashes.
CREATE TABLE IF NOT EXISTS agent_tokens (
    agent_id    TEXT PRIMARY KEY REFERENCES agents(id),
    token_hash  TEXT NOT NULL UNIQUE,
    issued_at   TEXT NOT NULL,
    issued_by   TEXT NOT NULL
);

-- Tool policies are versioned; the highest version of an operation is in force.
CREATE TABLE IF NOT EXISTS tool_policies (
    operation_id TEXT NOT NULL REFERENCES operations(id),
    version      INTEGER NOT NULL,
    body         TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    PRIMARY KEY (operation_id, version)
);
CREATE TRIGGER IF NOT EXISTS tool_policies_immutable BEFORE UPDATE ON tool_policies
BEGIN SELECT RAISE(ABORT, 'tool policy versions are immutable'); END;

CREATE TABLE IF NOT EXISTS tool_calls (
    id           TEXT PRIMARY KEY,
    agent_id     TEXT NOT NULL REFERENCES agents(id),
    operation_id TEXT NOT NULL,
    tool         TEXT NOT NULL,
    request      TEXT NOT NULL,
    decision     TEXT NOT NULL CHECK (decision IN ('Allow', 'Deny')),
    reason       TEXT NOT NULL,
    policy_version INTEGER,
    ts           REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS tool_calls_rate ON tool_calls (agent_id, tool, ts);
CREATE TRIGGER IF NOT EXISTS tool_calls_no_update BEFORE UPDATE ON tool_calls
BEGIN SELECT RAISE(ABORT, 'tool calls are append-only'); END;
CREATE TRIGGER IF NOT EXISTS tool_calls_no_delete BEFORE DELETE ON tool_calls
BEGIN SELECT RAISE(ABORT, 'tool calls are append-only'); END;

-- Scope versions (stage 8). The approved content never changes; only the status moves forward.
CREATE TABLE IF NOT EXISTS scope_versions (
    operation_id TEXT NOT NULL REFERENCES operations(id),
    version      INTEGER NOT NULL,
    body         TEXT NOT NULL,
    compiled     TEXT NOT NULL,
    preview_hash TEXT NOT NULL,
    warnings     TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('draft','approved','rejected','active','superseded','expired')),
    created_by   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    approved_by  TEXT,
    approved_at  TEXT,
    activated_at TEXT,
    PRIMARY KEY (operation_id, version)
);
CREATE TRIGGER IF NOT EXISTS scope_content_immutable
BEFORE UPDATE OF operation_id, version, body, compiled, preview_hash, warnings, created_by, created_at
ON scope_versions BEGIN SELECT RAISE(ABORT, 'scope content is immutable'); END;
CREATE TRIGGER IF NOT EXISTS scope_no_delete BEFORE DELETE ON scope_versions
BEGIN SELECT RAISE(ABORT, 'scope versions cannot be deleted'); END;

-- Customers are never deleted (audit trail); they are disabled.
CREATE TRIGGER IF NOT EXISTS customers_no_delete BEFORE DELETE ON customers
BEGIN SELECT RAISE(ABORT, 'customers cannot be deleted'); END;
CREATE TRIGGER IF NOT EXISTS operations_no_delete BEFORE DELETE ON operations
BEGIN SELECT RAISE(ABORT, 'operations cannot be deleted'); END;
CREATE TRIGGER IF NOT EXISTS agents_no_delete BEFORE DELETE ON agents
BEGIN SELECT RAISE(ABORT, 'agents cannot be deleted'); END;
"""


def connect(path):
    conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(DDL)
    # v4: runtime identity of each agent's sandbox, so the Kill Switch works without the gateway.
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(agents)")}
    if "sandbox_id" not in cols:
        conn.execute("ALTER TABLE agents ADD COLUMN sandbox_id TEXT")
    if "providers" not in cols:
        conn.execute("ALTER TABLE agents ADD COLUMN providers TEXT NOT NULL DEFAULT '[]'")
    conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
    return conn
