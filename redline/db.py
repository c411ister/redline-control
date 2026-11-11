"""SQLite storage. All SQL of the Control Plane lives in this module and store.py."""
import sqlite3
import threading

SCHEMA_VERSION = 5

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
-- v5: the only permitted change to an event is replacing its body with the redaction marker after a
-- retention decision was recorded (KVKK erasure); the hash chain covers the body hash, so it stays valid.
DROP TRIGGER IF EXISTS events_no_update;
CREATE TRIGGER IF NOT EXISTS events_update_guard BEFORE UPDATE ON events
WHEN NOT (NEW.body = '{"redacted": true}' AND NEW.seq = OLD.seq AND NEW.event_id = OLD.event_id
          AND NEW.timestamp = OLD.timestamp AND NEW.customer_id = OLD.customer_id
          AND NEW.operation_id = OLD.operation_id
          AND EXISTS (SELECT 1 FROM redactions WHERE seq = OLD.seq))
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;

-- Hash chain per customer/operation stream (stage 10, REQ-11). One row per event, append-only.
CREATE TABLE IF NOT EXISTS event_chain (
    seq        INTEGER PRIMARY KEY REFERENCES events(seq),
    chain_key  TEXT NOT NULL,
    position   INTEGER NOT NULL,
    body_hash  TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL,
    UNIQUE (chain_key, position)
);
CREATE TRIGGER IF NOT EXISTS event_chain_no_update BEFORE UPDATE ON event_chain
BEGIN SELECT RAISE(ABORT, 'event chain is append-only'); END;
CREATE TRIGGER IF NOT EXISTS event_chain_no_delete BEFORE DELETE ON event_chain
BEGIN SELECT RAISE(ABORT, 'event chain is append-only'); END;

-- Checkpoints: chain heads authenticated with a key kept outside the database.
CREATE TABLE IF NOT EXISTS checkpoints (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    heads     TEXT NOT NULL,
    mac       TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS checkpoints_no_update BEFORE UPDATE ON checkpoints
BEGIN SELECT RAISE(ABORT, 'checkpoints are append-only'); END;
CREATE TRIGGER IF NOT EXISTS checkpoints_no_delete BEFORE DELETE ON checkpoints
BEGIN SELECT RAISE(ABORT, 'checkpoints are append-only'); END;

-- Retention decisions (REQ-16): which event bodies were erased, when, by whom and why.
CREATE TABLE IF NOT EXISTS redactions (
    seq         INTEGER PRIMARY KEY REFERENCES events(seq),
    redacted_at TEXT NOT NULL,
    redacted_by TEXT NOT NULL,
    reason      TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS redactions_no_change BEFORE UPDATE ON redactions
BEGIN SELECT RAISE(ABORT, 'redactions are append-only'); END;
CREATE TRIGGER IF NOT EXISTS redactions_no_delete BEFORE DELETE ON redactions
BEGIN SELECT RAISE(ABORT, 'redactions are append-only'); END;

-- Customer-scoped access: an operator with rows here sees only these customers' records.
CREATE TABLE IF NOT EXISTS operator_customers (
    username    TEXT NOT NULL REFERENCES operators(username),
    customer_id TEXT NOT NULL REFERENCES customers(id),
    PRIMARY KEY (username, customer_id)
);

-- Retention per customer in days (default applies when absent).
CREATE TABLE IF NOT EXISTS retention (
    customer_id TEXT PRIMARY KEY REFERENCES customers(id),
    days        INTEGER NOT NULL CHECK (days >= 30)
);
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


class Result:
    """Rows fetched eagerly while the connection lock is held, so no cursor outlives the lock."""

    def __init__(self, cursor):
        self.rows = cursor.fetchall() if cursor.description else []
        self.rowcount, self.lastrowid = cursor.rowcount, cursor.lastrowid

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)

    def __iter__(self):
        return iter(self.rows)


class SafeConnection:
    """One SQLite connection shared by the API's worker threads. Every statement runs under a re-entrant
    lock, and a transaction (BEGIN ... COMMIT/ROLLBACK) keeps the lock until it ends, so concurrent
    requests never interleave on the connection."""

    def __init__(self, raw):
        self.raw, self.lock = raw, threading.RLock()

    def execute(self, sql, params=()):
        head = sql.lstrip().upper()
        if head.startswith("BEGIN"):
            self.lock.acquire()
            try:
                return Result(self.raw.execute(sql, params))
            except BaseException:
                self.lock.release()
                raise
        with self.lock:
            result = Result(self.raw.execute(sql, params))
        if head.startswith(("COMMIT", "ROLLBACK")):
            self.lock.release()
        return result

    def executescript(self, script):
        with self.lock:
            return self.raw.executescript(script)

    def close(self):
        with self.lock:
            self.raw.close()


def connect(path):
    conn = SafeConnection(sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=30))
    conn.raw.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(DDL)
    # v4: runtime identity of each agent's sandbox, so the Kill Switch works without the gateway.
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(agents)")}
    if "sandbox_id" not in cols:
        conn.execute("ALTER TABLE agents ADD COLUMN sandbox_id TEXT")
    if "providers" not in cols:
        conn.execute("ALTER TABLE agents ADD COLUMN providers TEXT NOT NULL DEFAULT '[]'")
    # v5: chain events written by earlier versions.
    from . import audit
    conn.execute("BEGIN IMMEDIATE")
    audit.backfill(conn)
    conn.execute("COMMIT")
    conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
    return conn
