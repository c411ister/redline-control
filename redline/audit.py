"""Audit integrity, ingestion, correlation and retention (stage 10, REQ-11, REQ-16).

Hash chain: every event belongs to the stream of its customer and operation. Within a stream,
  hash = sha256(prev_hash | position | chain_key | sha256(body))
so a stream can be exported and verified on its own, and an erased body (retention) keeps the chain
valid because only the body hash is chained.

Checkpoints authenticate all stream heads with an HMAC key kept outside the database. Verification
detects edited bodies, removed or reordered events, a truncated tail (heads in a checkpoint missing)
and a rewritten chain (checkpoint MAC or heads do not match).
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import events as ev

REDACTED = '{"redacted": true}'
DEFAULT_RETENTION_DAYS = 730
OCSF_NS = uuid.UUID("8f1c2c55-7d0e-4b8a-9d55-3d3f5b0a1e10")


def chain_key(event):
    return f"{event['customer_id']}/{event['operation_id']}"


def genesis(key):
    return hashlib.sha256(f"redline-chain:{key}".encode()).hexdigest()


def link(prev_hash, position, key, body_hash):
    return hashlib.sha256(f"{prev_hash}|{position}|{key}|{body_hash}".encode()).hexdigest()


def body_hash(body):
    return hashlib.sha256(body.encode()).hexdigest()


def append(conn, seq, event, body):
    """Called inside the transaction that inserts the event."""
    key = chain_key(event)
    head = conn.execute("SELECT position, hash FROM event_chain WHERE chain_key=? ORDER BY position DESC LIMIT 1",
                        (key,)).fetchone()
    position, prev = (head["position"] + 1, head["hash"]) if head else (1, genesis(key))
    bh = body_hash(body)
    conn.execute("INSERT INTO event_chain VALUES (?,?,?,?,?,?)", (seq, key, position, bh, prev, link(prev, position, key, bh)))


def backfill(conn):
    """Chain events written before schema v5, in sequence order."""
    rows = conn.execute("SELECT e.seq, e.body FROM events e LEFT JOIN event_chain c ON c.seq = e.seq "
                        "WHERE c.seq IS NULL ORDER BY e.seq").fetchall()
    for r in rows:
        append(conn, r["seq"], json.loads(r["body"]), r["body"])
    return len(rows)


# ---------------------------------------------------------------- key and checkpoints
def key_path(db_path):
    return Path(os.environ.get("REDLINE_AUDIT_KEY_FILE") or f"{db_path}.auditkey")


def load_key(db_path, create=True):
    p = key_path(db_path)
    if not p.exists():
        if not create:
            raise FileNotFoundError(f"audit key {p} missing")
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    return bytes.fromhex(p.read_text().strip())


def heads(conn):
    return {r["chain_key"]: [r["position"], r["hash"]] for r in conn.execute(
        "SELECT chain_key, position, hash FROM event_chain c WHERE position = "
        "(SELECT MAX(position) FROM event_chain WHERE chain_key = c.chain_key)")}


def _mac(key, created_at, hd):
    msg = json.dumps({"created_at": created_at, "heads": hd}, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def checkpoint(store, key, export_path=None):
    """Authenticate all stream heads now. export_path: also append the checkpoint to an external file."""
    with store.tx() as c:
        backfill(c)
        hd = heads(c)
        created = ev.utc_now()
        mac = _mac(key, created, hd)
        c.execute("INSERT INTO checkpoints (created_at, heads, mac) VALUES (?,?,?)",
                  (created, json.dumps(hd, sort_keys=True), mac))
    record = {"created_at": created, "streams": len(hd), "mac": mac}
    if export_path:
        with open(export_path, "a") as f:
            f.write(json.dumps({"created_at": created, "heads": hd, "mac": mac}, sort_keys=True) + "\n")
    return record


# ---------------------------------------------------------------- verification
def verify_rows(rows, redacted=frozenset()):
    """Verify ordered chain rows of one or more streams. rows: dicts with seq, chain_key, position,
    body_hash, prev_hash, hash and body. Returns a list of problems."""
    problems, last = [], {}
    for r in rows:
        key = r["chain_key"]
        exp_pos, exp_prev = last.get(key, (0, genesis(key)))
        if r["position"] != exp_pos + 1:
            problems.append(f"{key}: position {r['position']} follows {exp_pos} (event removed or reordered)")
        if r["prev_hash"] != exp_prev:
            problems.append(f"{key}#{r['position']}: previous hash does not match")
        if link(r["prev_hash"], r["position"], key, r["body_hash"]) != r["hash"]:
            problems.append(f"{key}#{r['position']}: hash does not match its content")
        if r["seq"] in redacted:
            if r["body"] != REDACTED:
                problems.append(f"{key}#{r['position']}: redaction recorded but body present")
        elif body_hash(r["body"]) != r["body_hash"]:
            problems.append(f"{key}#{r['position']}: event body was modified")
        else:
            try:
                event = json.loads(r["body"])
                if chain_key(event) != key:
                    problems.append(f"{key}#{r['position']}: event moved to another stream")
            except ValueError:
                problems.append(f"{key}#{r['position']}: body is not JSON")
        last[key] = (r["position"], r["hash"])
    return problems, last


def verify(store, key=None):
    conn = store.conn
    rows = [dict(r) for r in conn.execute(
        "SELECT c.*, e.body FROM event_chain c JOIN events e ON e.seq = c.seq ORDER BY c.chain_key, c.position")]
    redacted = {r["seq"] for r in conn.execute("SELECT seq FROM redactions")}
    problems, last = verify_rows(rows, redacted)
    unchained = conn.execute("SELECT COUNT(*) AS n FROM events e LEFT JOIN event_chain c ON c.seq=e.seq "
                             "WHERE c.seq IS NULL").fetchone()["n"]
    if unchained:
        problems.append(f"{unchained} events are not chained")
    cps = [dict(r) for r in conn.execute("SELECT * FROM checkpoints ORDER BY id")]
    by_key_pos = {(r["chain_key"], r["position"]): r["hash"] for r in rows}
    for cp in cps:
        hd = json.loads(cp["heads"])
        if key is not None and not hmac.compare_digest(_mac(key, cp["created_at"], hd), cp["mac"]):
            problems.append(f"checkpoint {cp['id']}: MAC invalid (checkpoint or heads rewritten)")
        for k, (pos, h) in hd.items():
            if by_key_pos.get((k, pos)) != h:
                problems.append(f"checkpoint {cp['id']}: head {k}#{pos} missing or different (truncated or rewritten)")
    return {"ok": not problems, "events": len(rows), "streams": len(last), "checkpoints": len(cps),
            "mac_checked": key is not None, "problems": problems[:100]}


# ---------------------------------------------------------------- export
def export(store, customer_id, operation_id=None):
    """Chain rows and bodies of one customer (optionally one operation), verifiable on their own."""
    q = ("SELECT c.seq, c.chain_key, c.position, c.body_hash, c.prev_hash, c.hash, e.body FROM event_chain c "
         "JOIN events e ON e.seq=c.seq WHERE e.customer_id=?")
    args = [customer_id]
    if operation_id:
        q += " AND e.operation_id=?"
        args.append(operation_id)
    rows = [dict(r) for r in store.conn.execute(q + " ORDER BY c.chain_key, c.position", args)]
    redacted = sorted(r["seq"] for r in store.conn.execute(
        "SELECT r.seq FROM redactions r JOIN events e ON e.seq=r.seq WHERE e.customer_id=?", (customer_id,)))
    return {"customer_id": customer_id, "operation_id": operation_id, "rows": rows, "redacted": redacted}


def verify_export(doc):
    problems, last = verify_rows(doc["rows"], set(doc.get("redacted", [])))
    return {"ok": not problems, "events": len(doc["rows"]), "streams": len(last), "problems": problems}


# ---------------------------------------------------------------- OpenShell OCSF ingestion
OCSF_LINE = re.compile(r"^\[(?P<ts>\d+\.\d+)\] \[sandbox\] \[OCSF \] \[ocsf\] (?P<cls>[A-Z]+:[A-Z]+) \[(?P<sev>[A-Z]+)\]"
                       r"(?: (?P<decision>ALLOWED|DENIED))?(?P<rest>.*)$")


def parse_ocsf(line):
    """Map one OpenShell OCSF log line to Event Schema fields, or None for lines we do not ingest."""
    m = OCSF_LINE.match(line.strip())
    if not m or not m.group("decision"):
        return None
    cls, rest = m.group("cls"), m.group("rest").strip()
    if cls.startswith("SSH:"):
        return None   # OpenShell's exec/relay channel used by operators, not the agent's egress
    binary, target = "", ""
    arrow = re.search(r"(?P<bin>\S+)\(\d+\) -> (?P<dst>\S+)", rest)
    if arrow:
        binary, target = re.sub(r"\(\d+\)$", "", arrow.group("bin")), arrow.group("dst")
    elif cls.startswith("HTTP:"):
        parts = rest.split()
        target = parts[1] if len(parts) > 1 else rest[:200]
    else:
        target = rest.split(" [")[0][:200] or "unknown"
    policy = re.search(r"\[policy:(?P<p>[^\s\]]+)", rest)
    reason = re.search(r"\[reason:(?P<r>[^\]]+)\]", rest)
    etype = "network.dns" if cls == "NET:REFUSE" else "network.connect"
    return {"ts": float(m.group("ts")), "event_type": etype, "action": cls, "target": target or "unknown",
            "source_binary": binary, "decision": "Allow" if m.group("decision") == "ALLOWED" else "Deny",
            "reason": (reason.group("r") if reason else ("allowed by policy" if m.group("decision") == "ALLOWED"
                                                        else "denied by policy")),
            "policy_id": policy.group("p") if policy else "default-deny", "severity": m.group("sev")}


def _scope_version_at(store, agent, ts_iso):
    """The scope version that was active for the operation at the event's time."""
    row = store.conn.execute("SELECT version FROM scope_versions WHERE operation_id=? AND activated_at IS NOT NULL "
                             "AND activated_at <= ? ORDER BY activated_at DESC LIMIT 1",
                             (agent["operation_id"], ts_iso)).fetchone()
    return f"v{row['version']}" if row else "none"


def ingest(store, agent, lines):
    """Store OpenShell decisions of one agent's sandbox as Event Schema events. Idempotent."""
    added = 0
    for line in lines:
        rec = parse_ocsf(line)
        if rec is None:
            continue
        ts = datetime.fromtimestamp(rec["ts"], timezone.utc)
        ts_iso = ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        event = ev.build(rec["event_type"], actor=agent["id"], target=rec["target"][:200], action=rec["action"],
                         decision=rec["decision"], reason=rec["reason"][:300], customer_id=agent["customer_id"],
                         operation_id=agent["operation_id"], source=f"openshell:{agent['sandbox_name']}",
                         policy_id=rec["policy_id"], scope_version=_scope_version_at(store, agent, ts_iso),
                         details={"binary": rec["source_binary"], "severity": rec["severity"], "ocsf": line[:500]})
        event["event_id"] = str(uuid.uuid5(OCSF_NS, f"{agent['sandbox_name']}|{line.strip()}"))
        event["timestamp"] = ts_iso
        if store.conn.execute("SELECT 1 FROM events WHERE event_id=?", (event["event_id"],)).fetchone():
            continue
        store.record(event)
        added += 1
    return added


def ingest_from_openshell(store, agent, cli="openshell", runner=None):
    runner = runner or (lambda a: subprocess.run(a, capture_output=True, text=True, timeout=60))
    p = runner([cli, "logs", agent["sandbox_name"], "-n", "5000"])
    if p.returncode != 0:
        raise RuntimeError(f"openshell logs failed: {(p.stderr or p.stdout).strip()[-200:]}")
    return ingest(store, agent, p.stdout.splitlines())


# ---------------------------------------------------------------- correlation
def correlate(store, operation_id, window_s=10, platform=()):
    """Network activity of an agent with no tool call shortly before it: tools run without the Tool
    Gateway (ADR 0004). Returns the uncorrelated network events.

    Connections to platform endpoints (the Tool Gateway, the model provider: host:port pairs) are the
    agent's normal plumbing and are skipped; OpenShell logs an HTTP request both as NET:OPEN and as
    HTTP:<method>, so only the connection is counted."""
    platform_hosts = {p.rsplit(":", 1)[0] for p in platform}
    evs = [e for e in store.list_events(operation_id=operation_id, limit=5000)]
    calls = {}
    for e in evs:
        if e.get("event_type") == "tool.call" and e["action"].startswith("call ") and e["decision"] == "Allow":
            calls.setdefault(e["agent_id"], []).append(_ts(e["timestamp"]))
    findings = []
    for e in evs:
        if e.get("event_type") != "network.connect" or not e["source"].startswith("openshell:"):
            continue
        if e["action"].startswith("HTTP:") or e["target"] in platform or \
                e["target"].rsplit(":", 1)[0] in platform_hosts:
            continue
        t = _ts(e["timestamp"])
        if not any(t - window_s <= c <= t + 1 for c in calls.get(e["agent_id"], [])):
            findings.append({"agent_id": e["agent_id"], "timestamp": e["timestamp"], "target": e["target"],
                             "decision": e["decision"], "binary": (e.get("details") or {}).get("binary")})
    return sorted(findings, key=lambda f: f["timestamp"])


def _ts(iso):
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()


# ---------------------------------------------------------------- retention (REQ-16)
def set_retention(store, customer_id, days, by):
    store.get_customer(customer_id)
    if not isinstance(days, int) or days < 30:
        raise ValueError("retention must be at least 30 days")
    with store.tx() as c:
        c.execute("INSERT OR REPLACE INTO retention VALUES (?,?)", (customer_id, days))
        store._emit(c, ev.build("customer.change", actor=by, target=f"customer:{customer_id}", action="retention",
                                decision="Allow", reason=f"retention {days} days", customer_id=customer_id))


def apply_retention(store, by, now=None):
    """Erase bodies of events older than the customer's retention, only for closed operations. The chain
    keeps the body hash; the erasure itself is recorded in the platform stream."""
    now = now or datetime.now(timezone.utc)
    erased = {}
    for cust in store.list_customers():
        row = store.conn.execute("SELECT days FROM retention WHERE customer_id=?", (cust["id"],)).fetchone()
        days = row["days"] if row else DEFAULT_RETENTION_DAYS
        cutoff = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")
        rows = store.conn.execute(
            "SELECT e.seq FROM events e JOIN operations o ON o.id = e.operation_id "
            "LEFT JOIN redactions r ON r.seq = e.seq WHERE e.customer_id=? AND o.status='closed' "
            "AND e.timestamp < ? AND r.seq IS NULL", (cust["id"], cutoff)).fetchall()
        if not rows:
            continue
        with store.tx() as c:
            for r in rows:
                c.execute("INSERT INTO redactions VALUES (?,?,?,?)",
                          (r["seq"], ev.utc_now(), by, f"retention {days} days"))
                c.execute("UPDATE events SET body=? WHERE seq=?", (REDACTED, r["seq"]))
            store._emit(c, ev.build("customer.change", actor=by, target=f"customer:{cust['id']}", action="erase",
                                    decision="Allow", reason=f"{len(rows)} event bodies erased after {days} days"))
        erased[cust["id"]] = len(rows)
    return erased
