"""Customer, operation, agent and operator records. Every change writes an event in the same transaction."""
import hashlib
import json
import re
import secrets
from contextlib import contextmanager
from datetime import datetime, timezone

from . import audit, events

SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$")
AGENT_ROLES = ("recon", "network", "web", "code-analysis", "verification")
ROLES = ("admin", "operator", "auditor")


class NotFound(Exception):
    pass


class Conflict(Exception):
    pass


class Invalid(Exception):
    pass


def _slug(value, what):
    if not SLUG.match(value or ""):
        raise Invalid(f"{what} must be 3-32 chars of a-z, 0-9 and '-', not starting or ending with '-'")
    return value


def _parse_time(value, what):
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        raise Invalid(f"{what} must be an ISO 8601 timestamp")
    if t.tzinfo is None:
        raise Invalid(f"{what} must include a timezone")
    return t.astimezone(timezone.utc)


def _iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, conn):
        self.conn = conn

    @contextmanager
    def tx(self):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        self.conn.execute("COMMIT")

    def _emit(self, conn, event):
        body = json.dumps(event)
        cur = conn.execute("INSERT INTO events (event_id, timestamp, customer_id, operation_id, body) "
                           "VALUES (?,?,?,?,?)", (event["event_id"], event["timestamp"], event["customer_id"],
                                                  event["operation_id"], body))
        audit.append(conn, cur.lastrowid, event, body)
        return event

    def record(self, event):
        """Store an event that is not tied to a state change (e.g. a denied request)."""
        with self.tx() as c:
            return self._emit(c, event)

    # -- operators -----------------------------------------------------------------
    def create_operator(self, username, role, created_by):
        _slug(username, "username")
        if role not in ROLES:
            raise Invalid(f"role must be one of {ROLES}")
        token = secrets.token_urlsafe(32)
        with self.tx() as c:
            if c.execute("SELECT 1 FROM operators WHERE username=?", (username,)).fetchone():
                raise Conflict(f"operator {username} exists")
            c.execute("INSERT INTO operators VALUES (?,?,?,0,?,?)",
                      (username, role, hash_token(token), events.utc_now(), created_by))
            self._emit(c, events.build("operator.change", actor=created_by, target=f"operator:{username}",
                                       action="create", decision="Allow", reason=f"role {role}"))
        return token

    def disable_operator(self, username, by):
        with self.tx() as c:
            if not c.execute("UPDATE operators SET disabled=1 WHERE username=?", (username,)).rowcount:
                raise NotFound(f"operator {username}")
            self._emit(c, events.build("operator.change", actor=by, target=f"operator:{username}",
                                       action="disable", decision="Allow", reason="disabled"))

    def operator_for_token(self, token):
        row = self.conn.execute("SELECT * FROM operators WHERE token_hash=? AND disabled=0",
                                (hash_token(token),)).fetchone()
        return dict(row) if row else None

    def has_operators(self):
        return self.conn.execute("SELECT 1 FROM operators LIMIT 1").fetchone() is not None

    def list_operators(self):
        return [{k: r[k] for k in ("username", "role", "disabled", "created_at", "created_by")}
                for r in self.conn.execute("SELECT * FROM operators ORDER BY username")]

    # -- customers -----------------------------------------------------------------
    def create_customer(self, cid, name, by):
        _slug(cid, "customer id")
        if not name or len(name) > 200:
            raise Invalid("name is required (max 200 chars)")
        with self.tx() as c:
            if c.execute("SELECT 1 FROM customers WHERE id=?", (cid,)).fetchone():
                raise Conflict(f"customer {cid} exists")
            c.execute("INSERT INTO customers VALUES (?,?,'active',?,?)", (cid, name, events.utc_now(), by))
            self._emit(c, events.build("customer.change", actor=by, target=f"customer:{cid}", action="create",
                                       decision="Allow", reason="customer created", customer_id=cid))
        return self.get_customer(cid)

    def get_customer(self, cid):
        row = self.conn.execute("SELECT * FROM customers WHERE id=?", (cid,)).fetchone()
        if not row:
            raise NotFound(f"customer {cid}")
        return dict(row)

    def list_customers(self):
        return [dict(r) for r in self.conn.execute("SELECT * FROM customers ORDER BY id")]

    def set_customer_status(self, cid, status, by):
        if status not in ("active", "disabled"):
            raise Invalid("status must be active or disabled")
        with self.tx() as c:
            if not c.execute("SELECT 1 FROM customers WHERE id=?", (cid,)).fetchone():
                raise NotFound(f"customer {cid}")
            if status == "disabled" and c.execute(
                    "SELECT 1 FROM operations WHERE customer_id=? AND status='active'", (cid,)).fetchone():
                raise Conflict("close the customer's active operations first")
            c.execute("UPDATE customers SET status=? WHERE id=?", (status, cid))
            self._emit(c, events.build("customer.change", actor=by, target=f"customer:{cid}", action=status,
                                       decision="Allow", reason=f"customer {status}", customer_id=cid))
        return self.get_customer(cid)

    # -- operations ----------------------------------------------------------------
    def create_operation(self, cid, name, starts_at, ends_at, by):
        _slug(name, "operation name")
        start, end = _parse_time(starts_at, "starts_at"), _parse_time(ends_at, "ends_at")
        if end <= start:
            raise Invalid("ends_at must be after starts_at")
        oid = f"op-{secrets.token_hex(4)}"
        with self.tx() as c:
            cust = c.execute("SELECT status FROM customers WHERE id=?", (cid,)).fetchone()
            if not cust:
                raise NotFound(f"customer {cid}")
            if cust["status"] != "active":
                raise Conflict(f"customer {cid} is disabled")
            if c.execute("SELECT 1 FROM operations WHERE customer_id=? AND name=?", (cid, name)).fetchone():
                raise Conflict(f"operation {name} exists for {cid}")
            c.execute("INSERT INTO operations VALUES (?,?,?,'planned',?,?,?,?)",
                      (oid, cid, name, _iso(start), _iso(end), events.utc_now(), by))
            self._emit(c, events.build("operation.change", actor=by, target=f"operation:{oid}", action="create",
                                       decision="Allow", reason=f"window {_iso(start)}..{_iso(end)}",
                                       customer_id=cid, operation_id=oid))
        return self.get_operation(oid)

    def get_operation(self, oid):
        row = self.conn.execute("SELECT * FROM operations WHERE id=?", (oid,)).fetchone()
        if not row:
            raise NotFound(f"operation {oid}")
        return dict(row)

    def list_operations(self, cid=None):
        q, args = "SELECT * FROM operations", ()
        if cid:
            q, args = q + " WHERE customer_id=?", (cid,)
        return [dict(r) for r in self.conn.execute(q + " ORDER BY created_at", args)]

    def activate_operation(self, oid, by, now=None):
        now = now or datetime.now(timezone.utc)
        with self.tx() as c:
            op = c.execute("SELECT o.*, c.status AS cstatus FROM operations o JOIN customers c "
                           "ON c.id=o.customer_id WHERE o.id=?", (oid,)).fetchone()
            if not op:
                raise NotFound(f"operation {oid}")
            if op["status"] != "planned":
                raise Conflict(f"operation is {op['status']}, only planned operations can be activated")
            if op["cstatus"] != "active":
                raise Conflict("customer is disabled")
            if not (_parse_time(op["starts_at"], "") <= now < _parse_time(op["ends_at"], "")):
                raise Conflict("current time is outside the operation window")
            c.execute("UPDATE operations SET status='active' WHERE id=?", (oid,))
            self._emit(c, events.build("operation.change", actor=by, target=f"operation:{oid}", action="activate",
                                       decision="Allow", reason="operation activated",
                                       customer_id=op["customer_id"], operation_id=oid))
        return self.get_operation(oid)

    def close_operation(self, oid, by):
        """Closing retires every agent. Stopping their sandboxes is the Kill Switch's job (stage 9)."""
        with self.tx() as c:
            op = c.execute("SELECT * FROM operations WHERE id=?", (oid,)).fetchone()
            if not op:
                raise NotFound(f"operation {oid}")
            if op["status"] == "closed":
                raise Conflict("operation already closed")
            c.execute("UPDATE operations SET status='closed' WHERE id=?", (oid,))
            retired = c.execute("UPDATE agents SET status='retired' WHERE operation_id=? AND status='registered'",
                                (oid,)).rowcount
            self._emit(c, events.build("operation.change", actor=by, target=f"operation:{oid}", action="close",
                                       decision="Allow", reason=f"operation closed, {retired} agents retired",
                                       customer_id=op["customer_id"], operation_id=oid))
        return self.get_operation(oid)

    # -- agents --------------------------------------------------------------------
    def register_agent(self, oid, name, role, by):
        _slug(name, "agent name")
        if role not in AGENT_ROLES:
            raise Invalid(f"role must be one of {AGENT_ROLES}")
        aid = f"agt-{secrets.token_hex(4)}"
        with self.tx() as c:
            op = c.execute("SELECT * FROM operations WHERE id=?", (oid,)).fetchone()
            if not op:
                raise NotFound(f"operation {oid}")
            if op["status"] == "closed":
                raise Conflict("operation is closed")
            if c.execute("SELECT 1 FROM agents WHERE operation_id=? AND name=?", (oid, name)).fetchone():
                raise Conflict(f"agent {name} exists in {oid}")
            # One sandbox per agent; the name ties the runtime sandbox to exactly one customer and operation.
            sandbox = f"rl-{oid[3:]}-{name}"
            c.execute("INSERT INTO agents (id, operation_id, name, role, sandbox_name, status, created_at, "
                      "created_by) VALUES (?,?,?,?,?,'registered',?,?)",
                      (aid, oid, name, role, sandbox, events.utc_now(), by))
            self._emit(c, events.build("agent.change", actor=by, target=f"agent:{aid}", action="register",
                                       decision="Allow", reason=f"role {role}, sandbox {sandbox}",
                                       customer_id=op["customer_id"], operation_id=oid))
        return self.get_agent(aid)

    def get_agent(self, aid):
        row = self.conn.execute("SELECT a.*, o.customer_id FROM agents a JOIN operations o ON o.id=a.operation_id "
                                "WHERE a.id=?", (aid,)).fetchone()
        if not row:
            raise NotFound(f"agent {aid}")
        return dict(row)

    def list_agents(self, oid=None):
        q = "SELECT a.*, o.customer_id, o.status AS operation_status FROM agents a JOIN operations o " \
            "ON o.id=a.operation_id"
        args = ()
        if oid:
            q, args = q + " WHERE a.operation_id=?", (oid,)
        return [dict(r) for r in self.conn.execute(q + " ORDER BY a.created_at", args)]

    def retire_agent(self, aid, by):
        agent = self.get_agent(aid)
        with self.tx() as c:
            if not c.execute("UPDATE agents SET status='retired' WHERE id=? AND status='registered'", (aid,)).rowcount:
                raise Conflict("agent already retired")
            self._emit(c, events.build("agent.change", actor=by, target=f"agent:{aid}", action="retire",
                                       decision="Allow", reason="agent retired", customer_id=agent["customer_id"],
                                       operation_id=agent["operation_id"]))
        return self.get_agent(aid)

    def set_agent_runtime(self, aid, sandbox_id, providers):
        """Record the OpenShell sandbox id and attached providers of a provisioned agent."""
        with self.tx() as c:
            c.execute("UPDATE agents SET sandbox_id=?, providers=? WHERE id=?",
                      (sandbox_id, json.dumps(list(providers)), aid))

    # -- events --------------------------------------------------------------------
    def list_events(self, customer_id=None, operation_id=None, limit=500, customers=None):
        """customers: restrict to these customer ids (customer-scoped operators); None = no restriction."""
        q, args = "SELECT seq, body FROM events WHERE 1=1", []
        if customers is not None:
            q += f" AND customer_id IN ({','.join('?' * len(customers)) or 'NULL'})"
            args.extend(customers)
        if customer_id:
            q += " AND customer_id=?"
            args.append(customer_id)
        if operation_id:
            q += " AND operation_id=?"
            args.append(operation_id)
        q += " ORDER BY seq DESC LIMIT ?"
        args.append(min(max(int(limit), 1), 5000))
        out = []
        for r in self.conn.execute(q, args):
            body = json.loads(r["body"])
            out.append(body if body != {"redacted": True} else {"redacted": True, "seq": r["seq"]})
        return out
