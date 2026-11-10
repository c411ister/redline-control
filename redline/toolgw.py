"""Tool Gateway (stage 7, REQ-14): logs and authorizes agent tool calls.

The Tool Gateway is a policy decision point for tool calls that agents route through it (MCP or
direct integration). It is not the security boundary: commands and network access that bypass it
are still confined by the sandbox and network layers (TH-29). Every decision is a tool.call event.

Tool policy (per operation, versioned):
  {
    "targets": ["198.51.100.20/32", "in.lab.test"],      # until stage 8 supplies the approved scope
    "tools": {
      "nmap": {"forbidden_args": ["-sU", "--script"], "max_per_minute": 10, "requires_targets": true},
      "curl": {"forbidden_args": ["-X\\s*DELETE"], "max_per_minute": 30}
    }
  }
Unknown tools are denied. forbidden_args are regular expressions matched against the joined argv
(RoE-forbidden methods, TH-34). Every declared target, and every IP, CIDR or URL found in argv,
must be inside the targets list.
"""
import ipaddress
import json
import re
import secrets
import time
from urllib.parse import urlparse

from . import events
from .store import Conflict, Invalid, NotFound, hash_token

TOOL_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
MAX_ARGV, MAX_ARG_LEN = 64, 512
BROADEST_PREFIX = {4: 16, 6: 48}


# ---------------------------------------------------------------- policy validation
def validate_policy(body):
    # scope_version and valid_until are set by the Policy Engine when the policy comes from a scope.
    if not isinstance(body, dict) or set(body) - {"targets", "tools", "scope_version", "valid_until"}:
        raise Invalid("tool policy must contain only 'targets', 'tools', 'scope_version' and 'valid_until'")
    targets = body.get("targets") or []
    if not isinstance(targets, list) or not targets:
        raise Invalid("targets must be a non-empty list")
    for t in targets:
        _validate_target_spec(t)
    tools = body.get("tools") or {}
    if not isinstance(tools, dict) or not tools:
        raise Invalid("tools must be a non-empty object")
    for name, rule in tools.items():
        if not TOOL_NAME.match(name):
            raise Invalid(f"invalid tool name {name!r}")
        if not isinstance(rule, dict) or set(rule) - {"forbidden_args", "max_per_minute", "requires_targets"}:
            raise Invalid(f"{name}: unknown rule fields")
        for pat in rule.get("forbidden_args", []):
            if not isinstance(pat, str) or len(pat) > 200:
                raise Invalid(f"{name}: forbidden_args must be short strings")
            try:
                re.compile(pat)
            except re.error as e:
                raise Invalid(f"{name}: invalid pattern {pat!r}: {e}")
        mpm = rule.get("max_per_minute", 60)
        if not isinstance(mpm, int) or not 1 <= mpm <= 600:
            raise Invalid(f"{name}: max_per_minute must be 1..600")
    return body


def _validate_target_spec(t):
    if not isinstance(t, str):
        raise Invalid("targets must be strings")
    try:
        net = ipaddress.ip_network(t, strict=False)
    except ValueError:
        if not HOSTNAME.match(t.lower()):
            raise Invalid(f"target {t!r} is neither an IP/CIDR nor an exact hostname (no wildcards)")
        return
    if net.prefixlen < BROADEST_PREFIX[net.version]:
        raise Invalid(f"target {t} is broader than /{BROADEST_PREFIX[net.version]}")


# ---------------------------------------------------------------- target matching
def _host_of(value):
    """Return (kind, value) for something that names a network destination, or None."""
    v = value.strip()
    if "://" in v:
        host = urlparse(v).hostname
        return ("host", host) if host else None
    try:
        return ("net", ipaddress.ip_network(v, strict=False))
    except ValueError:
        pass
    if ":" in v and v.count(":") == 1:            # host:port
        v = v.split(":")[0]
        try:
            return ("net", ipaddress.ip_network(v, strict=False))
        except ValueError:
            pass
    return ("host", v.lower()) if HOSTNAME.match(v.lower()) else None


def _allowed(found, targets):
    kind, val = found
    nets = []
    names = set()
    for t in targets:
        try:
            nets.append(ipaddress.ip_network(t, strict=False))
        except ValueError:
            names.add(t.lower())
    if kind == "host":
        try:
            val = ipaddress.ip_network(val, strict=False)
            kind = "net"
        except ValueError:
            return val in names
    return any(val.version == n.version and val.subnet_of(n) for n in nets)


def _argv_destinations(argv):
    """IPs, CIDRs and URLs in argv. Bare hostnames are only checked when declared as targets."""
    found = []
    for a in argv:
        for token in re.split(r"[\s,=]+", a):
            if not token or token.startswith("-"):
                continue
            hit = _host_of(token)
            if hit and (hit[0] == "net" or "://" in token):
                found.append((token, hit))
    return found


def _scope_label(pol):
    """scope_version recorded with a decision: the scope version if the policy came from a scope."""
    if pol is None:
        return "none"
    sv = pol["policy"].get("scope_version")
    return f"v{sv}" if sv else f"tool-policy-v{pol['version']}"


# ---------------------------------------------------------------- gateway
class ToolGateway:
    def __init__(self, store):
        self.store = store
        self.conn = store.conn

    # operator side --------------------------------------------------------------
    def set_policy(self, oid, body, by):
        validate_policy(body)
        op = self.store.get_operation(oid)
        with self.store.tx() as c:
            row = c.execute("SELECT COALESCE(MAX(version), 0) AS v FROM tool_policies WHERE operation_id=?",
                            (oid,)).fetchone()
            version = row["v"] + 1
            c.execute("INSERT INTO tool_policies VALUES (?,?,?,?,?)",
                      (oid, version, json.dumps(body, sort_keys=True), events.utc_now(), by))
            self.store._emit(c, events.build("policy.change", actor=by, target=f"tool-policy:{oid}",
                                             action="set", decision="Allow", reason=f"tool policy v{version}",
                                             customer_id=op["customer_id"], operation_id=oid,
                                             policy_id=f"tool-policy:{oid}", details={"version": version}))
        return {"operation_id": oid, "version": version, "policy": body}

    def get_policy(self, oid, version=None):
        if version is None:
            row = self.conn.execute("SELECT * FROM tool_policies WHERE operation_id=? ORDER BY version DESC LIMIT 1",
                                    (oid,)).fetchone()
        else:
            row = self.conn.execute("SELECT * FROM tool_policies WHERE operation_id=? AND version=?",
                                    (oid, version)).fetchone()
        if not row:
            raise NotFound(f"no tool policy for {oid}")
        return {"operation_id": oid, "version": row["version"], "policy": json.loads(row["body"])}

    def issue_token(self, aid, by):
        agent = self.store.get_agent(aid)
        if agent["status"] != "registered":
            raise Conflict("agent is retired")
        token = "rlat_" + secrets.token_urlsafe(32)
        with self.store.tx() as c:
            c.execute("INSERT OR REPLACE INTO agent_tokens VALUES (?,?,?,?)",
                      (aid, hash_token(token), events.utc_now(), by))
            self.store._emit(c, events.build("agent.change", actor=by, target=f"agent:{aid}",
                                             action="issue-tool-token", decision="Allow",
                                             reason="tool gateway token issued (replaces previous)",
                                             customer_id=agent["customer_id"], operation_id=agent["operation_id"]))
        return token

    # agent side -----------------------------------------------------------------
    def agent_for_token(self, token):
        row = self.conn.execute("SELECT agent_id FROM agent_tokens WHERE token_hash=?",
                                (hash_token(token),)).fetchone()
        return self.store.get_agent(row["agent_id"]) if row else None

    def authorize(self, agent, tool, argv, targets, now=None):
        now = now or time.time()
        call_id = "tc-" + secrets.token_hex(6)
        # The policy version is fixed before deciding, so denials record it too.
        try:
            pol = self.get_policy(agent["operation_id"])
        except NotFound:
            pol = None
        version = pol["version"] if pol else None
        decision = "Deny"
        try:
            reason = self._decide(agent, tool, argv, targets, now, pol)
            decision = "Allow"
        except Invalid as e:
            reason = str(e)
        request = {"tool": tool, "argv": argv, "targets": targets}
        with self.store.tx() as c:
            c.execute("INSERT INTO tool_calls VALUES (?,?,?,?,?,?,?,?,?)",
                      (call_id, agent["id"], agent["operation_id"], tool[:32], json.dumps(request), decision,
                       reason, version, now))
            self.store._emit(c, events.build(
                "tool.call", actor=agent["id"], target=",".join(targets)[:200] or tool[:32],
                action=f"call {tool[:32]}", decision=decision, reason=reason,
                customer_id=agent["customer_id"], operation_id=agent["operation_id"], source="tool-gateway",
                policy_id=f"tool-policy:{agent['operation_id']}",
                scope_version=_scope_label(pol),
                details={"call_id": call_id, "tool": tool[:32], "argv": [a[:200] for a in argv[:MAX_ARGV]]}))
        return {"call_id": call_id, "decision": decision.lower(), "reason": reason}

    def _decide(self, agent, tool, argv, targets, now, pol):
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise Invalid("argv must be a list of strings")
        if len(argv) > MAX_ARGV or any(len(a) > MAX_ARG_LEN for a in argv):
            raise Invalid("argv too long")
        if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
            raise Invalid("targets must be a list of strings")
        op = self.store.get_operation(agent["operation_id"])
        cust = self.store.get_customer(agent["customer_id"])
        if agent["status"] != "registered" or op["status"] != "active" or cust["status"] != "active":
            raise Invalid("agent, operation or customer is not active")
        iso_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        if not (op["starts_at"] <= iso_now < op["ends_at"]):
            raise Invalid("outside the operation window")
        if pol is None:
            raise Invalid("no tool policy for this operation (default deny)")
        until = pol["policy"].get("valid_until")
        if until and iso_now >= until:
            raise Invalid("scope validity has ended")
        rule = pol["policy"]["tools"].get(tool)
        if rule is None:
            raise Invalid(f"tool {tool!r} is not allowed by the tool policy")
        joined = " ".join(argv)
        for pat in rule.get("forbidden_args", []):
            if re.search(pat, joined):
                raise Invalid(f"forbidden by RoE rule {pat!r}")
        allowed = pol["policy"]["targets"]
        if rule.get("requires_targets") and not targets:
            raise Invalid(f"{tool} requires declared targets")
        for t in targets:
            found = _host_of(t)
            if not found or not _allowed(found, allowed):
                raise Invalid(f"target {t!r} is out of scope")
        for token, found in _argv_destinations(argv):
            if not _allowed(found, allowed):
                raise Invalid(f"argv destination {token!r} is out of scope")
        limit = rule.get("max_per_minute", 60)
        recent = self.conn.execute("SELECT COUNT(*) AS n FROM tool_calls WHERE agent_id=? AND tool=? "
                                   "AND decision='Allow' AND ts > ?", (agent["id"], tool, now - 60)).fetchone()["n"]
        if recent >= limit:
            raise Invalid(f"rate limit {limit}/min reached for {tool}")
        return f"allowed by tool policy v{pol['version']}"

    def report(self, agent, call_id, exit_code, summary):
        row = self.conn.execute("SELECT * FROM tool_calls WHERE id=? AND agent_id=?", (call_id, agent["id"])).fetchone()
        if not row:
            raise NotFound(f"tool call {call_id}")
        if row["decision"] != "Allow":
            raise Conflict("result reported for a denied call")
        if not isinstance(exit_code, int):
            raise Invalid("exit_code must be an integer")
        self.store.record(events.build(
            "tool.call", actor=agent["id"], target=row["tool"], action="result", decision="Allow",
            reason=f"exit code {exit_code}", customer_id=agent["customer_id"], operation_id=agent["operation_id"],
            source="tool-gateway", policy_id=f"tool-policy:{agent['operation_id']}",
            scope_version=_scope_label(self.get_policy(agent["operation_id"], row["policy_version"])),
            details={"call_id": call_id, "exit_code": exit_code, "summary": str(summary)[:500]}))
        return {"call_id": call_id, "recorded": True}


# ---------------------------------------------------------------- agent-facing HTTP app
def create_agent_app(store):
    """Separate listener for agents. Only two endpoints; no operator functions."""
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.responses import JSONResponse
    from pydantic import BaseModel, Field

    gw = ToolGateway(store)
    app = FastAPI(title="Redline Tool Gateway", docs_url=None, redoc_url=None, openapi_url=None)

    class CallIn(BaseModel):
        tool: str = Field(max_length=32)
        argv: list = Field(default_factory=list, max_length=MAX_ARGV)
        targets: list = Field(default_factory=list, max_length=32)

    class ResultIn(BaseModel):
        exit_code: int
        summary: str = Field(default="", max_length=500)

    def agent_of(request: Request):
        auth = request.headers.get("authorization", "")
        token = auth[7:] if auth.lower().startswith("bearer ") else ""
        agent = gw.agent_for_token(token) if token else None
        if agent is None:
            store.record(events.build("auth.access", actor="anonymous-agent", target=request.url.path,
                                      action="authenticate", decision="Deny", reason="missing or invalid agent token",
                                      source="tool-gateway"))
            raise HTTPException(401, "agent authentication required")
        return agent

    @app.post("/v1/tool-calls")
    def call(body: CallIn, request: Request):
        res = gw.authorize(agent_of(request), body.tool, body.argv, body.targets)
        return JSONResponse(res, status_code=200 if res["decision"] == "allow" else 403)

    @app.post("/v1/tool-calls/{call_id}/result")
    def result(call_id: str, body: ResultIn, request: Request):
        try:
            return gw.report(agent_of(request), call_id, body.exit_code, body.summary)
        except NotFound as e:
            raise HTTPException(404, str(e))
        except Conflict as e:
            raise HTTPException(409, str(e))

    return app
