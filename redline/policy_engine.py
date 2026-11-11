"""Scope workflow and Policy Engine (stage 8, REQ-03..REQ-07).

draft --approve--> approved --activate--> active --(new version)--> superseded
  \\--reject--> rejected                     \\--(validity ends)--> expired

- Only approved versions reach OpenShell; the approver must differ from the author and must confirm
  the preview hash of exactly the rules that will be applied (REQ-06).
- Broad ranges need an admin approver who acknowledges them (REQ-05).
- After applying, the effective policy of every sandbox is read back and compared with the approved
  scope; any extra or different rule makes the sandbox fail closed (deny-all) (REQ-04, TH-37).
- When the validity window ends, every sandbox of the operation gets the deny-all policy (REQ-07).
"""
import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone

from . import events, policy, scope as scope_mod
from .store import Conflict, Invalid, NotFound
from .toolgw import ToolGateway

DENY_ALL = {}


def platform_endpoints():
    """host:port pairs every sandbox may reach outside the customer's scope (e.g. the Tool Gateway)."""
    raw = os.environ.get("REDLINE_PLATFORM_ENDPOINTS", "")
    return {e.strip() for e in raw.split(",") if e.strip()}


class PolicyEngine:
    def __init__(self, store, cli="openshell", runner=None, platform=None, killswitch=None):
        self.store, self.cli = store, cli
        self.runner = runner or (lambda args: subprocess.run(args, capture_output=True, text=True, timeout=180))
        self.platform = platform_endpoints() if platform is None else set(platform)
        self.toolgw = ToolGateway(store)
        # With a Kill Switch, expiry also cuts established connections immediately (REQ-07 + REQ-01).
        self.killswitch = killswitch

    # ------------------------------------------------------------------ records
    def _row(self, oid, version):
        row = self.store.conn.execute("SELECT * FROM scope_versions WHERE operation_id=? AND version=?",
                                      (oid, version)).fetchone()
        if not row:
            raise NotFound(f"scope v{version} of {oid}")
        return row

    def _public(self, row):
        return {"operation_id": row["operation_id"], "version": row["version"], "status": row["status"],
                "scope": json.loads(row["body"]), "compiled": json.loads(row["compiled"]),
                "preview_hash": row["preview_hash"], "warnings": json.loads(row["warnings"]),
                "created_by": row["created_by"], "approved_by": row["approved_by"],
                "approved_at": row["approved_at"], "activated_at": row["activated_at"]}

    def get(self, oid, version):
        return self._public(self._row(oid, version))

    def list(self, oid):
        self.store.get_operation(oid)
        return [self._public(r) for r in self.store.conn.execute(
            "SELECT * FROM scope_versions WHERE operation_id=? ORDER BY version", (oid,))]

    def active(self, oid):
        row = self.store.conn.execute("SELECT * FROM scope_versions WHERE operation_id=? AND status='active'",
                                      (oid,)).fetchone()
        return self._public(row) if row else None

    def _scope_event(self, op, version, action, decision, reason, by, **details):
        return events.build("scope.change", actor=by, target=f"scope:{op['id']}:v{version}", action=action,
                            decision=decision, reason=reason, customer_id=op["customer_id"],
                            operation_id=op["id"], policy_id=f"scope:{op['id']}", scope_version=f"v{version}",
                            details=details or None)

    # ------------------------------------------------------------------ workflow
    def submit(self, oid, body, by):
        op = self.store.get_operation(oid)
        if op["status"] == "closed":
            raise Conflict("operation is closed")
        scope, warnings = scope_mod.validate(body, op)
        with self.store.tx() as c:
            version = c.execute("SELECT COALESCE(MAX(version), 0) + 1 AS v FROM scope_versions WHERE operation_id=?",
                                (oid,)).fetchone()["v"]
            compiled = scope_mod.compile_scope(scope, version)
            h = scope_mod.preview_hash(scope, compiled)
            c.execute("INSERT INTO scope_versions (operation_id, version, body, compiled, preview_hash, warnings, "
                      "status, created_by, created_at) VALUES (?,?,?,?,?,?,'draft',?,?)",
                      (oid, version, json.dumps(scope, sort_keys=True), json.dumps(compiled, sort_keys=True), h,
                       json.dumps(warnings), by, events.utc_now()))
            self.store._emit(c, self._scope_event(op, version, "submit", "Allow", "scope submitted for approval",
                                                  by, preview_hash=h, warnings=len(warnings)))
        return self.get(oid, version)

    def approve(self, oid, version, by, role, preview_hash, acknowledge_broad=False):
        op = self.store.get_operation(oid)
        row = self._row(oid, version)
        try:
            if row["status"] != "draft":
                raise Conflict(f"scope is {row['status']}, only drafts can be approved")
            if by == row["created_by"]:
                raise Invalid("the approver must be a different person than the author")
            if preview_hash != row["preview_hash"]:
                raise Invalid("preview hash does not match; review the current preview before approving")
            if any(w["code"] == "broad_range" for w in json.loads(row["warnings"])):
                if role != "admin" or not acknowledge_broad:
                    raise Invalid("broad ranges need an admin approver with acknowledge_broad=true")
        except (Conflict, Invalid) as e:
            self.store.record(self._scope_event(op, version, "approve", "Deny", str(e), by))
            raise
        with self.store.tx() as c:
            c.execute("UPDATE scope_versions SET status='approved', approved_by=?, approved_at=? "
                      "WHERE operation_id=? AND version=?", (by, events.utc_now(), oid, version))
            self.store._emit(c, self._scope_event(op, version, "approve", "Allow", "scope approved", by,
                                                  author=row["created_by"], preview_hash=row["preview_hash"]))
        return self.get(oid, version)

    def reject(self, oid, version, by, reason):
        op = self.store.get_operation(oid)
        if self._row(oid, version)["status"] != "draft":
            raise Conflict("only drafts can be rejected")
        with self.store.tx() as c:
            c.execute("UPDATE scope_versions SET status='rejected' WHERE operation_id=? AND version=?", (oid, version))
            self.store._emit(c, self._scope_event(op, version, "reject", "Allow", reason or "rejected", by))
        return self.get(oid, version)

    def activate(self, oid, version, by, now=None):
        now = now or datetime.now(timezone.utc)
        op = self.store.get_operation(oid)
        row = self._row(oid, version)
        sc = json.loads(row["body"])
        try:
            if row["status"] != "approved":
                raise Conflict(f"scope is {row['status']}; only approved scopes can be activated")
            if op["status"] != "active":
                raise Conflict(f"operation is {op['status']}")
            if not (sc["valid_from"] <= scope_mod.iso(now) < sc["valid_until"]):
                raise Conflict("current time is outside the scope validity window")
        except Conflict as e:
            self.store.record(self._scope_event(op, version, "activate", "Deny", str(e), by))
            raise
        compiled = json.loads(row["compiled"])
        with self.store.tx() as c:
            c.execute("UPDATE scope_versions SET status='superseded' WHERE operation_id=? AND status='active'", (oid,))
            c.execute("UPDATE scope_versions SET status='active', activated_at=? WHERE operation_id=? AND version=?",
                      (events.utc_now(), oid, version))
            self.store._emit(c, self._scope_event(op, version, "activate", "Allow", "scope activated", by))
        self.toolgw.set_policy(oid, compiled["tool_policy"], by)
        results = self.apply_to_operation(oid, by)
        return {**self.get(oid, version), "sandboxes": results}

    def expire(self, by="scheduler", now=None):
        """Called periodically: ends every active scope whose validity has passed (REQ-07)."""
        now_s = scope_mod.iso(now or datetime.now(timezone.utc))
        expired = []
        for row in self.store.conn.execute("SELECT * FROM scope_versions WHERE status='active'").fetchall():
            if json.loads(row["body"])["valid_until"] > now_s:
                continue
            op = self.store.get_operation(row["operation_id"])
            with self.store.tx() as c:
                c.execute("UPDATE scope_versions SET status='expired' WHERE operation_id=? AND version=?",
                          (row["operation_id"], row["version"]))
                self.store._emit(c, self._scope_event(op, row["version"], "expire", "Allow",
                                                      "scope validity ended; egress denied", by))
            cut = None
            if self.killswitch is not None:
                agents = [a["id"] for a in self.store.list_agents(row["operation_id"]) if a["status"] == "registered"]
                cut = self.killswitch.kill_agents(agents, by, mode="network", reason="scope expired")
            results = self.apply_to_operation(row["operation_id"], by)
            if cut is not None:
                for a in self.store.list_agents(row["operation_id"]):
                    if a["status"] == "registered" and a.get("sandbox_id"):
                        self.killswitch.helper("restore", a["sandbox_id"])
            expired.append({"operation_id": row["operation_id"], "version": row["version"], "sandboxes": results})
        return expired

    # ------------------------------------------------------------------ policy engine
    def network_policies_for(self, oid):
        act = self.active(oid)
        return act["compiled"]["network_policies"] if act else DENY_ALL

    def apply_to_operation(self, oid, by):
        results = []
        for agent in self.store.list_agents(oid):
            if agent["status"] == "registered":
                results.append(self.apply(agent, by))
        return results

    def apply(self, agent, by):
        """Push the operation's current network rules to one sandbox and verify what is in force."""
        act = self.active(agent["operation_id"])
        rules = act["compiled"]["network_policies"] if act else DENY_ALL
        version = f"v{act['version']}" if act else "none"
        rc, err = self._set(agent["sandbox_name"], rules)
        if rc == "absent":
            return {"sandbox": agent["sandbox_name"], "status": "not_running"}
        if rc != 0:
            self._policy_event(agent, "Deny", f"policy set failed: {err}", by, version)
            return {"sandbox": agent["sandbox_name"], "status": "failed", "error": err}
        problems = self.verify(agent["sandbox_name"], rules)
        if problems:
            self._set(agent["sandbox_name"], DENY_ALL)
            self._policy_event(agent, "Deny-FailClosed", "; ".join(problems)[:500], by, version,
                               problems=problems)
            return {"sandbox": agent["sandbox_name"], "status": "fail_closed", "problems": problems}
        self._policy_event(agent, "Allow", "effective policy matches the approved scope", by, version)
        return {"sandbox": agent["sandbox_name"], "status": "applied", "scope_version": version}

    def _policy_event(self, agent, decision, reason, by, version, **details):
        self.store.record(events.build("policy.change", actor=by, target=f"sandbox:{agent['sandbox_name']}",
                                       action="apply", decision=decision, reason=reason,
                                       customer_id=agent["customer_id"], operation_id=agent["operation_id"],
                                       source="policy-engine", policy_id=f"scope:{agent['operation_id']}",
                                       scope_version=version, details=details or None))

    def _set(self, sandbox, rules):
        pol = policy.build(rules)
        problems = policy.lint(pol)
        if problems:
            raise Invalid("policy rejected: " + "; ".join(problems))
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write(policy.render(pol))
            path = f.name
        try:
            p = self.runner([self.cli, "policy", "set", sandbox, "--policy", path, "--yes", "--wait"])
        finally:
            os.unlink(path)
        out = ((p.stderr or "") + (p.stdout or "")).strip()
        if p.returncode != 0 and "not found" in out.lower():
            return "absent", out
        return p.returncode, out[-300:]

    def effective(self, sandbox):
        p = self.runner([self.cli, "policy", "get", sandbox, "--full", "-o", "json"])
        if p.returncode != 0:
            raise RuntimeError(f"policy get failed: {(p.stderr or p.stdout).strip()[-200:]}")
        return json.loads(p.stdout)["policy"]

    def verify(self, sandbox, rules):
        """Compare the effective policy with the approved rules (REQ-04). Returns a list of problems."""
        try:
            eff = self.effective(sandbox)
        except (RuntimeError, ValueError, KeyError) as e:
            return [f"cannot read effective policy: {e}"]
        problems = []
        if eff.get("landlock", {}).get("compatibility") != "hard_requirement":
            problems.append("landlock is not hard_requirement")
        expected = {name: _norm_rule(r) for name, r in policy.render_rules(rules).items()}
        actual = eff.get("network_policies") or {}
        for name, rule in actual.items():
            if name.startswith("_provider_"):
                for ep in rule.get("endpoints") or []:
                    hp = f"{ep.get('host')}:{ep.get('port')}"
                    if hp not in self.platform and not _endpoint_in_rules(ep, rules):
                        problems.append(f"provider rule {name} reaches {hp}, outside scope and platform")
                continue
            if name not in expected:
                problems.append(f"unexpected rule {name}")
            elif _norm_rule(rule) != expected[name]:
                problems.append(f"rule {name} differs from the approved scope")
        for name in expected:
            if name not in actual:
                problems.append(f"approved rule {name} is missing")
        return problems


def _norm_rule(rule):
    eps = []
    for ep in rule.get("endpoints") or []:
        ports = ep.get("ports") or ([ep["port"]] if "port" in ep else [])
        eps.append(json.dumps({"host": ep.get("host"), "ports": sorted(ports),
                               "allowed_ips": sorted(ep.get("allowed_ips") or []), "tls": ep.get("tls"),
                               "enforcement": ep.get("enforcement")}, sort_keys=True))
    bins = sorted((b.get("path") if isinstance(b, dict) else b) for b in rule.get("binaries") or [])
    return {"endpoints": sorted(eps), "binaries": bins}


def _endpoint_in_rules(ep, rules):
    port = ep.get("port")
    for rule in rules.values():
        for allowed in rule.get("endpoints") or []:
            ports = allowed.get("ports") or [allowed.get("port")]
            if allowed.get("host") == ep.get("host") and port in ports:
                return True
    return False
