#!/usr/bin/env python3
"""Stage 8: scope validation, approval workflow, compilation, Policy Engine verification and expiry."""
import copy
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "schema"))

from fastapi.testclient import TestClient  # noqa: E402

from redline import policy  # noqa: E402
from redline.api import create_app  # noqa: E402
from redline.db import connect  # noqa: E402
from redline.enforcement import OpenShellEnforcer  # noqa: E402
from redline.policy_engine import PolicyEngine  # noqa: E402
from redline.scope import compile_scope, validate  # noqa: E402
from redline.store import Conflict, Invalid, Store  # noqa: E402
from redline.toolgw import ToolGateway  # noqa: E402
from validate import VALIDATOR  # noqa: E402

NOW = datetime.now(timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def scope_body(**over):
    body = {
        "targets": [{"name": "web", "hosts": ["in.lab.test"], "ips": ["198.51.100.20/32"], "ports": [8080]},
                    {"name": "raw", "ips": ["198.51.100.16/29"], "ports": [9000, 9001]}],
        "binaries": ["/usr/bin/curl", "/usr/bin/nmap"],
        "tools": {"nmap": {"forbidden_args": ["-sU"], "requires_targets": True}},
        "forbidden_args": ["--script"],
        "valid_from": iso(NOW - timedelta(minutes=30)),
        "valid_until": iso(NOW + timedelta(days=1)),
    }
    body.update(over)
    return body


class FakeOpenShell:
    """policy set / policy get against an in-memory map; can inject rules to simulate drift."""

    def __init__(self):
        self.policies, self.inject, self.calls = {}, {}, []

    def __call__(self, args):
        if args[1:] == ["--version"]:
            return subprocess.CompletedProcess(args, 0, "openshell 0.1.7\n", "")
        self.calls.append(args)
        if args[1:3] == ["policy", "set"]:
            name = args[3]
            if name not in self.policies:
                return subprocess.CompletedProcess(args, 1, "", "sandbox not found")
            self.policies[name] = json.loads(Path(args[args.index("--policy") + 1]).read_text())
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[1:3] == ["policy", "get"]:
            pol = copy.deepcopy(self.policies[args[3]])
            pol["network_policies"].update(self.inject.get(args[3], {}))
            return subprocess.CompletedProcess(args, 0, json.dumps({"policy": pol}), "")
        if args[1:3] == ["sandbox", "create"]:
            self.policies[args[args.index("--name") + 1]] = json.loads(
                Path(args[args.index("--policy") + 1]).read_text())
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[1:3] == ["sandbox", "get"]:
            return subprocess.CompletedProcess(args, 0, "Sandbox:\n\n  Id: 00000000-0000-4000-8000-000000000001\n", "")
        raise AssertionError(args)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "cp.db")
        self.store = Store(connect(self.db))
        self.fake = FakeOpenShell()
        self.engine = PolicyEngine(self.store, runner=self.fake, platform={"10.0.2.15:8701"})
        self.store.create_customer("acme", "ACME", "t")
        op = self.store.create_operation("acme", "op-1", iso(NOW - timedelta(hours=1)), iso(NOW + timedelta(days=2)),
                                         "t")
        self.op = self.store.activate_operation(op["id"], "t")
        self.agent = self.store.register_agent(self.op["id"], "recon-1", "recon", "t")
        self.enf = OpenShellEnforcer(self.store, runner=self.fake, engine=self.engine)

    def tearDown(self):
        self.tmp.cleanup()

    def approved(self, body=None, author="operator:bob", approver="operator:carol", role="operator", ack=False):
        sc = self.engine.submit(self.op["id"], body or scope_body(), author)
        return self.engine.approve(self.op["id"], sc["version"], approver, role, sc["preview_hash"], ack)

    def events(self, etype):
        return [e for e in self.store.list_events(limit=5000) if e["event_type"] == etype]


class ValidationTests(Base):
    def test_rejected_inputs(self):
        t = scope_body()["targets"][0]
        bad = {
            "missing ips": [{**t, "ips": []}],
            "whole internet": [{**t, "ips": ["0.0.0.0/0"]}],
            "broader than /16": [{**t, "ips": ["10.0.0.0/8"]}],
            "loopback": [{**t, "ips": ["127.0.0.1"]}],
            "link-local / metadata": [{**t, "ips": ["169.254.169.254"]}],
            "wildcard host": [{**t, "hosts": ["*.lab.test"]}],
            "no ports": [{**t, "ports": []}],
            "bad port": [{**t, "ports": [70000]}],
            "passthrough without reason": [{**t, "tls": "passthrough"}],
            "unknown field": [{**t, "color": "red"}],
            "duplicate names": [t, t],
        }
        for what, targets in bad.items():
            with self.assertRaises(Invalid, msg=what):
                validate(scope_body(targets=targets), self.op)
        for what, over in {"binary glob": {"binaries": ["/usr/bin/*"]},
                           "relative binary": {"binaries": ["curl"]},
                           "window outside operation": {"valid_until": iso(NOW + timedelta(days=30))},
                           "reversed window": {"valid_until": iso(NOW - timedelta(days=1))},
                           "bad tool regex": {"forbidden_args": ["("]}}.items():
            with self.assertRaises(Invalid, msg=what):
                validate(scope_body(**over), self.op)

    def test_warnings(self):
        t = scope_body()["targets"][0]
        _, w = validate(scope_body(targets=[{**t, "ips": ["198.51.96.0/20"]}]), self.op)
        self.assertEqual([x["code"] for x in w], ["broad_range"])
        _, w = validate(scope_body(targets=[{**t, "ips": ["10.20.30.0/24"]}]), self.op)
        self.assertEqual([x["code"] for x in w], ["private_range"])
        # documentation and other public ranges are not flagged as private
        self.assertEqual(validate(scope_body(), self.op)[1], [])

    def test_compile(self):
        sc, _ = validate(scope_body(), self.op)
        c = compile_scope(sc, 3)
        eps = c["network_policies"]["scope"]["endpoints"]
        self.assertIn({"host": "in.lab.test", "port": 8080, "allowed_ips": ["198.51.100.20/32"],
                       "enforcement": "enforce"}, eps)
        self.assertIn({"ports": [9000, 9001], "allowed_ips": ["198.51.100.16/29"], "enforcement": "enforce"}, eps)
        self.assertTrue(all("allowed_ips" in e for e in eps))
        self.assertEqual(policy.lint(policy.build(c["network_policies"])), [])
        tp = c["tool_policy"]
        self.assertEqual(tp["scope_version"], 3)
        self.assertEqual(tp["tools"]["nmap"]["forbidden_args"], ["-sU", "--script"])
        passthrough = scope_body(targets=[{"name": "tls", "hosts": ["in.lab.test"], "ips": ["198.51.100.20"],
                                           "ports": [8443], "tls": "passthrough", "justification": "private CA"}])
        c = compile_scope(validate(passthrough, self.op)[0], 1)
        rendered = policy.render(policy.build(c["network_policies"]))
        self.assertIn('"tls": "skip"', rendered)
        self.assertNotIn("private CA", rendered)


class WorkflowTests(Base):
    def test_four_eyes_and_preview(self):
        sc = self.engine.submit(self.op["id"], scope_body(), "operator:bob")
        self.assertEqual(sc["status"], "draft")
        with self.assertRaises(Invalid):
            self.engine.approve(self.op["id"], 1, "operator:bob", "operator", sc["preview_hash"])
        with self.assertRaises(Invalid):
            self.engine.approve(self.op["id"], 1, "operator:carol", "operator", "0" * 64)
        with self.assertRaises(Conflict):
            self.engine.activate(self.op["id"], 1, "operator:bob")
        self.assertEqual(self.fake.calls, [])
        ok = self.engine.approve(self.op["id"], 1, "operator:carol", "operator", sc["preview_hash"])
        self.assertEqual((ok["status"], ok["approved_by"]), ("approved", "operator:carol"))
        denied = [e for e in self.events("scope.change") if e["decision"] == "Deny"]
        self.assertEqual(len(denied), 3)

    def test_broad_range_needs_admin_acknowledgement(self):
        t = scope_body()["targets"][0]
        body = scope_body(targets=[{**t, "ips": ["198.51.96.0/20"]}])
        sc = self.engine.submit(self.op["id"], body, "operator:bob")
        for role, ack in (("operator", True), ("admin", False)):
            with self.assertRaises(Invalid):
                self.engine.approve(self.op["id"], sc["version"], "operator:carol", role, sc["preview_hash"], ack)
        self.engine.approve(self.op["id"], sc["version"], "operator:alice", "admin", sc["preview_hash"], True)

    def test_reject_and_immutability(self):
        sc = self.engine.submit(self.op["id"], scope_body(), "operator:bob")
        self.engine.reject(self.op["id"], sc["version"], "operator:carol", "too broad")
        with self.assertRaises(Conflict):
            self.engine.approve(self.op["id"], sc["version"], "operator:carol", "operator", sc["preview_hash"])
        conn = sqlite3.connect(self.db)
        for sql in ("UPDATE scope_versions SET body='{}'", "UPDATE scope_versions SET preview_hash='x'",
                    "DELETE FROM scope_versions"):
            with self.assertRaises(sqlite3.IntegrityError, msg=sql):
                conn.execute(sql)
        conn.close()

    def test_scope_events_carry_version(self):
        self.approved()
        for e in self.events("scope.change"):
            self.assertEqual(e["scope_version"], "v1")
            self.assertEqual([x.message for x in VALIDATOR.iter_errors(e)], [])


class PolicyEngineTests(Base):
    def provision(self):
        return self.enf.provision(self.agent["id"], "t")

    def test_no_active_scope_means_deny_all(self):
        self.provision()
        self.assertEqual(self.fake.policies[self.agent["sandbox_name"]]["network_policies"], {})

    def test_activation_applies_and_verifies(self):
        self.provision()
        sc = self.approved()
        res = self.engine.activate(self.op["id"], sc["version"], "operator:bob")
        self.assertEqual(res["sandboxes"][0]["status"], "applied")
        rules = self.fake.policies[self.agent["sandbox_name"]]["network_policies"]
        self.assertEqual(rules["scope"]["name"], "scope-v1")
        applied = [e for e in self.events("policy.change") if e["decision"] == "Allow" and e["action"] == "apply"]
        self.assertEqual(applied[0]["scope_version"], "v1")
        self.assertEqual(ToolGateway(self.store).get_policy(self.op["id"])["policy"]["scope_version"], 1)

    def test_new_sandbox_gets_active_scope(self):
        self.engine.activate(self.op["id"], self.approved()["version"], "operator:bob")
        self.provision()
        self.assertIn("scope", self.fake.policies[self.agent["sandbox_name"]]["network_policies"])

    def test_drift_fails_closed(self):
        self.provision()
        self.fake.inject[self.agent["sandbox_name"]] = {
            "extra": {"endpoints": [{"host": "203.0.113.50", "port": 80}], "binaries": [{"path": "/usr/bin/curl"}]}}
        res = self.engine.activate(self.op["id"], self.approved()["version"], "operator:bob")
        self.assertEqual(res["sandboxes"][0]["status"], "fail_closed")
        self.assertEqual(self.fake.policies[self.agent["sandbox_name"]]["network_policies"], {})
        self.assertTrue(any(e["decision"] == "Deny-FailClosed" for e in self.events("policy.change")))

    def test_provider_rules(self):
        self.provision()
        name = self.agent["sandbox_name"]
        self.fake.inject[name] = {"_provider_toolgw": {"endpoints": [{"host": "10.0.2.15", "port": 8701}]},
                                  "_provider_api": {"endpoints": [{"host": "in.lab.test", "port": 8080}]}}
        self.assertEqual(self.engine.activate(self.op["id"], self.approved()["version"], "operator:bob")
                         ["sandboxes"][0]["status"], "applied")
        self.fake.inject[name] = {"_provider_evil": {"endpoints": [{"host": "203.0.113.50", "port": 443}]}}
        self.assertEqual(self.engine.apply(self.store.get_agent(self.agent["id"]), "t")["status"], "fail_closed")

    def test_provision_fails_closed_on_drift(self):
        self.engine.activate(self.op["id"], self.approved()["version"], "operator:bob")
        self.fake.inject[self.agent["sandbox_name"]] = {
            "extra": {"endpoints": [{"host": "203.0.113.50", "port": 80}], "binaries": [{"path": "/usr/bin/curl"}]}}
        with self.assertRaises(RuntimeError):
            self.provision()
        self.assertEqual(self.fake.policies[self.agent["sandbox_name"]]["network_policies"], {})

    def test_supersede(self):
        self.provision()
        self.engine.activate(self.op["id"], self.approved()["version"], "operator:bob")
        t = scope_body()["targets"][1]
        v2 = self.approved(scope_body(targets=[t]))
        self.engine.activate(self.op["id"], v2["version"], "operator:bob")
        self.assertEqual([s["status"] for s in self.engine.list(self.op["id"])], ["superseded", "active"])
        self.assertEqual(self.fake.policies[self.agent["sandbox_name"]]["network_policies"]["scope"]["name"],
                         "scope-v2")

    def test_activation_outside_validity(self):
        body = scope_body(valid_from=iso(NOW + timedelta(hours=1)), valid_until=iso(NOW + timedelta(hours=2)))
        with self.assertRaises(Conflict):
            self.engine.activate(self.op["id"], self.approved(body)["version"], "operator:bob")

    def test_expiry_denies_egress_and_tools(self):
        self.provision()
        self.engine.activate(self.op["id"], self.approved()["version"], "operator:bob")
        self.assertEqual(self.engine.expire(now=NOW + timedelta(hours=1)), [])
        done = self.engine.expire(now=NOW + timedelta(days=1, minutes=1))
        self.assertEqual(done[0]["version"], 1)
        self.assertEqual(self.engine.list(self.op["id"])[0]["status"], "expired")
        self.assertEqual(self.fake.policies[self.agent["sandbox_name"]]["network_policies"], {})
        gw = ToolGateway(self.store)
        res = gw.authorize(self.store.get_agent(self.agent["id"]), "nmap", ["198.51.100.20"], ["198.51.100.20"],
                           now=(NOW + timedelta(days=1, minutes=1)).timestamp())
        self.assertIn("scope validity has ended", res["reason"])
        self.assertTrue(any(e["action"] == "expire" for e in self.events("scope.change")))


class ApiTests(Base):
    def test_workflow_over_http(self):
        admin = self.store.create_operator("alice", "admin", "t")
        bob = self.store.create_operator("bob", "operator", "t")
        carol = self.store.create_operator("carol", "operator", "t")
        dave = self.store.create_operator("dave", "auditor", "t")
        api = TestClient(create_app(self.db, engine_runner=self.fake))
        h = lambda t: {"Authorization": f"Bearer {t}"}  # noqa: E731
        oid = self.op["id"]
        r = api.post(f"/operations/{oid}/scopes", json=scope_body(), headers=h(bob))
        self.assertEqual(r.status_code, 201)
        ph = r.json()["preview_hash"]
        self.assertEqual(api.post(f"/operations/{oid}/scopes/1/approve", json={"preview_hash": ph},
                                  headers=h(dave)).status_code, 403)
        self.assertEqual(api.post(f"/operations/{oid}/scopes/1/approve", json={"preview_hash": ph},
                                  headers=h(bob)).status_code, 422)
        self.assertEqual(api.post(f"/operations/{oid}/scopes/1/approve", json={"preview_hash": ph},
                                  headers=h(carol)).json()["status"], "approved")
        self.assertEqual(api.post(f"/operations/{oid}/scopes/1/activate", headers=h(admin)).json()["status"], "active")
        self.assertEqual(api.post(f"/operations/{oid}/scopes", json=scope_body(targets=[{"ips": ["0.0.0.0/0"],
                                  "ports": [80]}]), headers=h(bob)).status_code, 422)
        api.close()


if __name__ == "__main__":
    unittest.main()
