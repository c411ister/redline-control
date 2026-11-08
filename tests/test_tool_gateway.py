#!/usr/bin/env python3
"""Stage 7: Tool Gateway policy, authorization, logging and the agent-facing API."""
import sqlite3
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "schema"))

from fastapi.testclient import TestClient  # noqa: E402

from redline import policy  # noqa: E402
from redline.__main__ import main as cli_main  # noqa: E402
from redline.api import create_app  # noqa: E402
from redline.db import connect  # noqa: E402
from redline.store import Conflict, Invalid, Store  # noqa: E402
from redline.toolgw import ToolGateway, create_agent_app, validate_policy  # noqa: E402
from validate import VALIDATOR  # noqa: E402

NOW = datetime.now(timezone.utc)
POLICY = {
    "targets": ["198.51.100.20/32", "in.lab.test"],
    "tools": {
        "nmap": {"forbidden_args": ["-sU", "--script"], "max_per_minute": 3, "requires_targets": True},
        "curl": {"forbidden_args": [r"-X\s*DELETE"]},
    },
}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "cp.db")
        self.store = Store(connect(self.db))
        self.gw = ToolGateway(self.store)
        self.agents, self.ops = {}, {}
        for cid in ("acme", "globex"):
            self.store.create_customer(cid, cid, "t")
            op = self.store.create_operation(cid, "op-1", (NOW - timedelta(hours=1)).isoformat(),
                                             (NOW + timedelta(days=1)).isoformat(), "t")
            self.ops[cid] = self.store.activate_operation(op["id"], "t")
            self.agents[cid] = self.store.register_agent(op["id"], "recon-1", "recon", "t")
        self.gw.set_policy(self.ops["acme"]["id"], POLICY, "t")
        self.gw.set_policy(self.ops["globex"]["id"], {"targets": ["198.51.100.30/32"],
                                                      "tools": {"nmap": {}}}, "t")

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, tool, argv, targets, cid="acme", now=None):
        return self.gw.authorize(self.store.get_agent(self.agents[cid]["id"]), tool, argv, targets, now=now)

    def assertDenied(self, res, fragment):
        self.assertEqual(res["decision"], "deny", res)
        self.assertIn(fragment, res["reason"])


class PolicyValidationTests(unittest.TestCase):
    def test_rejects(self):
        bad = [
            {},
            {"targets": [], "tools": {"nmap": {}}},
            {"targets": ["10.0.0.0/8"], "tools": {"nmap": {}}},
            {"targets": ["*.example.com"], "tools": {"nmap": {}}},
            {"targets": ["0.0.0.0/0"], "tools": {"nmap": {}}},
            {"targets": ["198.51.100.20"], "tools": {}},
            {"targets": ["198.51.100.20"], "tools": {"nmap": {"forbidden_args": ["("]}}},
            {"targets": ["198.51.100.20"], "tools": {"nmap": {"surprise": 1}}},
            {"targets": ["198.51.100.20"], "tools": {"Bad Tool": {}}},
            {"targets": ["198.51.100.20"], "tools": {"nmap": {"max_per_minute": 0}}},
            {"targets": ["198.51.100.20"], "tools": {"nmap": {}}, "extra": 1},
        ]
        for body in bad:
            with self.assertRaises(Invalid, msg=body):
                validate_policy(body)
        validate_policy(POLICY)


class AuthorizeTests(Base):
    def test_allowed_call(self):
        res = self.call("nmap", ["-sT", "-p", "8080", "198.51.100.20"], ["198.51.100.20"])
        self.assertEqual(res["decision"], "allow")
        self.assertEqual(self.call("curl", ["http://in.lab.test:8080/"], ["in.lab.test"])["decision"], "allow")

    def test_default_deny(self):
        self.assertDenied(self.call("sqlmap", ["-u", "http://in.lab.test/"], ["in.lab.test"]), "not allowed")
        store_op = self.store.create_operation("acme", "no-policy", (NOW - timedelta(hours=1)).isoformat(),
                                               (NOW + timedelta(days=1)).isoformat(), "t")
        self.store.activate_operation(store_op["id"], "t")
        agent = self.store.register_agent(store_op["id"], "web-1", "web", "t")
        self.assertDenied(self.gw.authorize(agent, "curl", [], []), "no tool policy")

    def test_roe_forbidden_methods(self):
        self.assertDenied(self.call("nmap", ["-sU", "198.51.100.20"], ["198.51.100.20"]), "RoE")
        self.assertDenied(self.call("nmap", ["--script=dos", "198.51.100.20"], ["198.51.100.20"]), "RoE")
        self.assertDenied(self.call("curl", ["-X", "DELETE", "http://in.lab.test/x"], ["in.lab.test"]), "RoE")

    def test_scope_of_declared_and_embedded_targets(self):
        self.assertDenied(self.call("nmap", ["203.0.113.50"], ["203.0.113.50"]), "out of scope")
        self.assertDenied(self.call("nmap", ["198.51.100.0/24"], ["198.51.100.0/24"]), "out of scope")
        self.assertDenied(self.call("nmap", ["-sT"], []), "requires declared targets")
        # declared target in scope, but a different destination smuggled in argv
        self.assertDenied(self.call("nmap", ["198.51.100.20", "203.0.113.50"], ["198.51.100.20"]), "argv destination")
        self.assertDenied(self.call("curl", ["http://203.0.113.50:8080/"], ["in.lab.test"]), "argv destination")
        self.assertDenied(self.call("curl", ["http://out.lab.test/"], ["in.lab.test"]), "argv destination")
        self.assertDenied(self.call("curl", ["http://in.lab.test/"], ["sub.in.lab.test"]), "out of scope")

    def test_cross_customer_policy(self):
        self.assertDenied(self.call("nmap", ["198.51.100.20"], ["198.51.100.20"], cid="globex"), "out of scope")
        self.assertEqual(self.call("nmap", ["198.51.100.30"], ["198.51.100.30"], cid="globex")["decision"], "allow")

    def test_rate_limit(self):
        t = time.time()
        for i in range(3):
            self.assertEqual(self.call("nmap", ["198.51.100.20"], ["198.51.100.20"], now=t + i)["decision"], "allow")
        self.assertDenied(self.call("nmap", ["198.51.100.20"], ["198.51.100.20"], now=t + 4), "rate limit")
        self.assertEqual(self.call("nmap", ["198.51.100.20"], ["198.51.100.20"], now=t + 70)["decision"], "allow")

    def test_lifecycle_and_window(self):
        later = (NOW + timedelta(days=2)).timestamp()
        self.assertDenied(self.call("nmap", ["198.51.100.20"], ["198.51.100.20"], now=later), "window")
        self.store.close_operation(self.ops["acme"]["id"], "t")
        self.assertDenied(self.call("nmap", ["198.51.100.20"], ["198.51.100.20"]), "not active")

    def test_every_call_is_recorded_and_append_only(self):
        self.call("nmap", ["198.51.100.20"], ["198.51.100.20"])
        self.call("nmap", ["-sU", "198.51.100.20"], ["198.51.100.20"])
        evs = [e for e in self.store.list_events() if e["event_type"] == "tool.call"]
        self.assertEqual([e["decision"] for e in evs], ["Deny", "Allow"])
        for e in evs:
            self.assertEqual([x.message for x in VALIDATOR.iter_errors(e)], [])
            self.assertEqual(e["customer_id"], "acme")
            self.assertEqual(e["scope_version"], "tool-policy-v1")
        conn = sqlite3.connect(self.db)
        for sql in ("UPDATE tool_calls SET decision='Allow'", "DELETE FROM tool_calls",
                    "UPDATE tool_policies SET body='{}'"):
            with self.assertRaises(sqlite3.IntegrityError, msg=sql):
                conn.execute(sql)
        conn.close()

    def test_policy_versions(self):
        v2 = self.gw.set_policy(self.ops["acme"]["id"], {"targets": ["198.51.100.20"], "tools": {"curl": {}}}, "t")
        self.assertEqual(v2["version"], 2)
        self.assertDenied(self.call("nmap", ["198.51.100.20"], ["198.51.100.20"]), "not allowed")

    def test_results(self):
        ok = self.call("nmap", ["198.51.100.20"], ["198.51.100.20"])
        no = self.call("nmap", ["-sU", "198.51.100.20"], ["198.51.100.20"])
        acme = self.store.get_agent(self.agents["acme"]["id"])
        globex = self.store.get_agent(self.agents["globex"]["id"])
        self.assertTrue(self.gw.report(acme, ok["call_id"], 0, "done")["recorded"])
        with self.assertRaises(Conflict):
            self.gw.report(acme, no["call_id"], 0, "x")
        with self.assertRaises(Exception):
            self.gw.report(globex, ok["call_id"], 0, "not mine")


class TokenAndApiTests(Base):
    def setUp(self):
        super().setUp()
        self.token = self.gw.issue_token(self.agents["acme"]["id"], "t")
        self.client = TestClient(create_agent_app(self.store))

    def tearDown(self):
        self.client.close()
        super().tearDown()

    def post(self, path, body, token=None):
        return self.client.post(path, json=body, headers={"Authorization": f"Bearer {token or self.token}"})

    def test_token_lifecycle(self):
        self.assertNotIn(self.token.encode(), Path(self.db).read_bytes() + Path(self.db + "-wal").read_bytes())
        new = self.gw.issue_token(self.agents["acme"]["id"], "t")
        self.assertIsNone(self.gw.agent_for_token(self.token))
        self.assertEqual(self.gw.agent_for_token(new)["id"], self.agents["acme"]["id"])
        self.store.retire_agent(self.agents["globex"]["id"], "t")
        with self.assertRaises(Conflict):
            self.gw.issue_token(self.agents["globex"]["id"], "t")

    def test_agent_api(self):
        self.assertEqual(self.client.post("/v1/tool-calls", json={"tool": "nmap"}).status_code, 401)
        self.assertEqual(self.post("/v1/tool-calls", {"tool": "nmap"}, token="rlat_wrong").status_code, 401)
        ok = self.post("/v1/tool-calls", {"tool": "nmap", "argv": ["198.51.100.20"], "targets": ["198.51.100.20"]})
        self.assertEqual(ok.status_code, 200)
        no = self.post("/v1/tool-calls", {"tool": "nmap", "argv": ["203.0.113.50"], "targets": ["203.0.113.50"]})
        self.assertEqual(no.status_code, 403)
        self.assertEqual(no.json()["decision"], "deny")
        r = self.post(f"/v1/tool-calls/{ok.json()['call_id']}/result", {"exit_code": 0, "summary": "ok"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.post(f"/v1/tool-calls/{no.json()['call_id']}/result", {"exit_code": 0}).status_code, 409)
        denied_auth = [e for e in self.store.list_events() if e["event_type"] == "auth.access"]
        self.assertEqual(len(denied_auth), 2)

    def test_agent_api_has_no_operator_functions(self):
        for path in ("/customers", "/operations", "/events", "/operators", "/reconcile"):
            self.assertEqual(self.client.get(path, headers={"Authorization": f"Bearer {self.token}"}).status_code, 404)

    def test_operator_api_manages_policy_and_tokens(self):
        admin = self.store.create_operator("alice", "admin", "t")
        api = TestClient(create_app(self.db))
        h = {"Authorization": f"Bearer {admin}"}
        oid = self.ops["acme"]["id"]
        self.assertEqual(api.put(f"/operations/{oid}/tool-policy", json={"targets": ["10.0.0.0/8"],
                                                                         "tools": {"nmap": {}}}, headers=h).status_code, 422)
        r = api.put(f"/operations/{oid}/tool-policy", json=POLICY, headers=h)
        self.assertEqual(r.json()["version"], 2)
        tok = api.post(f"/agents/{self.agents['acme']['id']}/tool-token", headers=h)
        self.assertTrue(tok.json()["token"].startswith("rlat_"))
        api.close()


class CliAndLintTests(unittest.TestCase):
    def test_serve_tools_needs_a_specific_address(self):
        for host in ("0.0.0.0", "::", "gateway.local"):
            with self.assertRaises(SystemExit):
                cli_main(["--db", "/tmp/never.db", "serve-tools", "--host", host])

    def test_llm_hosts_only_through_providers(self):
        rule = {"llm": {"endpoints": [{"host": "api.anthropic.com", "port": 443, "enforcement": "enforce"}],
                        "binaries": [{"path": "/usr/bin/python3.12"}]}}
        self.assertTrue(any("provider" in p for p in policy.lint(policy.build(rule))))


if __name__ == "__main__":
    unittest.main()
