#!/usr/bin/env python3
"""Stage 5: customer, operation, agent and operator management, auth, append-only events, reconcile."""
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "schema"))

from fastapi.testclient import TestClient  # noqa: E402

from redline.__main__ import main as cli_main  # noqa: E402
from redline.api import create_app  # noqa: E402
from redline.db import connect  # noqa: E402
from redline.reconcile import RuntimeSandbox, parse_sandbox_list  # noqa: E402
from redline.store import Store  # noqa: E402
from validate import VALIDATOR  # noqa: E402


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


NOW = datetime.now(timezone.utc)
WINDOW = {"starts_at": iso(NOW - timedelta(hours=1)), "ends_at": iso(NOW + timedelta(days=5))}


class FakeRuntime:
    def __init__(self, sandboxes=()):
        self.sandboxes = list(sandboxes)

    def list_sandboxes(self):
        return self.sandboxes


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "cp.db")
        self.runtime = FakeRuntime()
        store = Store(connect(self.db))
        self.admin = store.create_operator("alice", "admin", "bootstrap")
        self.client = TestClient(create_app(self.db, runtime=self.runtime))
        self.oper = self.post("/operators", {"username": "bob", "role": "operator"}, self.admin).json()["token"]
        self.auditor = self.post("/operators", {"username": "carol", "role": "auditor"}, self.admin).json()["token"]

    def tearDown(self):
        self.client.close()
        self.tmp.cleanup()

    def h(self, token):
        return {"Authorization": f"Bearer {token}"}

    def post(self, path, body, token):
        return self.client.post(path, json=body, headers=self.h(token))

    def get(self, path, token):
        return self.client.get(path, headers=self.h(token))

    def events(self):
        return self.get("/events?limit=5000", self.admin).json()

    def setup_operation(self, cid="acme", activate=True):
        self.post("/customers", {"id": cid, "name": cid.upper()}, self.admin)
        op = self.post(f"/customers/{cid}/operations", {"name": "q4-test", **WINDOW}, self.oper).json()
        if activate:
            op = self.post(f"/operations/{op['id']}/activate", {}, self.oper).json()
        return op


class AuthTests(Base):
    def test_missing_and_invalid_tokens_are_rejected_and_logged(self):
        self.assertEqual(self.client.get("/customers").status_code, 401)
        self.assertEqual(self.get("/customers", "wrong").status_code, 401)
        denied = [e for e in self.events() if e["event_type"] == "auth.access" and e["decision"] == "Deny"]
        self.assertEqual(len(denied), 2)

    def test_roles(self):
        self.assertEqual(self.post("/customers", {"id": "acme", "name": "A"}, self.oper).status_code, 403)
        self.assertEqual(self.post("/customers", {"id": "acme", "name": "A"}, self.auditor).status_code, 403)
        self.assertEqual(self.post("/customers", {"id": "acme", "name": "A"}, self.admin).status_code, 201)
        self.assertEqual(self.post("/customers/acme/operations", {"name": "x-op", **WINDOW}, self.auditor).status_code,
                         403)
        self.assertEqual(self.get("/customers", self.auditor).status_code, 200)
        self.assertEqual(self.get("/operators", self.oper).status_code, 403)
        self.assertTrue(any(e["event_type"] == "auth.access" and "role" in e["reason"] for e in self.events()))

    def test_disabled_operator_is_locked_out(self):
        self.assertEqual(self.post("/operators/bob/disable", {}, self.admin).status_code, 200)
        self.assertEqual(self.get("/customers", self.oper).status_code, 401)

    def test_tokens_are_stored_hashed(self):
        raw = Path(self.db).read_bytes() + Path(self.db + "-wal").read_bytes()
        for token in (self.admin, self.oper, self.auditor):
            self.assertNotIn(token.encode(), raw)


class CustomerOperationTests(Base):
    def test_customer_validation_and_duplicates(self):
        self.assertEqual(self.post("/customers", {"id": "Bad_ID", "name": "x"}, self.admin).status_code, 422)
        self.assertEqual(self.post("/customers", {"id": "acme", "name": "A"}, self.admin).status_code, 201)
        self.assertEqual(self.post("/customers", {"id": "acme", "name": "A"}, self.admin).status_code, 409)

    def test_operation_window_rules(self):
        self.post("/customers", {"id": "acme", "name": "A"}, self.admin)
        bad = {"name": "bad-op", "starts_at": WINDOW["ends_at"], "ends_at": WINDOW["starts_at"]}
        self.assertEqual(self.post("/customers/acme/operations", bad, self.oper).status_code, 422)
        naive = {"name": "naive", "starts_at": "2026-01-01T00:00:00", "ends_at": "2026-02-01T00:00:00"}
        self.assertEqual(self.post("/customers/acme/operations", naive, self.oper).status_code, 422)
        future = {"name": "later", "starts_at": iso(NOW + timedelta(days=1)), "ends_at": iso(NOW + timedelta(days=2))}
        op = self.post("/customers/acme/operations", future, self.oper).json()
        r = self.post(f"/operations/{op['id']}/activate", {}, self.oper)
        self.assertEqual(r.status_code, 409)
        self.assertIn("window", r.json()["detail"])

    def test_lifecycle(self):
        op = self.setup_operation()
        self.assertEqual(op["status"], "active")
        self.assertEqual(self.post(f"/operations/{op['id']}/activate", {}, self.oper).status_code, 409)
        a = self.post(f"/operations/{op['id']}/agents", {"name": "recon-1", "role": "recon"}, self.oper).json()
        self.assertEqual(a["customer_id"], "acme")
        self.assertTrue(a["sandbox_name"].startswith("rl-") and a["sandbox_name"].endswith("-recon-1"))
        closed = self.post(f"/operations/{op['id']}/close", {}, self.oper).json()
        self.assertEqual(closed["status"], "closed")
        self.assertEqual(self.get(f"/operations/{op['id']}/agents", self.auditor).json()[0]["status"], "retired")
        self.assertEqual(self.post(f"/operations/{op['id']}/agents", {"name": "late", "role": "web"},
                                   self.oper).status_code, 409)

    def test_disable_customer_requires_closed_operations(self):
        op = self.setup_operation()
        self.assertEqual(self.post("/customers/acme/status", {"status": "disabled"}, self.admin).status_code, 409)
        self.post(f"/operations/{op['id']}/close", {}, self.oper)
        self.assertEqual(self.post("/customers/acme/status", {"status": "disabled"}, self.admin).status_code, 200)
        self.assertEqual(self.post("/customers/acme/operations", {"name": "new-op", **WINDOW}, self.oper).status_code,
                         409)


class AgentIdentityTests(Base):
    def test_agent_rules(self):
        op = self.setup_operation()
        url = f"/operations/{op['id']}/agents"
        self.assertEqual(self.post(url, {"name": "x1", "role": "recon"}, self.oper).status_code, 422)
        self.assertEqual(self.post(url, {"name": "web-1", "role": "hacker"}, self.oper).status_code, 422)
        self.assertEqual(self.post(url, {"name": "web-1", "role": "web"}, self.oper).status_code, 201)
        self.assertEqual(self.post(url, {"name": "web-1", "role": "web"}, self.oper).status_code, 409)

    def test_sandbox_names_are_unique_across_customers(self):
        op_a = self.setup_operation("acme")
        op_b = self.setup_operation("globex")
        a = self.post(f"/operations/{op_a['id']}/agents", {"name": "recon-1", "role": "recon"}, self.oper).json()
        b = self.post(f"/operations/{op_b['id']}/agents", {"name": "recon-1", "role": "recon"}, self.oper).json()
        self.assertNotEqual(a["sandbox_name"], b["sandbox_name"])
        self.assertEqual((a["customer_id"], b["customer_id"]), ("acme", "globex"))


class EventTests(Base):
    def test_every_change_emits_a_valid_event(self):
        op = self.setup_operation()
        self.post(f"/operations/{op['id']}/agents", {"name": "recon-1", "role": "recon"}, self.oper)
        evs = self.events()
        types = [e["event_type"] for e in evs]
        for t in ("operator.change", "customer.change", "operation.change", "agent.change"):
            self.assertIn(t, types)
        for e in evs:
            self.assertEqual([x.message for x in VALIDATOR.iter_errors(e)], [])
        op_events = self.get(f"/events?operation_id={op['id']}", self.auditor).json()
        self.assertTrue(op_events and all(e["operation_id"] == op["id"] for e in op_events))
        self.assertTrue(all(e["customer_id"] == "acme" for e in op_events))

    def test_events_and_records_cannot_be_deleted(self):
        self.setup_operation()
        conn = sqlite3.connect(self.db)
        for sql in ("UPDATE events SET body='x'", "DELETE FROM events", "DELETE FROM customers",
                    "DELETE FROM operations"):
            with self.assertRaises(sqlite3.IntegrityError, msg=sql):
                conn.execute(sql)
        conn.close()


class ReconcileTests(Base):
    def test_findings(self):
        op = self.setup_operation()
        ok = self.post(f"/operations/{op['id']}/agents", {"name": "recon-1", "role": "recon"}, self.oper).json()
        err = self.post(f"/operations/{op['id']}/agents", {"name": "web-1", "role": "web"}, self.oper).json()
        gone = self.post(f"/operations/{op['id']}/agents", {"name": "code-1", "role": "code-analysis"},
                         self.oper).json()
        idle = self.post(f"/operations/{op['id']}/agents", {"name": "verify-1", "role": "verification"},
                         self.oper).json()
        self.post(f"/agents/{gone['id']}/retire", {}, self.oper)
        self.runtime.sandboxes = [RuntimeSandbox(ok["sandbox_name"], "Ready"),
                                  RuntimeSandbox(err["sandbox_name"], "Error"),
                                  RuntimeSandbox(gone["sandbox_name"], "Ready"),
                                  RuntimeSandbox("rogue-box", "Ready")]
        report = self.post("/reconcile", {}, self.oper).json()
        kinds = {(f["kind"], f["sandbox"]) for f in report["findings"]}
        self.assertEqual(kinds, {("error_phase", err["sandbox_name"]), ("should_not_run", gone["sandbox_name"]),
                                 ("unmanaged", "rogue-box"), ("not_running", idle["sandbox_name"])})
        health = [e for e in self.events() if e["event_type"] == "enforcement.health"]
        self.assertEqual(len(health), 3)
        self.assertTrue(any(e["customer_id"] == "platform" for e in health))

    def test_closed_operation_sandbox_is_flagged(self):
        op = self.setup_operation()
        a = self.post(f"/operations/{op['id']}/agents", {"name": "recon-1", "role": "recon"}, self.oper).json()
        self.post(f"/operations/{op['id']}/close", {}, self.oper)
        self.runtime.sandboxes = [RuntimeSandbox(a["sandbox_name"], "Ready")]
        kinds = [f["kind"] for f in self.post("/reconcile", {}, self.oper).json()["findings"]]
        self.assertEqual(kinds, ["should_not_run"])

    def test_parse_openshell_list(self):
        self.assertEqual(parse_sandbox_list("No sandboxes found.\n"), [])
        out = "NAME   CREATED              PHASE\nrl-1-a  2026-11-07 23:13:21  Error\nb  2026-11-07 23:13:22  Ready\n"
        self.assertEqual(parse_sandbox_list(out), [RuntimeSandbox("rl-1-a", "Error"), RuntimeSandbox("b", "Ready")])
        with self.assertRaises(ValueError):
            parse_sandbox_list("something else\n")


class CliTests(unittest.TestCase):
    def test_serve_refuses_non_loopback(self):
        with tempfile.TemporaryDirectory() as d:
            for host in ("0.0.0.0", "192.168.1.10", "::"):
                with self.assertRaises(SystemExit) as cm:
                    cli_main(["--db", f"{d}/x.db", "serve", "--host", host])
                self.assertIn("localhost", str(cm.exception.code))

    def test_init_creates_admin_once(self):
        with tempfile.TemporaryDirectory() as d:
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(cli_main(["--db", f"{d}/x.db", "init", "--admin", "root-admin"]), 0)
            self.assertIn("token (shown once)", out.getvalue())
            with self.assertRaises(SystemExit):
                cli_main(["--db", f"{d}/x.db", "init", "--admin", "again"])


if __name__ == "__main__":
    unittest.main()
