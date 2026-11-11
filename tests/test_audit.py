#!/usr/bin/env python3
"""Stage 10: hash chain, checkpoints, tamper detection, export, retention, OCSF ingestion, correlation, access."""
import copy
import io
import json
import re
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

from redline import audit, events  # noqa: E402
from redline.__main__ import main as cli_main  # noqa: E402
from redline.api import create_app  # noqa: E402
from redline.db import connect  # noqa: E402
from redline.store import Store  # noqa: E402
from validate import VALIDATOR  # noqa: E402

NOW = datetime.now(timezone.utc)
OCSF = [
    "[1794091566.417] [sandbox] [OCSF ] [ocsf] CONFIG:PUBLISHED [INFO] Policy DNS mapped in.lab.test resolved=198.51.100.20",
    "[1794091566.695] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/curl(0) -> 203.0.113.50:8080 "
    "[reason:transparent_tcp_policy_denied]",
    "[1794091566.972] [sandbox] [OCSF ] [ocsf] NET:REFUSE [MED] DENIED out.lab.test [reason:policy_dns_ineligible]",
    "[1794091567.245] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED /usr/bin/curl(0) -> in.lab.test:8443 "
    "[policy:scope engine:opa]",
    "[1794091567.877] [sandbox] [OCSF ] [ocsf] HTTP:GET [INFO] ALLOWED GET http://rebind.lab.test:8080/ [policy:scope engine:opa]",
    "[1794091479.414] [sandbox] [OCSF ] [ocsf] SSH:OPEN [INFO] ALLOWED",
    "[1794091469.227] [sandbox] [WARN ] [openshell_supervisor_network::proxy] something else",
]


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "cp.db")
        self.store = Store(connect(self.db))
        self.key = audit.load_key(self.db)
        self.ops, self.agents = {}, {}
        for cid in ("acme", "globex"):
            self.store.create_customer(cid, cid, "t")
            op = self.store.create_operation(cid, "op-1", iso(NOW - timedelta(hours=1)), iso(NOW + timedelta(days=1)), "t")
            self.ops[cid] = self.store.activate_operation(op["id"], "t")
            self.agents[cid] = self.store.register_agent(op["id"], "recon-1", "recon", "t")

    def tearDown(self):
        self.tmp.cleanup()

    def raw(self):
        """Direct database access that bypasses the triggers, as an attacker with the file would."""
        conn = sqlite3.connect(self.db, isolation_level=None)
        for name in ("events_update_guard", "events_no_delete", "event_chain_no_update", "event_chain_no_delete",
                     "checkpoints_no_update", "checkpoints_no_delete"):
            conn.execute(f"DROP TRIGGER IF EXISTS {name}")
        return conn

    def verify(self):
        return audit.verify(Store(connect(self.db)), self.key)


class ChainTests(Base):
    def test_every_event_is_chained_per_stream(self):
        rows = self.store.conn.execute("SELECT chain_key, position FROM event_chain ORDER BY seq").fetchall()
        n = self.store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        self.assertEqual(len(rows), n)
        keys = {r["chain_key"] for r in rows}
        self.assertIn(f"acme/{self.ops['acme']['id']}", keys)
        self.assertIn("acme/platform", keys)
        for k in keys:
            pos = [r["position"] for r in rows if r["chain_key"] == k]
            self.assertEqual(pos, list(range(1, len(pos) + 1)))
        result = self.verify()
        self.assertTrue(result["ok"], result)

    def test_checkpoint_and_mac(self):
        audit.checkpoint(self.store, self.key)
        self.assertTrue(self.verify()["ok"])
        r = audit.verify(Store(connect(self.db)), b"\x00" * 32)
        self.assertIn("MAC invalid", r["problems"][0])

    def test_checkpoint_export_file(self):
        out = Path(self.tmp.name) / "anchors.jsonl"
        audit.checkpoint(self.store, self.key, str(out))
        line = json.loads(out.read_text())
        self.assertEqual(set(line), {"created_at", "heads", "mac"})


class TamperTests(Base):
    def setUp(self):
        super().setUp()
        audit.checkpoint(self.store, self.key)
        self.store.retire_agent(self.agents["acme"]["id"], "t")   # one more event after the checkpoint

    def test_edited_body(self):
        conn = self.raw()
        seq, body = conn.execute("SELECT seq, body FROM events WHERE customer_id='acme' ORDER BY seq LIMIT 1").fetchone()
        conn.execute("UPDATE events SET body=? WHERE seq=?", (body.replace('"Allow"', '"Deny"'), seq))
        self.assertTrue(any("body was modified" in p for p in self.verify()["problems"]))

    def test_removed_event(self):
        conn = self.raw()
        seq = conn.execute("SELECT seq FROM event_chain WHERE position=2 AND chain_key LIKE 'acme/op-%'").fetchone()[0]
        conn.execute("DELETE FROM event_chain WHERE seq=?", (seq,))
        conn.execute("DELETE FROM events WHERE seq=?", (seq,))
        self.assertTrue(any("removed or reordered" in p for p in self.verify()["problems"]))

    def test_truncated_tail(self):
        conn = self.raw()
        key = f"acme/{self.ops['acme']['id']}"
        for (seq,) in conn.execute("SELECT seq FROM event_chain WHERE chain_key=? AND position>=2", (key,)).fetchall():
            conn.execute("DELETE FROM event_chain WHERE seq=?", (seq,))
            conn.execute("DELETE FROM events WHERE seq=?", (seq,))
        problems = self.verify()["problems"]
        self.assertTrue(any("truncated or rewritten" in p for p in problems), problems)

    def test_rewritten_chain_without_key(self):
        conn = self.raw()
        conn.row_factory = sqlite3.Row
        key = f"acme/{self.ops['acme']['id']}"
        rows = conn.execute("SELECT c.seq, c.position, e.body FROM event_chain c JOIN events e ON e.seq=c.seq "
                            "WHERE chain_key=? ORDER BY position", (key,)).fetchall()
        prev = audit.genesis(key)
        for r in rows:   # attacker edits the first event and recomputes the whole stream consistently
            body = r["body"].replace('"Allow"', '"Deny"') if r["position"] == 1 else r["body"]
            bh = audit.body_hash(body)
            h = audit.link(prev, r["position"], key, bh)
            conn.execute("UPDATE events SET body=? WHERE seq=?", (body, r["seq"]))
            conn.execute("UPDATE event_chain SET body_hash=?, prev_hash=?, hash=? WHERE seq=?", (bh, prev, h, r["seq"]))
            prev = h
        cp = conn.execute("SELECT id, heads FROM checkpoints").fetchone()
        heads = json.loads(cp["heads"])
        heads[key] = [rows[-1]["position"] if heads[key][0] == rows[-1]["position"] else heads[key][0],
                      conn.execute("SELECT hash FROM event_chain WHERE chain_key=? AND position=?",
                                   (key, heads[key][0])).fetchone()[0]]
        conn.execute("UPDATE checkpoints SET heads=? WHERE id=?", (json.dumps(heads, sort_keys=True), cp["id"]))
        problems = self.verify()["problems"]
        self.assertEqual(problems, ["checkpoint 1: MAC invalid (checkpoint or heads rewritten)"])

    def test_unchained_event(self):
        conn = self.raw()
        e = events.build("customer.change", actor="x", target="y", action="z", decision="Allow", reason="r")
        conn.execute("INSERT INTO events (event_id, timestamp, customer_id, operation_id, body) VALUES (?,?,?,?,?)",
                     (e["event_id"], e["timestamp"], "platform", "platform", json.dumps(e)))
        self.assertTrue(any("not chained" in p for p in audit.verify(self.store, self.key)["problems"]))

    def test_triggers_still_block_ordinary_changes(self):
        conn = sqlite3.connect(self.db)
        for sql in ("UPDATE events SET body='{}'", f"UPDATE events SET body='{audit.REDACTED}'",
                    "DELETE FROM event_chain", "UPDATE event_chain SET hash='x'", "DELETE FROM checkpoints"):
            with self.assertRaises(sqlite3.IntegrityError, msg=sql):
                conn.execute(sql)
        conn.close()

    def test_cli_verify_fails_on_tampering(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli_main(["--db", self.db, "audit", "verify"]), 0)
        conn = self.raw()
        conn.execute("UPDATE events SET body=replace(body, 'Allow', 'Deny') WHERE seq=1")
        with redirect_stdout(out):
            self.assertEqual(cli_main(["--db", self.db, "audit", "verify"]), 1)


class ConcurrencyTests(Base):
    def test_concurrent_requests_share_the_connection_safely(self):
        """The API's worker threads share one connection; parallel dashboard requests must not collide."""
        import threading
        errors = []

        def worker(i):
            try:
                for j in range(15):
                    self.store.create_operation("globex", f"c-{i}-{j}", iso(NOW - timedelta(hours=1)),
                                                iso(NOW + timedelta(days=1)), f"t{i}")
                    self.store.list_events(limit=50)
                    audit.heads(self.store.conn)
            except Exception as e:  # collect, then fail the test with the first one
                errors.append(repr(e))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(self.store.list_operations("globex")), 1 + 8 * 15)
        self.assertTrue(self.verify()["ok"])


class ExportTests(Base):
    def test_export_is_scoped_and_verifiable(self):
        doc = audit.export(self.store, "acme")
        self.assertTrue(doc["rows"])
        self.assertTrue(all(r["chain_key"].startswith("acme/") for r in doc["rows"]))
        self.assertTrue(audit.verify_export(json.loads(json.dumps(doc)))["ok"])
        bad = copy.deepcopy(doc)
        bad["rows"][0]["body"] = bad["rows"][0]["body"].replace("Allow", "Deny")
        self.assertFalse(audit.verify_export(bad)["ok"])
        op_only = audit.export(self.store, "acme", self.ops["acme"]["id"])
        self.assertTrue(all(r["chain_key"] == f"acme/{self.ops['acme']['id']}" for r in op_only["rows"]))


class RetentionTests(Base):
    def test_retention_erases_closed_operations_only(self):
        still_open = self.store.create_operation("acme", "op-2", iso(NOW - timedelta(hours=1)),
                                                 iso(NOW + timedelta(days=90)), "t")
        self.store.close_operation(self.ops["acme"]["id"], "t")
        audit.checkpoint(self.store, self.key)
        with self.assertRaises(ValueError):
            audit.set_retention(self.store, "acme", 7, "t")
        audit.set_retention(self.store, "acme", 30, "t")
        erased = audit.apply_retention(self.store, "t", now=NOW + timedelta(days=31))
        self.assertEqual(list(erased), ["acme"])
        op_bodies = [e for e in self.store.list_events(operation_id=self.ops["acme"]["id"], limit=5000)]
        self.assertTrue(op_bodies and all(e.get("redacted") for e in op_bodies))
        self.assertFalse(any(e.get("redacted") for e in self.store.list_events(operation_id=self.ops["globex"]["id"])))
        self.assertFalse(any(e.get("redacted") for e in self.store.list_events(operation_id=still_open["id"])))
        result = self.verify()
        self.assertTrue(result["ok"], result)
        self.assertTrue(any(e.get("action") == "erase" for e in self.store.list_events(limit=5000)))
        self.assertEqual(audit.apply_retention(self.store, "t", now=NOW + timedelta(days=31)), {})
        conn = sqlite3.connect(self.db)
        for sql in ("DELETE FROM redactions", "UPDATE redactions SET reason='x'"):
            with self.assertRaises(sqlite3.IntegrityError, msg=sql):
                conn.execute(sql)
        conn.close()


class IngestTests(Base):
    def test_parse(self):
        parsed = [audit.parse_ocsf(l) for l in OCSF]
        # SSH:* is OpenShell's exec channel (operator activity), not agent egress
        self.assertEqual([p is not None for p in parsed], [False, True, True, True, True, False, False])
        deny, refuse, allow, http = parsed[1], parsed[2], parsed[3], parsed[4]
        self.assertEqual((deny["decision"], deny["target"], deny["source_binary"], deny["reason"]),
                         ("Deny", "203.0.113.50:8080", "/usr/bin/curl", "transparent_tcp_policy_denied"))
        self.assertEqual((refuse["event_type"], refuse["target"]), ("network.dns", "out.lab.test"))
        self.assertEqual((allow["decision"], allow["policy_id"]), ("Allow", "scope"))
        self.assertEqual((http["action"], http["target"]), ("HTTP:GET", "http://rebind.lab.test:8080/"))

    def test_ingest_is_idempotent_and_versioned(self):
        agent = self.store.get_agent(self.agents["acme"]["id"])
        with self.store.tx() as c:
            for v in (1, 2, 3):
                c.execute("INSERT INTO scope_versions (operation_id, version, body, compiled, preview_hash, "
                          "warnings, status, created_by, created_at, activated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (agent["operation_id"], v, "{}", "{}", "h", "[]", "active" if v == 3 else "superseded",
                           "t", "t", iso(NOW - timedelta(minutes=10 - v)) if v < 3 else
                           (NOW + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")))
        base = int(NOW.timestamp()) + 5
        lines = [re.sub(r"^\[\d+\.\d+\]", f"[{base + i}.000]", l) for i, l in enumerate(OCSF)]
        self.assertEqual(audit.ingest(self.store, agent, lines), 4)
        self.assertEqual(audit.ingest(self.store, agent, lines), 0)
        ing = [e for e in self.store.list_events(operation_id=agent["operation_id"], limit=5000)
               if e.get("source", "").startswith("openshell:")]
        self.assertEqual(len(ing), 4)
        for e in ing:
            self.assertEqual([x.message for x in VALIDATOR.iter_errors(e)], [])
            self.assertEqual(e["scope_version"], "v3")
        self.assertTrue(self.verify()["ok"])


class CorrelationTests(Base):
    def test_network_activity_without_tool_call(self):
        agent = self.store.get_agent(self.agents["acme"]["id"])
        base = int(NOW.timestamp())
        call = events.build("tool.call", actor=agent["id"], target="198.51.100.20", action="call nmap",
                            decision="Allow", reason="ok", customer_id="acme", operation_id=agent["operation_id"])
        call["timestamp"] = datetime.fromtimestamp(base, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        self.store.record(call)
        audit.ingest(self.store, agent, [
            f"[{base + 2}.000] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED /usr/bin/nmap(0) -> 198.51.100.20:9000",
            f"[{base + 90}.000] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/nmap(0) -> 203.0.113.50:22"])
        findings = audit.correlate(self.store, agent["operation_id"])
        self.assertEqual([f["target"] for f in findings], ["203.0.113.50:22"])

    def test_platform_endpoints_and_http_duplicates_are_skipped(self):
        agent = self.store.get_agent(self.agents["acme"]["id"])
        base = int(NOW.timestamp()) + 200
        audit.ingest(self.store, agent, [
            f"[{base}.000] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED /usr/bin/python3.12(0) -> api.deepseek.com:443",
            f"[{base}.100] [sandbox] [OCSF ] [ocsf] HTTP:POST [INFO] ALLOWED POST https://api.deepseek.com/chat/completions",
            f"[{base}.200] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED /usr/bin/python3.12(0) -> 10.0.2.15:8701",
            f"[{base}.300] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/python3.12(0) -> out.lab.test:8080",
            f"[{base}.400] [sandbox] [OCSF ] [ocsf] HTTP:GET [INFO] ALLOWED GET http://in.lab.test:8080/app",
            f"[{base}.500] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED /usr/bin/python3.12(0) -> in.lab.test:8080"])
        findings = audit.correlate(self.store, agent["operation_id"],
                                   platform={"api.deepseek.com:443", "10.0.2.15:8701"})
        self.assertEqual([f["target"] for f in findings], ["out.lab.test:8080", "in.lab.test:8080"])


class AccessTests(Base):
    def setUp(self):
        super().setUp()
        self.admin = self.store.create_operator("alice", "admin", "t")
        self.globex_op = self.store.create_operator("gina", "operator", "t")
        self.auditor = self.store.create_operator("dave", "auditor", "t")
        self.api = TestClient(create_app(self.db))
        self.h = lambda t: {"Authorization": f"Bearer {t}"}  # noqa: E731
        r = self.api.put("/operators/gina/customers", json={"customers": ["globex"]}, headers=self.h(self.admin))
        self.assertEqual(r.status_code, 200)

    def tearDown(self):
        self.api.close()
        super().tearDown()

    def test_customer_scoped_operator(self):
        g = self.h(self.globex_op)
        self.assertEqual([c["id"] for c in self.api.get("/customers", headers=g).json()], ["globex"])
        self.assertEqual(self.api.get("/customers/acme", headers=g).status_code, 403)
        self.assertEqual(self.api.get("/audit/export?customer_id=acme", headers=g).status_code, 403)
        self.assertEqual(self.api.get(f"/events?operation_id={self.ops['acme']['id']}", headers=g).status_code, 403)
        evs = self.api.get("/events?limit=5000", headers=g).json()
        self.assertTrue(evs and all(e.get("customer_id") == "globex" for e in evs))
        self.assertEqual(self.api.get("/audit/export?customer_id=globex", headers=g).status_code, 200)
        denied = [e for e in self.store.list_events(limit=5000) if e.get("event_type") == "auth.access"
                  and e["decision"] == "Deny" and "not assigned" in e["reason"]]
        self.assertEqual(len(denied), 3)

    def test_audit_reads_are_recorded_in_the_customer_stream(self):
        self.api.get("/audit/export?customer_id=acme", headers=self.h(self.auditor))
        reads = [e for e in self.store.list_events(customer_id="acme", limit=5000) if e.get("action") == "audit-read"]
        self.assertEqual(reads[0]["agent_id"], "operator:dave")

    def test_verify_and_checkpoint_roles(self):
        self.assertEqual(self.api.get("/audit/verify", headers=self.h(self.globex_op)).status_code, 403)
        self.assertEqual(self.api.post("/audit/checkpoint", headers=self.h(self.auditor)).status_code, 403)
        self.assertEqual(self.api.post("/audit/checkpoint", headers=self.h(self.admin)).status_code, 201)
        r = self.api.get("/audit/verify", headers=self.h(self.auditor)).json()
        self.assertTrue(r["ok"] and r["mac_checked"], r)


if __name__ == "__main__":
    unittest.main()
