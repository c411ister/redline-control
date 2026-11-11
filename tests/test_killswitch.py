#!/usr/bin/env python3
"""Stage 9: Kill Switch orchestration and the privileged helper's input handling and cgroup logic."""
import io
import json
import os
import subprocess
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

from redline import killhelper  # noqa: E402
from redline.api import create_app  # noqa: E402
from redline.db import connect  # noqa: E402
from redline.killswitch import KillSwitch  # noqa: E402
from redline.policy_engine import PolicyEngine  # noqa: E402
from redline.store import Store  # noqa: E402
from redline.toolgw import ToolGateway  # noqa: E402
from validate import VALIDATOR  # noqa: E402

NOW = datetime.now(timezone.utc)
SID = {"recon-1": "11111111-1111-4111-8111-111111111111", "web-1": "22222222-2222-4222-8222-222222222222"}


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeHelper:
    def __init__(self, fail=()):
        self.calls, self.fail = [], set(fail)

    def __call__(self, op, sid):
        self.calls.append((op, sid))
        if op in self.fail:
            return {"ok": False, "error": f"{op} failed"}
        return {"ok": True, "killed": [1, 2] if op == "kill" else [], "migrated": False}


class FakeOpenShell:
    def __init__(self, gateway_up=True):
        self.calls, self.up = [], gateway_up

    def __call__(self, args):
        self.calls.append(args)
        if not self.up:
            return subprocess.CompletedProcess(args, 1, "", "failed to connect to gateway")
        return subprocess.CompletedProcess(args, 0, "", "")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "cp.db")
        self.store = Store(connect(self.db))
        self.store.create_customer("acme", "ACME", "t")
        op = self.store.create_operation("acme", "op-1", iso(NOW - timedelta(hours=1)), iso(NOW + timedelta(days=1)), "t")
        self.op = self.store.activate_operation(op["id"], "t")
        self.agents = {}
        for name in ("recon-1", "web-1"):
            a = self.store.register_agent(self.op["id"], name, "recon" if name == "recon-1" else "web", "t")
            self.store.set_agent_runtime(a["id"], SID[name], [f"cust-acme-{name}"])
            self.agents[name] = self.store.get_agent(a["id"])
        self.helper, self.osh = FakeHelper(), FakeOpenShell()
        self.ks = KillSwitch(self.store, helper=self.helper, runner=self.osh)

    def tearDown(self):
        self.tmp.cleanup()

    def events(self, prefix="killswitch."):
        return [e for e in self.store.list_events(limit=5000) if e["event_type"].startswith(prefix)]


class OrchestrationTests(Base):
    def test_full_kill_order_and_records(self):
        gw = ToolGateway(self.store)
        token = gw.issue_token(self.agents["recon-1"]["id"], "t")
        report = self.ks.kill_operation(self.op["id"], "operator:bob")
        ops = [c[0] for c in self.helper.calls]
        # every network is cut before any process is killed
        self.assertEqual(ops[:2], ["cut", "cut"])
        self.assertEqual(ops[2:4], ["kill", "kill"])
        self.assertIsNone(gw.agent_for_token(token))
        self.assertEqual({a["status"] for a in self.store.list_agents(self.op["id"])}, {"retired"})
        # full mode deletes the sandboxes; their providers go with them, no detach round-trip needed
        self.assertEqual([c[1:3] for c in self.osh.calls], [["sandbox", "delete"]] * 2)
        self.assertTrue(all(st["ok"] for a in report["agents"].values() for st in a["steps"].values()))
        types = {e["event_type"] for e in self.events()}
        self.assertEqual(types, {"killswitch.network", "killswitch.process", "killswitch.credential"})
        for e in self.events():
            self.assertEqual([x.message for x in VALIDATOR.iter_errors(e)], [])
            self.assertEqual(e["customer_id"], "acme")
        self.assertIn("latency_ms", self.events("killswitch.network")[0]["details"])

    def test_network_mode_keeps_processes(self):
        self.ks.kill_agents([self.agents["recon-1"]["id"]], "operator:bob", mode="network")
        self.assertEqual([c[0] for c in self.helper.calls], ["cut"])
        self.assertEqual(self.store.get_agent(self.agents["recon-1"]["id"])["status"], "registered")
        self.assertEqual([c[1:5] for c in self.osh.calls],
                         [["sandbox", "provider", "detach", self.agents["recon-1"]["sandbox_name"]]])
        self.ks.restore_network(self.agents["recon-1"]["id"], "operator:bob")
        self.assertEqual(self.helper.calls[-1][0], "restore")

    def test_gateway_down_still_cuts_and_kills(self):
        ks = KillSwitch(self.store, helper=self.helper, runner=FakeOpenShell(gateway_up=False))
        report = ks.kill_agents([self.agents["recon-1"]["id"]], "operator:bob")
        steps = report["agents"][self.agents["recon-1"]["id"]]["steps"]
        self.assertTrue(steps["cut_network"]["ok"] and steps["terminate"]["ok"])
        self.assertTrue(steps["cleanup"]["pending"])
        self.assertNotIn(("restore", SID["recon-1"]), self.helper.calls)
        self.assertTrue(any("pending" in e["reason"] for e in self.events("killswitch.credential")))
        ks.kill_agents([self.agents["web-1"]["id"]], "operator:bob", mode="network")
        self.assertTrue(any("detach pending" in e["reason"] for e in self.events("killswitch.credential")))

    def test_helper_failure_is_reported(self):
        ks = KillSwitch(self.store, helper=FakeHelper(fail={"cut"}), runner=self.osh)
        report = ks.kill_agents([self.agents["recon-1"]["id"]], "operator:bob", mode="network")
        self.assertFalse(report["agents"][self.agents["recon-1"]["id"]]["steps"]["cut_network"]["ok"])
        failed = self.events("killswitch.network")[0]
        self.assertEqual(failed["decision"], "Allow")
        self.assertIn("FAILED", failed["reason"])

    def test_never_provisioned_agent_touches_no_runtime(self):
        a = self.store.register_agent(self.op["id"], "code-1", "code-analysis", "t")
        self.ks.kill_agents([a["id"]], "operator:bob")
        self.assertEqual(self.helper.calls, [])
        self.assertEqual(self.osh.calls, [])
        self.assertEqual(self.store.get_agent(a["id"])["status"], "retired")

    def test_invalid_mode(self):
        with self.assertRaises(ValueError):
            self.ks.kill_agents([self.agents["recon-1"]["id"]], "t", mode="gentle")

    def test_expiry_cuts_connections(self):
        engine = PolicyEngine(self.store, runner=lambda a: subprocess.CompletedProcess(a, 1, "", "not found"),
                              killswitch=self.ks)
        body = {"targets": [{"ips": ["198.51.100.20"], "ports": [80]}], "binaries": ["/usr/bin/curl"],
                "tools": {"curl": {}}, "valid_from": iso(NOW - timedelta(minutes=5)),
                "valid_until": iso(NOW + timedelta(hours=1))}
        sc = engine.submit(self.op["id"], body, "operator:bob")
        engine.approve(self.op["id"], sc["version"], "operator:carol", "operator", sc["preview_hash"])
        engine.activate(self.op["id"], sc["version"], "operator:bob")
        engine.expire(by="tick", now=NOW + timedelta(hours=2))
        ops = [c[0] for c in self.helper.calls]
        self.assertEqual(ops[:2], ["cut", "cut"])
        self.assertNotIn("kill", ops)


class ApiTests(Base):
    def setUp(self):
        super().setUp()
        self.admin = self.store.create_operator("alice", "admin", "t")
        self.auditor = self.store.create_operator("dave", "auditor", "t")
        self.api = TestClient(create_app(self.db, kill_helper=self.helper, kill_runner=self.osh))

    def tearDown(self):
        self.api.close()
        super().tearDown()

    def test_endpoints(self):
        h = lambda t: {"Authorization": f"Bearer {t}"}  # noqa: E731
        aid = self.agents["recon-1"]["id"]
        self.assertEqual(self.api.post(f"/agents/{aid}/kill", json={}, headers=h(self.auditor)).status_code, 403)
        self.assertEqual(self.api.post(f"/agents/{aid}/kill", json={"mode": "x"}, headers=h(self.admin)).status_code,
                         422)
        r = self.api.post(f"/agents/{aid}/kill", json={"mode": "network"}, headers=h(self.admin))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.api.post(f"/agents/{aid}/restore-network", headers=h(self.admin)).status_code, 200)

    def test_close_operation_stops_sandboxes(self):
        h = {"Authorization": f"Bearer {self.admin}"}
        r = self.api.post(f"/operations/{self.op['id']}/close", headers=h).json()
        self.assertEqual(r["status"], "closed")
        self.assertEqual(sorted(c[0] for c in self.helper.calls if c[0] in ("cut", "kill")),
                         ["cut", "cut", "kill", "kill"])


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.proc, self.cg = root / "proc", root / "cgroup"
        self.proc.mkdir()
        self.cg.mkdir()
        self.saved = (killhelper.PROC, killhelper.CGROUP_ROOT, killhelper.nft, killhelper.LOG)
        killhelper.PROC, killhelper.CGROUP_ROOT = str(self.proc), str(self.cg)
        killhelper.LOG = str(root / "helper.log")
        self.rulesets = []
        killhelper.nft = lambda ruleset=None, args=(): (self.rulesets.append(ruleset) if ruleset else None) or (0, "")

    def tearDown(self):
        killhelper.PROC, killhelper.CGROUP_ROOT, killhelper.nft, killhelper.LOG = self.saved
        self.tmp.cleanup()

    def add_proc(self, pid, sid, cgroup):
        d = self.proc / str(pid)
        d.mkdir(parents=True)
        (d / "environ").write_bytes(b"PATH=/bin\0OPENSHELL_SANDBOX_ID=" + sid.encode() + b"\0")
        (d / "cmdline").write_bytes(b"openshell-sandbox\0")
        (d / "cgroup").write_text(f"0::{cgroup}\n")
        cg = self.cg / cgroup.lstrip("/")
        cg.mkdir(parents=True, exist_ok=True)
        with open(cg / "cgroup.procs", "a") as f:
            f.write(f"{pid}\n")

    def run_helper(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = killhelper.main(list(args))
        return rc, json.loads(out.getvalue())

    def test_rejects_anything_but_fixed_operations_and_uuids(self):
        for args in ([], ["cut"], ["rm", SID["recon-1"]], ["cut", "not-a-uuid"], ["cut", SID["recon-1"] + "; id"],
                     ["cut", "../../etc"], ["cut", SID["recon-1"], "extra"]):
            rc, out = self.run_helper(*args)
            self.assertEqual(rc, 2, args)
            self.assertFalse(out["ok"])

    def test_cut_uses_the_supervisors_own_cgroup(self):
        self.add_proc(101, SID["recon-1"], "/user.slice/libpod-aaa.scope/container")
        self.add_proc(202, SID["web-1"], "/user.slice/libpod-bbb.scope/container")
        rc, out = self.run_helper("cut", SID["recon-1"])
        self.assertEqual((rc, out["migrated"], out["cgroup"]), (0, False, "/user.slice/libpod-aaa.scope/container"))
        self.assertIn('socket cgroupv2 level 3 "user.slice/libpod-aaa.scope/container" counter drop', self.rulesets[0])
        self.assertIn("table inet rl_11111111111141118111111111111111", self.rulesets[0])

    def test_cut_moves_a_shared_supervisor_into_its_own_cgroup(self):
        shared = "/user.slice/app.slice/openshell-gateway.service"
        self.add_proc(101, SID["recon-1"], shared)
        self.add_proc(202, SID["web-1"], shared)
        rc, out = self.run_helper("cut", SID["recon-1"])
        self.assertTrue(out["migrated"])
        self.assertEqual(out["cgroup"], f"/redline/{SID['recon-1']}")
        self.assertEqual((self.cg / "redline" / SID["recon-1"] / "cgroup.procs").read_text().strip(), "101")
        self.assertIn(f'level 2 "redline/{SID["recon-1"]}"', self.rulesets[0])

    def test_missing_sandbox_and_log(self):
        rc, out = self.run_helper("cut", SID["recon-1"])
        self.assertEqual(rc, 1)
        self.assertIn("not found", out["error"])
        logged = [json.loads(l) for l in Path(killhelper.LOG).read_text().splitlines()]
        self.assertEqual((logged[0]["op"], logged[0]["sandbox_id"]), ("cut", SID["recon-1"]))


if __name__ == "__main__":
    unittest.main()
