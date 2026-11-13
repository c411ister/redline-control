#!/usr/bin/env python3
"""Stage 6: sandbox provisioning rules and the baseline policy lint (unit level, fake runtime)."""
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from redline import policy  # noqa: E402
from redline.db import connect  # noqa: E402
from redline.enforcement import OpenShellEnforcer  # noqa: E402
from redline.store import Conflict, Invalid, Store  # noqa: E402

NOW = datetime.now(timezone.utc)
SCOPE = {"scope": {"endpoints": [{"host": "198.51.100.20", "port": 8080, "enforcement": "enforce"}],
                   "binaries": [{"path": "/usr/bin/curl"}]}}


class FakeRunner:
    def __init__(self, rc=0, version="0.1.7"):
        self.calls, self.policies, self.rc, self.version = [], [], rc, version

    def __call__(self, args):
        if args[1:] == ["--version"]:
            return subprocess.CompletedProcess(args, 0, f"openshell {self.version}\n", "")
        self.calls.append(args)
        if "--policy" in args:
            self.policies.append(json.loads(Path(args[args.index("--policy") + 1]).read_text()))
        return subprocess.CompletedProcess(args, self.rc, "", "boom" if self.rc else "")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(connect(str(Path(self.tmp.name) / "cp.db")))
        self.runner = FakeRunner()
        self.enf = OpenShellEnforcer(self.store, runner=self.runner)
        self.agents = {}
        for cid in ("acme", "globex"):
            self.store.create_customer(cid, cid, "t")
            op = self.store.create_operation(cid, "op-1", (NOW - timedelta(hours=1)).isoformat(),
                                             (NOW + timedelta(days=1)).isoformat(), "t")
            self.store.activate_operation(op["id"], "t")
            self.agents[cid] = self.store.register_agent(op["id"], "recon-1", "recon", "t")

    def tearDown(self):
        self.tmp.cleanup()

    def deny_events(self):
        return [e for e in self.store.list_events() if e["action"] == "provision" and e["decision"] == "Deny"]


class ProvisionTests(Base):
    def test_sandbox_carries_identity_limits_and_baseline_policy(self):
        a = self.agents["acme"]
        name = self.enf.provision(a["id"], "t", network_policies=SCOPE, providers=["cust-acme-lab"])
        args = self.runner.calls[0]
        self.assertEqual(name, a["sandbox_name"])
        self.assertEqual(args[args.index("--name") + 1], a["sandbox_name"])
        self.assertIn("redline.customer=acme", args)
        self.assertIn(f"redline.agent={a['id']}", args)
        self.assertEqual((args[args.index("--cpu") + 1], args[args.index("--memory") + 1]), ("1", "1Gi"))
        self.assertEqual(args[args.index("--provider") + 1], "cust-acme-lab")
        pol = self.runner.policies[0]
        self.assertEqual(pol["landlock"]["compatibility"], "hard_requirement")
        self.assertEqual(pol["network_policies"], SCOPE)

    def test_default_is_deny_all_egress(self):
        self.enf.provision(self.agents["acme"]["id"], "t")
        self.assertEqual(self.runner.policies[0]["network_policies"], {})

    def test_foreign_provider_is_rejected(self):
        with self.assertRaises(Invalid):
            self.enf.provision(self.agents["acme"]["id"], "t", providers=["cust-globex-lab"])
        with self.assertRaises(Invalid):
            self.enf.provision(self.agents["acme"]["id"], "t", providers=["prov-a"])
        self.assertEqual(self.runner.calls, [])
        self.assertEqual(len(self.deny_events()), 2)

    def test_retired_agent_and_closed_operation_get_no_sandbox(self):
        a = self.agents["acme"]
        self.store.retire_agent(a["id"], "t")
        with self.assertRaises(Conflict):
            self.enf.provision(a["id"], "t")
        g = self.agents["globex"]
        self.store.close_operation(g["operation_id"], "t")
        with self.assertRaises(Conflict):
            self.enf.provision(g["id"], "t")
        self.assertEqual(self.runner.calls, [])

    def test_planned_operation_gets_no_sandbox(self):
        op = self.store.create_operation("acme", "later", (NOW + timedelta(days=1)).isoformat(),
                                         (NOW + timedelta(days=2)).isoformat(), "t")
        agent = self.store.register_agent(op["id"], "recon-2", "recon", "t")
        with self.assertRaises(Conflict):
            self.enf.provision(agent["id"], "t")
        self.assertEqual(self.runner.calls, [])

    def test_unsafe_policy_never_reaches_openshell(self):
        audit = {"r": {"endpoints": [{"host": "198.51.100.20", "port": 80}], "binaries": [{"path": "/usr/bin/curl"}]}}
        with self.assertRaises(Invalid):
            self.enf.provision(self.agents["acme"]["id"], "t", network_policies=audit)
        self.assertEqual(self.runner.calls, [])

    def test_vm_driver_does_not_pass_podman_limits(self):
        enf = OpenShellEnforcer(self.store, runner=self.runner, driver="vm")
        enf.provision(self.agents["globex"]["id"], "t")
        self.assertNotIn("--memory", self.runner.calls[0])

    def test_unevaluated_openshell_version_is_refused(self):
        enf = OpenShellEnforcer(self.store, runner=FakeRunner(version="0.2.0"))
        with self.assertRaises(Invalid) as cm:
            enf.provision(self.agents["acme"]["id"], "t")
        self.assertIn("rerun the spike", str(cm.exception))
        self.assertIn("not the evaluated version", self.deny_events()[0]["reason"])

    def test_runtime_failure_is_recorded(self):
        enf = OpenShellEnforcer(self.store, runner=FakeRunner(rc=1))
        with self.assertRaises(RuntimeError):
            enf.provision(self.agents["acme"]["id"], "t")
        self.assertIn("openshell create failed", self.deny_events()[0]["reason"])

    def test_events_are_scoped_to_the_customer(self):
        self.enf.provision(self.agents["acme"]["id"], "t")
        ev = [e for e in self.store.list_events() if e["action"] == "provision"][0]
        self.assertEqual((ev["customer_id"], ev["operation_id"]),
                         ("acme", self.agents["acme"]["operation_id"]))


class LintTests(unittest.TestCase):
    def rule(self, **ep):
        return {"r": {"endpoints": [{"host": "198.51.100.20", "port": 80, **ep}],
                      "binaries": [{"path": "/usr/bin/curl"}]}}

    def test_clean_policy(self):
        self.assertEqual(policy.lint(policy.build(self.rule(enforcement="enforce"))), [])

    def test_violations(self):
        cases = {
            "audit default": self.rule(),
            "audit explicit": self.rule(enforcement="audit"),
            "tls skip without justification": self.rule(tls="skip"),
            "wildcard host": self.rule(enforcement="enforce", host="*.example.com"),
        }
        for what, rules in cases.items():
            self.assertTrue(policy.lint(policy.build(rules)), what)
        no_bins = {"r": {"endpoints": [{"host": "a.b", "port": 1, "enforcement": "enforce"}], "binaries": []}}
        glob = {"r": {"endpoints": [{"host": "a.b", "port": 1, "enforcement": "enforce"}],
                      "binaries": [{"path": "/**"}]}}
        self.assertTrue(policy.lint(policy.build(no_bins)))
        self.assertTrue(policy.lint(policy.build(glob)))
        best_effort = policy.build()
        best_effort["landlock"]["compatibility"] = "best_effort"
        self.assertTrue(policy.lint(best_effort))

    def test_tls_skip_with_justification_is_allowed_and_note_is_not_rendered(self):
        p = policy.build(self.rule(tls="skip", x_justification="target uses a private CA"))
        self.assertEqual(policy.lint(p), [])
        self.assertNotIn("x_justification", policy.render(p))


if __name__ == "__main__":
    unittest.main()
