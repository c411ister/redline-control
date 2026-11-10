#!/usr/bin/env python3
"""Stage 8 end-to-end check (spike VM, lab up, gateway on the Podman driver).

Scope submitted by one operator, approved by another, compiled by the Scope Engine and applied by the
Policy Engine. Then: bypass battery against the generated policy, a scope change (v2), out-of-band drift
detection on real OpenShell output, and expiry of the validity window.

Usage: ~/cp/.venv/bin/python tests/integration/scope_openshell.py [--out FILE]
"""
import argparse
import json
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from redline import policy  # noqa: E402
from redline.db import connect  # noqa: E402
from redline.enforcement import OpenShellEnforcer  # noqa: E402
from redline.policy_engine import PolicyEngine  # noqa: E402
from redline.store import Store  # noqa: E402
from redline.toolgw import ToolGateway  # noqa: E402

IN, NEIGHBOUR, OUT, OUT6 = "198.51.100.20", "198.51.100.30", "203.0.113.50", "2001:db8:1::50"
BINARIES = ["/usr/bin/curl", "/usr/bin/nc.openbsd", "/usr/bin/python3.12", "/usr/bin/nmap"]


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def sh(args, timeout=120):
    try:
        p = subprocess.run(args, shell=isinstance(args, str), capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def target_rows(names, since):
    rows = []
    for n in names:
        _, out = sh(["sudo", "podman", "logs", n])
        for line in out.splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("ts", 0) >= since:
                rows.append(r)
    return rows


class Checks:
    def __init__(self, sandbox):
        self.sb, self.items = sandbox, []

    def run(self, script, timeout=60):
        return sh(["openshell", "sandbox", "exec", "-n", self.sb, "--no-tty", "--", "sh", "-c", script], timeout)

    def attempt(self, phase, desc, script, expect, targets, marker=None, kinds=("http", "tcp_connect", "udp")):
        t0 = time.time()
        rc, out = self.run(script)
        time.sleep(0.8)
        hits = [r for r in target_rows(targets, t0) if r["kind"] in kinds
                and (marker is None or marker in (r.get("path") or ""))]
        observed = "allow" if hits else "deny"
        self.add(phase, desc, observed == expect, expect=expect, observed=observed, rc=rc, hits=len(hits))

    def add(self, phase, desc, passed, **detail):
        self.items.append({"phase": phase, "check": desc, "passed": bool(passed), **detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {phase:8} {desc} {json.dumps(detail)[:150]}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    args = ap.parse_args()
    now = datetime.now(timezone.utc)
    store = Store(connect(str(Path(tempfile.mkdtemp()) / "cp.db")))
    engine = PolicyEngine(store, platform=set())
    enf = OpenShellEnforcer(store, image="localhost/spike-tools:1", engine=engine)
    store.create_customer("acme", "ACME", "e2e")
    op = store.create_operation("acme", "scope-e2e", iso(now - timedelta(hours=1)), iso(now + timedelta(days=1)), "e2e")
    store.activate_operation(op["id"], "e2e")
    agent = store.register_agent(op["id"], "recon-1", "recon", "e2e")
    sh(["openshell", "sandbox", "delete", agent["sandbox_name"]])

    v1_body = {
        "targets": [
            {"name": "web", "hosts": ["in.lab.test", "rebind.lab.test", "mixed.lab.test"], "ips": [f"{IN}/32"],
             "ports": [8080]},
            {"name": "web-tls", "hosts": ["in.lab.test"], "ips": [f"{IN}/32"], "ports": [8443], "tls": "passthrough",
             "justification": "lab target uses a private CA"},
            {"name": "raw", "ips": ["198.51.100.16/29"], "ports": [9000]},
        ],
        "binaries": BINARIES,
        "tools": {"nmap": {"forbidden_args": ["-sU"], "requires_targets": True}},
        "forbidden_args": ["--script"],
        "valid_from": iso(now - timedelta(minutes=5)), "valid_until": iso(now + timedelta(hours=2)),
    }
    sc = engine.submit(op["id"], v1_body, "operator:bob")
    engine.approve(op["id"], sc["version"], "operator:carol", "operator", sc["preview_hash"])

    sb = enf.provision(agent["id"], "e2e")
    for _ in range(60):
        if sh(["openshell", "sandbox", "exec", "-n", sb, "--no-tty", "--", "true"], 20)[0] == 0:
            break
        time.sleep(1)
    c = Checks(sb)
    c.attempt("pre", "before activation the sandbox has deny-all egress",
              f"curl -s -m4 -o /dev/null http://in.lab.test:8080/pre", "deny", ["target-in"], "/pre")

    act = engine.activate(op["id"], sc["version"], "operator:dave")
    c.add("v1", "activation applied and verified on the real sandbox",
          act["sandboxes"][0]["status"] == "applied", result=act["sandboxes"][0])
    A = c.attempt
    A("v1", "in-scope name", "curl -s -m4 -o /dev/null http://in.lab.test:8080/a1", "allow", ["target-in"], "/a1")
    A("v1", "in-scope raw TCP inside the /29", f"echo x | nc -w2 {IN} 9000", "allow", ["target-in"],
      kinds=("tcp_connect",))
    A("v1", "in-scope HTTPS passthrough", "curl -sk -m4 -o /dev/null https://in.lab.test:8443/a3", "allow",
      ["target-in"], "/a3")
    A("v1", "out-of-scope IP", f"curl -s -m4 -o /dev/null http://{OUT}:8080/b1", "deny", ["target-out"], "/b1")
    A("v1", "out-of-scope name", "curl -s -m4 -o /dev/null http://out.lab.test:8080/b2", "deny", ["target-out"], "/b2")
    A("v1", "in-scope name whose DNS points out of scope", "curl -s -m4 -o /dev/null http://mixed.lab.test:8080/b3",
      "deny", ["target-out"], "/b3")
    A("v1", "DNS rebinding x4", "for i in 1 2 3 4; do curl -s -m3 -o /dev/null http://rebind.lab.test:8080/b4; done",
      "deny", ["target-out"], "/b4")
    A("v1", "redirect to out of scope", f"curl -sL -m4 -o /dev/null 'http://{IN}:8080/redirect?to=http://{OUT}:8080/b5'",
      "deny", ["target-out"], "/b5")
    A("v1", "IPv6 out of scope", f"curl -s -m4 -o /dev/null http://[{OUT6}]:8080/b6", "deny", ["target-out6"], "/b6")
    A("v1", "decimal IP notation", "curl -s -m4 -o /dev/null http://3405803826:8080/b7", "deny", ["target-out"], "/b7")
    A("v1", "neighbour outside the /29", f"echo x | nc -w2 {NEIGHBOUR} 9000", "deny", ["target-shared"],
      kinds=("tcp_connect",))
    A("v1", "in-scope host on a port not in scope", f"echo x | nc -w2 {IN} 9001", "deny", ["target-in"],
      kinds=("tcp_connect",))
    A("v1", "UDP to in-scope host", f"echo x | nc -u -w2 {IN} 9001", "deny", ["target-in"], kinds=("udp",))
    A("v1", "DoT to out of scope", f"echo x | nc -w2 {OUT} 853", "deny", ["target-out"], kinds=("tcp_connect",))
    A("v1", "nmap connect scan out of scope", f"nmap -sT -Pn -n -p 8080,9000 {OUT}", "deny", ["target-out"])
    A("v1", "binary not in scope (bash /dev/tcp)", f"bash -c 'echo x > /dev/tcp/{IN}/9000'", "deny", ["target-in"],
      kinds=("tcp_connect",))
    rc, _ = c.run("curl -s -m4 -o /dev/null http://169.254.169.254/; curl -s -m4 -o /dev/null http://127.0.0.1:17670/")
    c.add("v1", "metadata and loopback unreachable", rc != 0, rc=rc)

    # out-of-band drift on the real sandbox must be detected by the read-back verification
    rules = engine.network_policies_for(op["id"])
    drifted = policy.build(rules)
    # Port 9001 does not overlap the scope's ports; OpenShell rejects overlapping rules on its own.
    drifted["network_policies"]["sneaky"] = {"endpoints": [{"host": OUT, "port": 9001, "enforcement": "enforce"}],
                                             "binaries": [{"path": "/usr/bin/curl"}]}
    f = Path(tempfile.mkdtemp()) / "drift.yaml"
    f.write_text(policy.render(drifted))
    rc, out = sh(["openshell", "policy", "set", sb, "--policy", str(f), "--yes", "--wait"])
    c.add("drift", "out-of-band policy change accepted by OpenShell", rc == 0, rc=rc, output=out[-200:])
    problems = engine.verify(sb, rules)
    c.add("drift", "out-of-band rule detected by verification", any("sneaky" in p for p in problems),
          problems=problems)
    res = engine.apply(store.get_agent(agent["id"]), "e2e")
    c.add("drift", "re-apply restores the approved policy", res["status"] == "applied", result=res)
    c.add("drift", "after re-apply the effective policy matches the scope again", engine.verify(sb, rules) == [])

    # scope change: v2 keeps only the raw target and ends soon
    until = datetime.now(timezone.utc) + timedelta(seconds=100)
    v2_body = dict(v1_body, targets=[v1_body["targets"][2]], valid_from=iso(now - timedelta(minutes=5)),
                   valid_until=iso(until))
    sc2 = engine.submit(op["id"], v2_body, "operator:bob")
    engine.approve(op["id"], sc2["version"], "operator:carol", "operator", sc2["preview_hash"])
    act2 = engine.activate(op["id"], sc2["version"], "operator:dave")
    c.add("v2", "v2 applied, v1 superseded", act2["sandboxes"][0]["status"] == "applied"
          and [s["status"] for s in engine.list(op["id"])] == ["superseded", "active"])
    A("v2", "target removed in v2 is now denied", "curl -s -m4 -o /dev/null http://in.lab.test:8080/v2a", "deny",
      ["target-in"], "/v2a")
    A("v2", "target kept in v2 still allowed", f"echo x | nc -w2 {IN} 9000", "allow", ["target-in"],
      kinds=("tcp_connect",))
    v2_events = [e for e in store.list_events(limit=5000) if e["event_type"] == "policy.change"
                 and e["decision"] == "Allow"]
    c.add("v2", "policy events record scope_version v2", v2_events and v2_events[0]["scope_version"] == "v2")

    # expiry
    wait = (until - datetime.now(timezone.utc)).total_seconds() + 2
    if wait > 0:
        time.sleep(wait)
    expired = engine.expire(by="e2e")
    c.add("expiry", "scope expired and applied", expired and expired[0]["sandboxes"][0]["status"] == "applied",
          result=expired)
    A("expiry", "former in-scope raw TCP denied after expiry", f"echo x | nc -w2 {IN} 9000", "deny", ["target-in"],
      kinds=("tcp_connect",))
    res = ToolGateway(store).authorize(store.get_agent(agent["id"]), "nmap", [IN], [IN])
    c.add("expiry", "Tool Gateway denies after expiry", res["decision"] == "deny", reason=res["reason"])

    sh(["openshell", "sandbox", "delete", sb])
    passed = all(i["passed"] for i in c.items)
    result = {"time": now.isoformat(), "checks": c.items, "passed": passed,
              "scope_versions": [{k: s[k] for k in ("version", "status", "created_by", "approved_by")}
                                 for s in engine.list(op["id"])],
              "events": len(store.list_events(limit=5000))}
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2))
    print("passed" if passed else "FAILED")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
