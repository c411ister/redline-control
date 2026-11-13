#!/usr/bin/env python3
"""Stage 10 end-to-end check (spike VM, lab up, Podman driver, Control Plane venv at ~/cp/.venv).

An agent runs one tool through the Tool Gateway, one tool directly (allowed by the network) and one
direct out-of-scope request. OpenShell's decisions are ingested into the audit log, correlated with tool
calls, chained, checkpointed and exported. Then the database file is tampered with directly.

Usage: ~/cp/.venv/bin/python tests/integration/audit_openshell.py [--out FILE]
"""
import argparse
import base64
import json
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from redline import audit  # noqa: E402
from redline.db import connect  # noqa: E402
from redline.enforcement import OpenShellEnforcer  # noqa: E402
from redline.policy_engine import PolicyEngine  # noqa: E402
from redline.store import Store  # noqa: E402
from redline.toolgw import ToolGateway  # noqa: E402
from tool_gateway_openshell import HOST, PORT, PROFILE  # noqa: E402

IN, OUT = "198.51.100.20", "203.0.113.50"


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def sh(args, timeout=120, **kw):
    p = subprocess.run(args, shell=isinstance(args, str), capture_output=True, text=True, timeout=timeout, **kw)
    return p.returncode, (p.stdout + p.stderr).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    args = ap.parse_args()
    now = datetime.now(timezone.utc)
    work = Path(tempfile.mkdtemp())
    db = str(work / "cp.db")
    store = Store(connect(db))
    key = audit.load_key(db)
    engine = PolicyEngine(store, platform={f"{HOST}:{PORT}"})
    gw = ToolGateway(store)
    checks = []

    def check(name, passed, **detail):
        checks.append({"check": name, "passed": bool(passed), **detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {name} {json.dumps(detail)[:160]}", flush=True)

    store.create_customer("acme", "ACME", "e2e")
    op = store.create_operation("acme", "audit-e2e", iso(now - timedelta(hours=1)), iso(now + timedelta(days=1)), "e2e")
    store.activate_operation(op["id"], "e2e")
    agent = store.register_agent(op["id"], "recon-1", "recon", "e2e")
    body = {"targets": [{"name": "raw", "ips": [f"{IN}/32"], "ports": [9000]}],
            "binaries": ["/usr/bin/nmap", "/usr/bin/curl"], "tools": {"nmap": {"requires_targets": True}},
            "valid_from": iso(now - timedelta(minutes=5)), "valid_until": iso(now + timedelta(hours=2))}
    sc = engine.submit(op["id"], body, "operator:bob")
    engine.approve(op["id"], sc["version"], "operator:carol", "operator", sc["preview_hash"])
    engine.activate(op["id"], sc["version"], "operator:bob")
    token = gw.issue_token(agent["id"], "e2e")
    prof = work / "p.yaml"
    prof.write_text(PROFILE)
    provider = "cust-acme-toolgw-audit"
    sh(["openshell", "provider", "delete", provider])
    sh(["openshell", "profile", "delete", "--global", "redline-toolgw"])
    assert sh(["openshell", "profile", "import", "-f", str(prof), "--global"])[0] == 0
    assert sh(["openshell", "provider", "create", "--name", provider, "--type", "redline-toolgw",
               "--credential", f"RL_TOOLGW_TOKEN={token}"])[0] == 0
    server = subprocess.Popen([sys.executable, "-m", "redline", "--db", db, "serve-tools", "--host", HOST,
                               "--port", str(PORT)], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    assert server.poll() is None, "Tool Gateway did not start (is port 8701 already in use?)"
    sb = None
    try:
        sh(["openshell", "sandbox", "delete", agent["sandbox_name"]])
        sb = OpenShellEnforcer(store, image="localhost/spike-tools:1", engine=engine).provision(
            agent["id"], "e2e", providers=[provider])
        agent = store.get_agent(agent["id"])
        for _ in range(60):
            if sh(["openshell", "sandbox", "exec", "-n", sb, "--no-tty", "--", "true"], 20)[0] == 0:
                break
            time.sleep(1)
        wrapper = base64.b64encode((ROOT / "redline/agent_tool.py").read_bytes()).decode()

        def run(script):
            return sh(["openshell", "sandbox", "exec", "-n", sb, "--no-tty", "--", "sh", "-c",
                       f"export RL_TOOLGW_URL=http://{HOST}:{PORT}; {script}"], 90)

        run(f"echo {wrapper} | base64 -d > /sandbox/agent_tool.py")
        rc, _ = run(f"python3 agent_tool.py nmap --target {IN} -- -sT -Pn -n -p 9000 {IN}")
        check("tool run through the gateway", rc == 0, rc=rc)
        time.sleep(15)
        run(f"nmap -sT -Pn -n -p 9000 {IN}")
        run(f"curl -s -m4 -o /dev/null http://{OUT}:8080/")
        time.sleep(1)

        added = audit.ingest_from_openshell(store, agent)
        ingested = [e for e in store.list_events(operation_id=op["id"], limit=5000)
                    if e.get("source", "").startswith("openshell:")]
        decisions = {(e["target"], e["decision"]) for e in ingested}
        check("OpenShell decisions ingested", added > 0 and (f"{IN}:9000", "Allow") in decisions
              and (f"{OUT}:8080", "Deny") in decisions, added=added, sample=sorted(decisions)[:6])
        check("ingested events carry the scope version", all(e["scope_version"] == "v1" for e in ingested),
              versions=sorted({e["scope_version"] for e in ingested}))
        check("ingestion is idempotent", audit.ingest_from_openshell(store, agent) == 0)
        findings = audit.correlate(store, op["id"])
        targets = [(f["target"], f["decision"]) for f in findings]
        nmap_allows = [e for e in ingested if e["target"] == f"{IN}:9000" and e["decision"] == "Allow"]
        check("activity without a tool call is flagged (direct nmap and curl)",
              (f"{IN}:9000", "Allow") in targets and (f"{OUT}:8080", "Deny") in targets, findings=targets)
        check("activity through the gateway is not flagged", len(nmap_allows) > sum(1 for t in targets
              if t == (f"{IN}:9000", "Allow")), allowed=len(nmap_allows))

        anchors = work / "anchors.jsonl"
        audit.checkpoint(store, key, str(anchors))
        v = audit.verify(store, key)
        check("chain and checkpoint verify", v["ok"], **{k: v[k] for k in ("events", "streams", "checkpoints")})
        exported = work / "acme.json"
        exported.write_text(json.dumps(audit.export(store, "acme", op["id"])))
        rc, out = sh([sys.executable, "-c", "import json,sys; from redline import audit; "
                      f"print(json.dumps(audit.verify_export(json.load(open('{exported}')))))"], cwd=ROOT)
        ev = json.loads(out.splitlines()[-1])
        check("customer export verifies on its own", ev["ok"] and ev["events"] > 0, events=ev["events"])

        raw = sqlite3.connect(db, isolation_level=None)
        raw.execute("DROP TRIGGER events_update_guard")
        raw.execute("UPDATE events SET body=replace(body, '\"Deny\"', '\"Allow\"') WHERE seq = "
                    "(SELECT MAX(seq) FROM events WHERE body LIKE '%203.0.113.50:8080%')")
        raw.close()
        rc, out = sh([sys.executable, "-m", "redline", "--db", db, "audit", "verify"], cwd=ROOT)
        problems = json.loads(out)["problems"]
        check("tampering with the database file is detected", rc == 1 and any("modified" in p for p in problems),
              problems=problems[:3])
    finally:
        server.terminate()
        if sb:
            sh(["openshell", "sandbox", "delete", sb])
        sh(["openshell", "provider", "delete", provider])

    passed = all(c["passed"] for c in checks)
    result = {"time": now.isoformat(), "checks": checks, "passed": passed}
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2))
    print("passed" if passed else "FAILED")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
