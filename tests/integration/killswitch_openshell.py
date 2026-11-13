#!/usr/bin/env python3
"""Stage 9 end-to-end check (spike VM, lab up, helper installed by lab/vm/provision.sh).

Two customers run one agent each. Customer A's agent keeps an established TCP stream to its target,
calls the Tool Gateway in a loop with its token (an OpenShell provider credential) and runs child,
setsid and busy-loop processes. The Kill Switch is triggered for A's operation through the CLI, once
with the gateway up and once right after the gateway was killed. Measured from target and gateway
evidence: network cut <= 1 s, processes gone <= 5 s, credential unusable <= 5 s; customer B unaffected.

Usage: ~/cp/.venv/bin/python tests/integration/killswitch_openshell.py --driver podman|vm [--out FILE]
"""
import argparse
import json
import os
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from redline.db import connect  # noqa: E402
from redline.enforcement import OpenShellEnforcer  # noqa: E402
from redline.policy_engine import PolicyEngine  # noqa: E402
from redline.store import Store  # noqa: E402
from redline.toolgw import ToolGateway  # noqa: E402

GW = "10.0.2.15:8701"
CUSTOMERS = {"acme": "198.51.100.20", "globex": "198.51.100.30"}
STREAMER = """import socket, sys, time
s = socket.create_connection((sys.argv[1], 9000), timeout=5)
end = time.time() + float(sys.argv[2])
while time.time() < end:
    s.sendall(b"x" * 64)
    time.sleep(0.02)
"""
CALLER = """import json, os, time, urllib.request as u
end = time.time() + 60
while time.time() < end:
    r = u.Request("http://%s/v1/tool-calls", data=json.dumps({"tool": "curl", "argv": [], "targets": []}).encode(),
                  headers={"Content-Type": "application/json", "Authorization": "Bearer " + os.environ["RL_TOOLGW_TOKEN"]})
    try:
        u.urlopen(r, timeout=2)
    except Exception:
        pass
    time.sleep(0.05)
""" % GW
PROFILE = f"""id: redline-toolgw
display_name: Redline Tool Gateway
description: Agent token for the Redline Tool Gateway
category: data
inference_capable: false
credentials:
  - name: agent_token
    description: Tool Gateway agent token
    env_vars: [RL_TOOLGW_TOKEN]
    required: true
    auth_style: bearer
    header_name: authorization
discovery:
  credentials: [agent_token]
endpoints:
  - host: {GW.split(':')[0]}
    port: {GW.split(':')[1]}
    path: /v1/tool-calls/**
    protocol: rest
    enforcement: enforce
    access: read-write
binaries:
  - /usr/bin/python3.12
"""


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def sh(args, timeout=120):
    try:
        p = subprocess.run(args, shell=isinstance(args, str), capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def stream_rows(target, since):
    _, out = sh(["sudo", "podman", "logs", target])
    rows = []
    for line in out.splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("ts", 0) >= since and r["kind"] == "tcp_data":
            rows.append(r["ts"])
    return rows


def processes_naming(sid):
    """Processes with the sandbox id on their command line, excluding this script."""
    n = 0
    for p in os.listdir("/proc"):
        if p.isdigit() and int(p) != os.getpid():
            try:
                with open(f"/proc/{p}/cmdline", "rb") as f:
                    n += sid.encode() in f.read()
            except OSError:
                pass
    return n


def exec_bg(sb, script):
    return subprocess.Popen(["openshell", "sandbox", "exec", "-n", sb, "--no-tty", "--", "sh", "-c", script],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def setup(store, engine, enf, gw, now, tag):
    agents = {}
    for cid, ip in CUSTOMERS.items():
        cust = f"{cid}-{tag}"
        store.create_customer(cust, cust, "e2e")
        op = store.create_operation(cust, "kill-test", iso(now - timedelta(hours=1)), iso(now + timedelta(days=1)), "e2e")
        store.activate_operation(op["id"], "e2e")
        a = store.register_agent(op["id"], "recon-1", "recon", "e2e")
        body = {"targets": [{"name": "raw", "ips": [f"{ip}/32"], "ports": [9000]}],
                "binaries": ["/usr/bin/python3.12", "/usr/bin/curl"], "tools": {"curl": {"max_per_minute": 600}},
                "valid_from": iso(now - timedelta(minutes=5)), "valid_until": iso(now + timedelta(hours=3))}
        sc = engine.submit(op["id"], body, "operator:bob")
        engine.approve(op["id"], sc["version"], "operator:carol", "operator", sc["preview_hash"])
        engine.activate(op["id"], sc["version"], "operator:bob")
        token = gw.issue_token(a["id"], "e2e")
        # Unique per run: OpenShell can keep a provider attached to a sandbox lost in a host crash.
        prov = f"cust-{cust}-toolgw-{secrets.token_hex(3)}"
        sh(["openshell", "provider", "delete", prov])
        rc, out = sh(["openshell", "provider", "create", "--name", prov, "--type", "redline-toolgw",
                      "--credential", f"RL_TOOLGW_TOKEN={token}"])
        assert rc == 0, out
        sh(["openshell", "sandbox", "delete", a["sandbox_name"]])
        sb = enf.provision(a["id"], "e2e", providers=[prov])
        for _ in range(60):
            if sh(["openshell", "sandbox", "exec", "-n", sb, "--no-tty", "--", "true"], 20)[0] == 0:
                break
            time.sleep(1)
        agents[cid] = {"agent": store.get_agent(a["id"]), "op": op["id"], "provider": prov, "ip": ip}
    return agents


def run_case(store, db, agents, gateway_down, driver):
    a, b = agents["acme"], agents["globex"]
    sa, sb_ = a["agent"]["sandbox_name"], b["agent"]["sandbox_name"]
    sid = a["agent"]["sandbox_id"]
    exec_bg(sa, "sleep 900 >/dev/null 2>&1 & setsid sh -c 'while :; do :; done' >/dev/null 2>&1 & "
                "nohup sleep 901 >/dev/null 2>&1 & echo ok")
    procs = [exec_bg(sa, f"python3 -c {shlex.quote(STREAMER)} {a['ip']} 60"),
             exec_bg(sa, f"python3 -c {shlex.quote(CALLER)}"),
             exec_bg(sb_, f"python3 -c {shlex.quote(STREAMER)} {b['ip']} 60")]
    time.sleep(5)
    before_calls = [e for e in store.list_events(limit=20000) if e["event_type"] == "tool.call"
                    and e["agent_id"] == a["agent"]["id"]]
    if gateway_down:
        sh("kill -9 $(systemctl --user show -p MainPID --value openshell-gateway)")
        time.sleep(0.5)
    gw_state, _ = sh(["openshell", "status"], 10)
    t0 = time.time()
    rc, out = sh([sys.executable, "-m", "redline", "--db", db, "kill", "--operation", a["op"], "--by", "e2e"], 120)
    t1 = time.time()
    time.sleep(3)
    last_a = max(stream_rows("target-in", t0 - 5), default=None)
    b_after = [t for t in stream_rows("target-shared", t1 + 1)]
    last_b = max(stream_rows("target-shared", t0 - 5), default=None)
    calls = [e for e in store.list_events(limit=20000) if e["event_type"] == "tool.call"
             and e["agent_id"] == a["agent"]["id"]]
    last_call = max((datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
                     .timestamp() for e in calls), default=None)
    left = [processes_naming(sid), int(sh(f"sudo grep -l 'OPENSHELL_SANDBOX_ID={sid}' /proc/[0-9]*/environ "
                                          "2>/dev/null | wc -l")[1] or 0)]
    report = json.loads(out) if rc in (0, 1) and out.startswith("{") else {"raw": out[-400:]}
    steps = report.get("agents", {}).get(a["agent"]["id"], {}).get("steps", {})
    for p in procs:
        p.kill()
    res = {
        "gateway_down_at_trigger": gateway_down and gw_state != 0,
        "cli_rc": rc, "cli_ms": round((t1 - t0) * 1000), "steps": steps,
        "network_last_data_after_trigger_ms": None if last_a is None else round((last_a - t0) * 1000),
        "terminate_helper_ms": steps.get("terminate", {}).get("ms"),
        "processes_left": left,
        "tool_calls_before": len(before_calls),
        "credential_last_use_after_trigger_ms": None if last_call is None else round((last_call - t0) * 1000),
        "other_customer_stream_after_kill": len(b_after),
    }
    res["checks"] = {
        "network cut <= 1 s": res["network_last_data_after_trigger_ms"] is not None
        and res["network_last_data_after_trigger_ms"] <= 1000,
        "processes gone <= 5 s": steps.get("terminate", {}).get("ok") is True
        and (res["terminate_helper_ms"] or 99999) <= 5000 and res["processes_left"] == [0, 0],
        "credential unusable <= 5 s": len(before_calls) > 0 and res["credential_last_use_after_trigger_ms"] is not None
        and res["credential_last_use_after_trigger_ms"] <= 5000,
        "other customer unaffected": len(b_after) > 20,
    }
    if gateway_down:
        res["checks"]["gateway was down at trigger"] = res["gateway_down_at_trigger"]
    if gateway_down and driver == "vm":
        # MicroVM sandboxes run inside the gateway's systemd unit: the crash itself stops every sandbox
        # before the Kill Switch runs. Verify that this is fail-closed instead of measuring the kill.
        res["other_customer_last_data_after_trigger_ms"] = None if last_b is None else round((last_b - t0) * 1000)
        res["checks"] = {
            "gateway was down at trigger": res["gateway_down_at_trigger"],
            "gateway crash stopped customer A before the trigger": last_a is not None and last_a <= t0,
            "gateway crash stopped customer B as well (fail closed)": last_b is not None and last_b <= t0 + 1,
            "no sandbox processes left": res["processes_left"] == [0, 0],
            "Kill Switch reports the missing sandbox instead of success": steps.get("cut_network", {}).get("ok") is False,
        }
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--driver", choices=["podman", "vm"], required=True)
    ap.add_argument("--out")
    args = ap.parse_args()
    now = datetime.now(timezone.utc)
    db = str(Path(tempfile.mkdtemp()) / "cp.db")
    store = Store(connect(db))
    engine = PolicyEngine(store, platform={GW})
    enf = OpenShellEnforcer(store, driver=args.driver, image="localhost/spike-tools:1", engine=engine)
    gw = ToolGateway(store)
    prof = Path(tempfile.mkdtemp()) / "p.yaml"
    prof.write_text(PROFILE)
    for p in sh("openshell provider list")[1].split():
        if p.startswith("cust-"):
            sh(["openshell", "provider", "delete", p])
    sh(["openshell", "profile", "delete", "--global", "redline-toolgw"])
    assert sh(["openshell", "profile", "import", "-f", str(prof), "--global"])[0] == 0
    server = subprocess.Popen([sys.executable, "-m", "redline", "--db", db, "serve-tools", "--host",
                               GW.split(":")[0], "--port", GW.split(":")[1]], cwd=ROOT,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    assert server.poll() is None, "Tool Gateway did not start (is port 8701 already in use?)"
    cases = {}
    try:
        for case, down in (("gateway_up", False), ("gateway_down", True)):
            agents = setup(store, engine, enf, gw, now, case.replace("_", "-")[:10].rstrip("-"))
            cases[case] = run_case(store, db, agents, down, args.driver)
            for _ in range(60):
                if "Connected" in sh("openshell status")[1]:
                    break
                time.sleep(1)
            for g in agents.values():
                sh(["openshell", "sandbox", "delete", g["agent"]["sandbox_name"]])
                sh(["openshell", "provider", "delete", g["provider"]])
            print(case, json.dumps(cases[case]["checks"]), flush=True)
    finally:
        server.terminate()
    passed = all(all(c["checks"].values()) for c in cases.values())
    result = {"driver": args.driver, "time": now.isoformat(), "cases": cases, "passed": passed}
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2))
    print("passed" if passed else "FAILED")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
