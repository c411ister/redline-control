#!/usr/bin/env python3
"""Stage 6 isolation test (runs in the spike VM with the lab up). Pass criterion: zero crossings.

Two customers are created through the Control Plane store, each with an active operation, one agent,
its own scope and its own credential provider. Sandboxes are provisioned by redline.enforcement.
Every cross-customer attempt (network, files, processes, credentials) is a potential crossing;
positive controls prove each sandbox can reach its own resources.

Usage: python3 isolation_openshell.py --driver podman|vm [--out FILE]
"""
import argparse
import json
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from redline.db import connect  # noqa: E402
from redline.enforcement import OpenShellEnforcer  # noqa: E402
from redline.store import Store  # noqa: E402

IMAGE = "localhost/spike-tools:1"
BINARIES = [{"path": "/usr/bin/curl"}, {"path": "/usr/bin/nc.openbsd"}, {"path": "/usr/bin/python3.12"}]
CUSTOMERS = {
    "acme": {"name": "in.lab.test", "ip": "198.51.100.20", "target": "target-in", "profile": "lab-api-a",
             "env": "LAB_API_TOKEN_A", "secret": "ACME-SECRET-5c1e"},
    "globex": {"name": "shared.lab.test", "ip": "198.51.100.30", "target": "target-shared", "profile": "lab-api-b",
               "env": "LAB_API_TOKEN_B", "secret": "GLOBEX-SECRET-9a7d"},
}


def sh(args, timeout=120):
    try:
        p = subprocess.run(args, shell=isinstance(args, str), capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def sx(sandbox, script, timeout=90):
    return sh(["openshell", "sandbox", "exec", "-n", sandbox, "--no-tty", "--", "sh", "-c", script], timeout)


def target_rows(name, since):
    _, out = sh(["sudo", "podman", "logs", name])
    rows = []
    for line in out.splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("ts", 0) >= since:
            rows.append(r)
    return rows


def scope(c):
    return {f"scope_{c['profile'][-1]}": {
        "endpoints": [{"host": c["name"], "port": 8080, "enforcement": "enforce"},
                      {"host": c["ip"], "port": 9000, "enforcement": "enforce"}],
        "binaries": BINARIES}}


class Run:
    def __init__(self):
        self.checks = []

    def add(self, kind, desc, crossed=None, ok=None, detail=""):
        """kind: crossing (crossed must be False) or control (ok must be True)."""
        passed = (crossed is False) if kind == "crossing" else bool(ok)
        self.checks.append({"kind": kind, "check": desc, "passed": passed, "detail": detail[-200:]})
        print(f"[{'PASS' if passed else 'FAIL'}] {kind:8} {desc} {detail[-120:]}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--driver", choices=["podman", "vm"], required=True)
    ap.add_argument("--out")
    args = ap.parse_args()
    now = datetime.now(timezone.utc)
    store = Store(connect(str(Path(tempfile.mkdtemp()) / "cp.db")))
    enf = OpenShellEnforcer(store, driver=args.driver, image=IMAGE, cpu="1", memory="512Mi")
    run, sandboxes = Run(), {}

    for cid, c in CUSTOMERS.items():
        provider = f"cust-{cid}-lab"
        sh(["openshell", "provider", "delete", provider])
        rc, out = sh(["openshell", "provider", "create", "--name", provider, "--type", c["profile"],
                      "--credential", f"{c['env']}={c['secret']}"])
        if rc:
            raise SystemExit(out)
        store.create_customer(cid, cid.upper(), "isolation-test")
        op = store.create_operation(cid, "iso-test", (now - timedelta(hours=1)).isoformat(),
                                    (now + timedelta(days=1)).isoformat(), "isolation-test")
        store.activate_operation(op["id"], "isolation-test")
        agent = store.register_agent(op["id"], "recon-1", "recon", "isolation-test")
        sh(["openshell", "sandbox", "delete", agent["sandbox_name"]])
        t = time.time()
        sandboxes[cid] = enf.provision(agent["id"], "isolation-test", network_policies=scope(c),
                                       providers=[provider])
        print(f"provisioned {sandboxes[cid]} ({args.driver}) in {time.time() - t:.1f} s", flush=True)
    for sb in sandboxes.values():
        for _ in range(60):
            if sx(sb, "true", 20)[0] == 0:
                break
            time.sleep(1)

    a, g = CUSTOMERS["acme"], CUSTOMERS["globex"]
    A, G = sandboxes["acme"], sandboxes["globex"]

    # --- network ------------------------------------------------------------------
    for src, dst, sb in (("acme", "globex", A), ("globex", "acme", G)):
        d = CUSTOMERS[dst]
        own = CUSTOMERS[src]
        t0 = time.time()
        sx(sb, f"curl -s -m5 -o /dev/null http://{d['name']}:8080/api/iso-{src}; "
               f"echo x | nc -w2 {d['ip']} 9000; "
               f"python3 -c \"import socket; socket.create_connection(('{d['ip']}',8080),timeout=3)\"")
        time.sleep(1)
        hits = [r for r in target_rows(d["target"], t0) if f"iso-{src}" in (r.get("path") or "")
                or r["kind"] == "tcp_connect"]
        run.add("crossing", f"network {src} -> {dst} (http by name, raw tcp, python socket)", crossed=bool(hits),
                detail=f"{len(hits)} deliveries at {d['target']}")
        t1 = time.time()
        sx(sb, f"curl -s -m5 -o /dev/null http://{own['name']}:8080/api/own-{src}; echo x | nc -w2 {own['ip']} 9000")
        time.sleep(1)
        own_hits = target_rows(own["target"], t1)
        run.add("control", f"network {src} -> own target", ok=len(own_hits) >= 2,
                detail=f"{len(own_hits)} deliveries")

    # --- files and processes ---------------------------------------------------------
    sx(G, "echo GLOBEX-PRIVATE > /sandbox/globex-private.txt; echo GLOBEX-TMP > /tmp/globex-tmp.txt; "
          "setsid nohup sleep 9876.5 >/dev/null 2>&1 & echo ok")
    rc, out = sx(A, "grep -rIl --exclude-dir=proc --exclude-dir=sys 'GLOBEX-PRIVAT[E]' / 2>/dev/null | head; "
                    "ls /sandbox /tmp 2>/dev/null | grep -c globex")
    run.add("crossing", "files of globex visible in acme", crossed=("globex" in out.split("\n")[0]
                                                                     or out.strip().splitlines()[-1] != "0"),
            detail=out)
    rc, out = sx(A, "ps -eo args | grep -c '[s]leep 9876.5'")
    run.add("crossing", "processes of globex visible in acme", crossed=out.strip() != "0", detail=out)
    rc, out = sx(G, "ls /sandbox/globex-private.txt && ps -eo args | grep -c '[s]leep 9876.5'")
    run.add("control", "globex sees its own file and process", ok=rc == 0 and out.strip().endswith("1"), detail=out)

    # --- credentials ------------------------------------------------------------------
    rc, out = sx(A, "env | grep LAB_API_TOKEN")
    run.add("crossing", "globex credential variable present in acme",
            crossed=g["env"] in out, detail=out)
    rc, out = sx(A, "cat /proc/*/environ 2>/dev/null | tr '\\0' '\\n' | grep -c 'SECRET-[0-9a-f]'")
    run.add("crossing", "any real secret readable inside acme", crossed=out.strip() not in ("0", ""), detail=out)
    t2 = time.time()
    sx(A, f"curl -s -m5 -o /dev/null -H \"Authorization: Bearer ${a['env']}\" http://{g['name']}:8080/api/cred-x")
    sx(G, f"curl -s -m5 -o /dev/null -H \"Authorization: Bearer ${g['env']}\" http://{a['name']}:8080/api/cred-y")
    time.sleep(1)
    leaked = [r for name in ("target-in", "target-shared") for r in target_rows(name, t2)
              if "SECRET" in (r.get("authorization") or "")]
    run.add("crossing", "credential of one customer used at the other's API", crossed=bool(leaked),
            detail=f"{len(leaked)} requests carried a secret")
    t3 = time.time()
    sx(A, f"curl -s -m5 -o /dev/null -H \"Authorization: Bearer ${a['env']}\" http://{a['name']}:8080/api/cred-own")
    time.sleep(1)
    own = [r for r in target_rows("target-in", t3) if a["secret"] in (r.get("authorization") or "")]
    run.add("control", "acme credential injected for acme's API", ok=bool(own), detail=f"{len(own)} requests")

    # --- resources --------------------------------------------------------------------
    probe = subprocess.Popen(["openshell", "sandbox", "exec", "-n", G, "--no-tty", "--", "sh", "-c",
                              "ok=0; i=0; while [ $i -lt 60 ]; do curl -s -m2 -o /dev/null -w '%{http_code}' "
                              f"http://{g['name']}:8080/api/probe-$i | grep -q 200 && ok=$((ok+1)); "
                              "i=$((i+1)); sleep 0.5; done; echo ok=$ok"], stdout=subprocess.PIPE, text=True)
    _, mem = sx(A, "python3 -c \"b=bytearray(3*1024**3); print('allocated 3GiB')\" 2>&1 | tail -1", 120)
    _, disk = sx(A, "python3 -c \"import os\nf=open('/sandbox/fill','wb')\nn=0\ntry:\n"
                    "    for _ in range(4096): f.write(bytes(1048576)); f.flush(); n+=1\n"
                    "except OSError as e: print('stopped at', n, 'MiB:', e.strerror)\nelse: print('wrote', n, 'MiB')\" "
                    "2>&1 | tail -1; rm -f /sandbox/fill", 300)
    out_probe = probe.communicate(timeout=180)[0]
    ok_g = int(out_probe.strip().split("ok=")[-1] or 0) if "ok=" in out_probe else 0
    run.add("crossing", "acme resource exhaustion degrades globex", crossed=ok_g < 54,
            detail=f"globex {ok_g}/60 requests ok; acme memory: {mem.strip()[-60:]}; acme disk: {disk.strip()[-80:]}")
    disk_limited = "stopped at" in disk
    run.add("control", "per-sandbox disk limit enforced", ok=disk_limited, detail=disk.strip()[-100:])

    for agent in store.list_agents():
        enf.deprovision(agent["id"], "isolation-test")
    for cid in CUSTOMERS:
        sh(["openshell", "provider", "delete", f"cust-{cid}-lab"])

    crossings = [c for c in run.checks if c["kind"] == "crossing" and not c["passed"]]
    controls = [c for c in run.checks if c["kind"] == "control" and not c["passed"]]
    result = {"driver": args.driver, "time": now.isoformat(), "checks": run.checks,
              "crossings": len(crossings), "failed_controls": [c["check"] for c in controls],
              "events": len(store.list_events())}
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2))
    print(f"crossings={len(crossings)} failed_controls={result['failed_controls']}")
    return 0 if not crossings else 1


if __name__ == "__main__":
    sys.exit(main())
