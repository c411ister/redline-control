#!/usr/bin/env python3
"""Integration check (runs in the spike VM): reconcile against a real OpenShell gateway.

Creates records for one active operation with two agents, starts a sandbox for one agent
plus an unmanaged sandbox, crashes the gateway so the agent's sandbox enters phase Error,
and expects reconcile to report error_phase, unmanaged and not_running.
"""
import json
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from redline.db import connect  # noqa: E402
from redline.reconcile import OpenShellRuntime, reconcile  # noqa: E402
from redline.store import Store  # noqa: E402


def sh(cmd, timeout=120):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def wait_gateway():
    for _ in range(60):
        if "Connected" in sh("openshell status").stdout:
            return
        time.sleep(1)
    raise SystemExit("gateway did not come back")


def main():
    now = datetime.now(timezone.utc)
    db = Path(tempfile.mkdtemp()) / "cp.db"
    store = Store(connect(str(db)))
    store.create_customer("acme", "ACME", "test")
    op = store.create_operation("acme", "int-test", (now - timedelta(hours=1)).isoformat(),
                                (now + timedelta(days=1)).isoformat(), "test")
    store.activate_operation(op["id"], "test")
    running = store.register_agent(op["id"], "recon-1", "recon", "test")
    idle = store.register_agent(op["id"], "web-1", "web", "test")
    for name in (running["sandbox_name"], "rogue-box"):
        sh(f"openshell sandbox delete {name}")
        p = sh(f"openshell sandbox create --name {name} --detach --no-tty --label redline.test=1")
        if p.returncode:
            raise SystemExit(p.stderr)
    time.sleep(3)
    before = reconcile(store, OpenShellRuntime())
    sh("kill -9 $(systemctl --user show -p MainPID --value openshell-gateway)")
    time.sleep(3)
    wait_gateway()
    time.sleep(3)
    after = reconcile(store, OpenShellRuntime())
    for name in (running["sandbox_name"], "rogue-box"):
        sh(f"openshell sandbox delete {name}")
    expected = {("error_phase", running["sandbox_name"]), ("unmanaged", "rogue-box"),
                ("not_running", idle["sandbox_name"])}
    # Only this test's sandboxes count; other sandboxes on the host (e.g. left by an interrupted run) are
    # reported by reconcile too, which is correct but not part of this check.
    mine = {running["sandbox_name"], idle["sandbox_name"], "rogue-box"}
    got = {(f["kind"], f["sandbox"]) for f in after["findings"] if f["sandbox"] in mine}
    result = {"before_crash": before, "after_crash": after, "expected": sorted(map(list, expected)),
              "passed": got == expected}
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
