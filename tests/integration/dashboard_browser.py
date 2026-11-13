#!/usr/bin/env python3
"""Stage 11 browser check of the dashboard (runs on the developer host; needs requirements-dev.txt).

Serves the real Control Plane app on 127.0.0.1 with fake runtime helpers, seeds two customers, events that
carry XSS payloads (as a hostile target could produce), and drives the dashboard in headless Chromium.

Usage: .venv/bin/python tests/integration/dashboard_browser.py [--out FILE] [--screenshot FILE]
"""
import argparse
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import uvicorn
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from redline import audit, events  # noqa: E402
from redline.api import create_app  # noqa: E402
from redline.db import connect  # noqa: E402
from redline.policy_engine import PolicyEngine  # noqa: E402
from redline.store import Store  # noqa: E402

XSS = ["<img src=x onerror=alert('xss-target')>", "<script>alert('xss-reason')</script>",
       "\"><svg onload=alert('xss-ocsf')>"]


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def seed(db):
    now = datetime.now(timezone.utc)
    store = Store(connect(db))
    tokens = {name: store.create_operator(name, role, "seed") for name, role in
              (("alice", "admin"), ("bob", "operator"), ("gina", "operator"), ("dave", "auditor"))}
    ops = {}
    for cid in ("acme", "globex"):
        store.create_customer(cid, cid.title(), "seed")
        op = store.create_operation(cid, "q4-pentest", iso(now - timedelta(hours=1)), iso(now + timedelta(days=3)),
                                    "seed")
        ops[cid] = store.activate_operation(op["id"], "seed")
        for i, (name, role) in enumerate((("recon-1", "recon"), ("web-1", "web"))):
            a = store.register_agent(op["id"], name, role, "seed")
            store.set_agent_runtime(a["id"], f"0000000{i}-0000-4000-8000-{cid[:4].encode().hex():0>12}", [])
    store.conn.execute("INSERT INTO operator_customers VALUES ('gina', 'globex')")
    engine = PolicyEngine(store, runner=lambda a: subprocess.CompletedProcess(a, 0, "{}", ""))
    engine.submit(ops["acme"]["id"], {
        "targets": [{"name": "web", "hosts": ["in.lab.test"], "ips": ["198.51.100.20/32"], "ports": [8080]}],
        "binaries": ["/usr/bin/curl"], "tools": {"curl": {}}, "valid_from": iso(now - timedelta(minutes=30)),
        "valid_until": iso(now + timedelta(days=1))}, "operator:bob")
    agent = [a for a in store.list_agents(ops["acme"]["id"]) if a["name"] == "recon-1"][0]
    store.record(events.build("tool.call", actor=agent["id"], target=XSS[0], action="call curl", decision="Deny",
                              reason=XSS[1], customer_id="acme", operation_id=ops["acme"]["id"],
                              source="tool-gateway"))
    t = int(now.timestamp())
    audit.ingest(store, agent, [f"[{t}.000] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/curl(0) -> "
                                f"{XSS[2].replace(' ', '')}:80 [reason:transparent_tcp_policy_denied]"])
    audit.load_key(db)
    return tokens, ops


def wait(condition, timeout=15):
    """Poll from Python: the dashboard's CSP forbids the string evaluation behind wait_for_function."""
    end = time.time() + timeout
    while time.time() < end:
        if condition():
            return
        time.sleep(0.1)
    raise TimeoutError("condition not met")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--screenshot")
    args = ap.parse_args()
    db = str(Path(tempfile.mkdtemp()) / "cp.db")
    tokens, ops = seed(db)
    helper_calls = []
    app = create_app(db, kill_helper=lambda op, sid: helper_calls.append((op, sid)) or {"ok": True, "killed": [1]},
                     kill_runner=lambda a: subprocess.CompletedProcess(a, 0, "", ""))
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(50):
        if server.started:
            break
        time.sleep(0.1)
    base = f"http://127.0.0.1:{port}"
    checks, dialogs, console = [], [], []

    def check(name, passed, **detail):
        checks.append({"check": name, "passed": bool(passed), **detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {name} {json.dumps(detail)[:150]}", flush=True)

    def on_dialog(d):
        dialogs.append((d.type, d.message))
        d.accept()

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        page.on("dialog", on_dialog)
        page.on("console", lambda m: console.append((m.type, m.text)))

        def sign_in(name):
            page.goto(f"{base}/")
            if page.is_visible("#logout"):
                page.click("#logout")
            page.fill("#token", tokens[name])
            page.click("#login-form button")
            page.wait_for_selector("#app:not([hidden])")

        page.goto(f"{base}/")
        check("root redirects to the dashboard", page.url.endswith("/dashboard/"))
        page.fill("#token", "wrong-token")
        page.click("#login-form button")
        wait(lambda: page.text_content("#login-error"))
        check("wrong token is refused", page.is_hidden("#app"), error=page.text_content("#login-error"))

        sign_in("alice")
        check("admin sees both customers' operations", page.locator("#operations button").count() == 2)
        page.click(f"button[data-op='{ops['acme']['id']}']")
        page.wait_for_selector("#agents tr")
        wait(lambda: page.locator("#events tr").count() > 3)
        check("agents and scope versions shown", page.locator("#agents tr").count() == 2
              and "draft" in page.text_content("#scopes"))
        events_text = page.text_content("#events")
        injected = page.locator("#events img, #events svg, #events script, #correlation img, #correlation svg").count()
        check("XSS payloads from targets render as text", all(x.replace(" ", "") in events_text.replace(" ", "")
                                                               for x in XSS[:2]) and injected == 0,
              injected_elements=injected)
        check("denied events are highlighted", page.locator("#events tr.deny").count() >= 2)

        page.click("#verify")
        wait(lambda: page.text_content("#verify-status").startswith("intact"))
        check("audit chain verified from the dashboard", True, status=page.text_content("#verify-status"))

        page.click("#scopes button")
        page.wait_for_selector("#scope-approve-row:not([hidden])")
        rules = page.text_content("#scope-rules")
        page.click("#scope-approve")
        wait(lambda: "approved" in page.text_content("#toast"))
        check("scope rules reviewed and approved by a second person", "allowed_ips" in rules
              and "approved" in page.text_content("#scopes"))

        page.locator("#agents tr", has_text="recon-1").locator("button.danger").click()
        wait(lambda: "recon-1" in page.text_content("#toast"))
        check("agent killed from the dashboard (network cut before kill)",
              [c[0] for c in helper_calls][:2] == ["cut", "kill"] and "retired" in page.text_content("#agents"),
              toast=page.text_content("#toast"))
        if args.screenshot:
            page.screenshot(path=args.screenshot, full_page=True)

        sign_in("gina")
        ops_text = page.text_content("#operations")
        wait(lambda: page.locator("#events tr").count() > 0)
        check("customer-scoped operator sees only her customer", "Globex" in ops_text and "Acme" not in ops_text
              and "acme" not in page.text_content("#events"))

        sign_in("dave")
        page.click(f"button[data-op='{ops['globex']['id']}']")
        page.wait_for_selector("#agents tr")
        check("auditor gets no kill or ingest controls", page.is_hidden("#op-actions")
              and page.locator("#agents button").count() == 0)

        alerts = [d for d in dialogs if d[0] == "alert"]
        csp = [m for m in console if "Content Security Policy" in m[1] or "Refused" in m[1]]
        check("no script from data ran (no alert dialogs)", not alerts, alerts=alerts)
        check("no Content Security Policy violations by the dashboard", not csp, violations=csp[:3])
        page.click("#logout")
        page.reload()
        check("token is not kept after sign-out", page.is_visible("#login") and page.is_hidden("#app"))
        browser.close()
    server.should_exit = True

    passed = all(c["passed"] for c in checks)
    if args.out:
        Path(args.out).write_text(json.dumps({"checks": checks, "passed": passed}, indent=2))
    print("passed" if passed else "FAILED")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
