"""Command line: python -m redline {init,serve,reconcile} --db PATH"""
import argparse
import ipaddress
import json
import sys

from .db import connect
from .reconcile import OpenShellRuntime, reconcile
from .store import Store


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_specific(host):
    """A single unicast address: not a wildcard and not a hostname that could resolve elsewhere."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not ip.is_unspecified and not ip.is_multicast


def main(argv=None):
    ap = argparse.ArgumentParser(prog="redline")
    ap.add_argument("--db", default="redline.db")
    sub = ap.add_subparsers(dest="cmd", required=True)
    init = sub.add_parser("init", help="create the database and the first admin (prints its token once)")
    init.add_argument("--admin", required=True)
    serve = sub.add_parser("serve", help="run the API (localhost only)")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8700)
    sub.add_parser("reconcile", help="compare runtime sandboxes with records")
    sub.add_parser("tick", help="expire scopes whose validity has ended (run every minute)")
    kill = sub.add_parser("kill", help="Kill Switch without the API (works while the gateway is down)")
    target = kill.add_mutually_exclusive_group(required=True)
    target.add_argument("--agent")
    target.add_argument("--operation")
    kill.add_argument("--mode", choices=["full", "network"], default="full")
    kill.add_argument("--by", default="cli")
    au = sub.add_parser("audit", help="audit chain: verify, checkpoint, ingest OpenShell logs, retention")
    au.add_argument("action", choices=["verify", "checkpoint", "ingest", "retention"])
    au.add_argument("--operation", help="ingest: operation whose sandboxes are read")
    au.add_argument("--export-to", help="checkpoint: also append it to this external file")
    tools = sub.add_parser("serve-tools", help="run the agent-facing Tool Gateway on one specific address")
    tools.add_argument("--host", required=True)
    tools.add_argument("--port", type=int, default=8701)
    args = ap.parse_args(argv)

    if args.cmd == "init":
        store = Store(connect(args.db))
        if store.has_operators():
            sys.exit("database already has operators; create more through the API")
        token = store.create_operator(args.admin, "admin", "bootstrap")
        print(f"admin {args.admin} created; token (shown once): {token}")
    elif args.cmd == "serve":
        if not is_loopback(args.host):
            sys.exit(f"refusing to bind to {args.host}: the API must stay on localhost (REQ-13)")
        import uvicorn
        from .api import create_app
        uvicorn.run(create_app(args.db), host=args.host, port=args.port, log_level="info")
    elif args.cmd == "serve-tools":
        if not is_specific(args.host):
            sys.exit(f"refusing to bind to {args.host}: the Tool Gateway listens on one specific address")
        import uvicorn
        from .toolgw import create_agent_app
        uvicorn.run(create_agent_app(Store(connect(args.db))), host=args.host, port=args.port, log_level="info")
    elif args.cmd == "tick":
        from .killswitch import KillSwitch
        from .policy_engine import PolicyEngine
        store = Store(connect(args.db))
        print(json.dumps(PolicyEngine(store, killswitch=KillSwitch(store)).expire(by="tick"), indent=2))
    elif args.cmd == "kill":
        from .killswitch import KillSwitch
        ks = KillSwitch(Store(connect(args.db)))
        by = f"cli:{args.by}"
        report = (ks.kill_agents([args.agent], by, args.mode) if args.agent
                  else ks.kill_operation(args.operation, by, args.mode))
        print(json.dumps(report, indent=2))
        return 0 if all(st.get("ok") for a in report["agents"].values() for st in a["steps"].values()) else 1
    elif args.cmd == "audit":
        from . import audit
        store = Store(connect(args.db))
        if args.action == "verify":
            result = audit.verify(store, audit.load_key(args.db, create=False))
        elif args.action == "checkpoint":
            result = audit.checkpoint(store, audit.load_key(args.db), args.export_to)
        elif args.action == "ingest":
            if not args.operation:
                sys.exit("--operation is required for ingest")
            result = {a["sandbox_name"]: audit.ingest_from_openshell(store, a) for a in store.list_agents(args.operation)}
        else:
            result = audit.apply_retention(store, "cli")
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok", True) else 1
    elif args.cmd == "reconcile":
        report = reconcile(Store(connect(args.db)), OpenShellRuntime(), actor="cli")
        print(json.dumps(report, indent=2))
        return 1 if any(f["kind"] != "not_running" for f in report["findings"]) else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
