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
    elif args.cmd == "reconcile":
        report = reconcile(Store(connect(args.db)), OpenShellRuntime(), actor="cli")
        print(json.dumps(report, indent=2))
        return 1 if any(f["kind"] != "not_running" for f in report["findings"]) else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
