#!/usr/bin/env python3
"""Runs a tool through the Redline Tool Gateway (copied into agent sandboxes; stdlib only).

  python3 agent_tool.py <tool> [--target T ...] -- <argv...>

RL_TOOLGW_URL is the gateway address; RL_TOOLGW_TOKEN is the agent token. In a sandbox the token is an
OpenShell placeholder that the proxy replaces with the real value only on requests to the gateway.
Exit code 126 means the gateway denied the call.
"""
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request


def post(path, body):
    req = urllib.request.Request(os.environ["RL_TOOLGW_URL"].rstrip("/") + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {os.environ['RL_TOOLGW_TOKEN']}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def main(argv):
    if "--" not in argv or not argv:
        sys.exit(__doc__)
    sep = argv.index("--")
    head, tool_argv = argv[:sep], argv[sep + 1:]
    tool, targets = head[0], [head[i + 1] for i, a in enumerate(head) if a == "--target"]
    status, decision = post("/v1/tool-calls", {"tool": tool, "argv": tool_argv, "targets": targets})
    if status != 200:
        print(f"denied: {decision.get('reason') or decision}", file=sys.stderr)
        return 126
    proc = subprocess.run([tool] + tool_argv, capture_output=True, text=True)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    post(f"/v1/tool-calls/{decision['call_id']}/result",
         {"exit_code": proc.returncode, "summary": proc.stdout[-500:]})
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
