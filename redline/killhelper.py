#!/usr/bin/env python3
"""Privileged kill-switch helper (REQ-02). Runs as root, standard library only.

  redline-killhelper cut     <sandbox-uuid>   L1: drop all egress of the sandbox's supervisor (nftables)
  redline-killhelper restore <sandbox-uuid>   remove the L1 drop
  redline-killhelper kill    <sandbox-uuid>   L2: SIGKILL the sandbox (workload, supervisor, VM)
  redline-killhelper status  <sandbox-uuid>

Fixed operations only: the single argument must be an OpenShell sandbox UUID; nothing is passed to a
shell. The sandbox is located through /proc (the supervisor's OPENSHELL_SANDBOX_ID), so the helper works
while the OpenShell gateway is down. Every call is appended to /var/log/redline-killhelper.log and the
result is printed as one JSON line. Install root-owned and allow the Control Plane account to run
exactly this file through sudo (lab/vm/provision.sh).
"""
import json
import os
import pwd
import re
import signal
import subprocess
import sys
import time

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CGROUP_ROOT = "/sys/fs/cgroup"
REDLINE_CGROUP = "redline"
LOG = os.environ.get("REDLINE_KILLHELPER_LOG", "/var/log/redline-killhelper.log")
PROC = "/proc"


def table_name(sid):
    return "rl_" + sid.replace("-", "")


def _pids():
    return [int(p) for p in os.listdir(PROC) if p.isdigit()]


def _read(path, binary=False):
    try:
        with open(path, "rb" if binary else "r") as f:
            return f.read()
    except OSError:
        return b"" if binary else ""


def supervisors(sid):
    """PIDs whose environment carries this sandbox id (the OpenShell supervisor)."""
    needle = f"OPENSHELL_SANDBOX_ID={sid}".encode()
    return [p for p in _pids() if needle in _read(f"{PROC}/{p}/environ", True).split(b"\0")]


def cmdline_matches(sid):
    """Processes that name the sandbox on their command line (MicroVM runner, conmon)."""
    me = os.getpid()
    return [p for p in _pids() if p != me and sid.encode() in _read(f"{PROC}/{p}/cmdline", True)]


def cgroup_of(pid):
    line = _read(f"{PROC}/{pid}/cgroup").strip()
    return line.split("::", 1)[1] if "::" in line else None


def _other_sandbox_in(cgroup, sid):
    procs = _read(f"{CGROUP_ROOT}{cgroup}/cgroup.procs").split()
    for p in procs:
        env = _read(f"{PROC}/{p}/environ", True)
        m = re.search(rb"OPENSHELL_SANDBOX_ID=([0-9a-f-]{36})", env)
        if m and m.group(1).decode() != sid:
            return True
    return False


def dedicated_cgroup(sid, pids):
    """Return a cgroup that holds only this sandbox's supervisor, moving it there if needed (MicroVM)."""
    cg = cgroup_of(pids[0])
    if cg and not _other_sandbox_in(cg, sid):
        return cg, False
    target = f"/{REDLINE_CGROUP}/{sid}"
    os.makedirs(f"{CGROUP_ROOT}{target}", exist_ok=True)
    for p in pids:
        with open(f"{CGROUP_ROOT}{target}/cgroup.procs", "w") as f:
            f.write(str(p))
    return target, True


def nft(ruleset=None, args=()):
    cmd = ["nft"] + (["-f", "-"] if ruleset is not None else list(args))
    p = subprocess.run(cmd, input=ruleset, capture_output=True, text=True, timeout=10)
    return p.returncode, (p.stderr or p.stdout).strip()


def cut(sid):
    sup = supervisors(sid)
    if not sup:
        return {"ok": False, "error": "sandbox supervisor not found"}
    cg, migrated = dedicated_cgroup(sid, sup)
    rel = cg.lstrip("/")
    ruleset = (f"table inet {table_name(sid)} {{\n chain out {{\n"
               f"  type filter hook output priority -10; policy accept;\n"
               f"  socket cgroupv2 level {rel.count('/') + 1} \"{rel}\" counter drop\n }}\n}}\n")
    nft(args=("delete", "table", "inet", table_name(sid)))
    rc, err = nft(ruleset)
    return {"ok": rc == 0, "cgroup": cg, "migrated": migrated, "supervisors": sup, **({"error": err} if rc else {})}


def restore(sid):
    rc, err = nft(args=("delete", "table", "inet", table_name(sid)))
    return {"ok": rc == 0 or "No such file" in err, **({"error": err} if rc and "No such file" not in err else {})}


def tcp_sockets(pids):
    """(local, peer) of TCP sockets owned by the given PIDs (the supervisor proxies the sandbox's traffic)."""
    p = subprocess.run(["ss", "-tanpH"], capture_output=True, text=True, timeout=10)
    found = []
    for line in p.stdout.splitlines():
        cols = line.split()
        if len(cols) >= 6 and any(f"pid={pid}," in line for pid in pids):
            found.append((cols[3], cols[4]))
    return found


def destroy_sockets(pairs):
    """Data queued before the cut must never be delivered: orphaned sockets would flush it once the
    L1 rule is removed. ss -K destroys them (needs CONFIG_INET_DIAG_DESTROY)."""
    destroyed = 0
    for local, peer in pairs:
        lhost, lport = local.rsplit(":", 1)
        phost, pport = peer.rsplit(":", 1)
        p = subprocess.run(["ss", "-K", "-tanH", "src", lhost.strip("[]"), "sport", "=", lport,
                            "dst", phost.strip("[]"), "dport", "=", pport], capture_output=True, text=True, timeout=10)
        destroyed += bool(p.stdout.strip())
    return destroyed


def kill(sid):
    sup = supervisors(sid)
    sockets = tcp_sockets(sup) if sup else []
    targets = set(sup) | set(cmdline_matches(sid))
    owner = None
    for p in list(targets):
        try:
            owner = owner or pwd.getpwuid(os.stat(f"{PROC}/{p}").st_uid).pw_name
        except (OSError, KeyError):
            pass
    containers = []
    if owner:
        uid = pwd.getpwnam(owner).pw_uid
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "XDG_RUNTIME_DIR": f"/run/user/{uid}", "HOME": "/tmp"}
        p = subprocess.run(["runuser", "-u", owner, "--", "podman", "ps", "-q", "--filter", f"name={sid}"],
                           capture_output=True, text=True, timeout=10, env=env)
        containers = p.stdout.split()
        if containers:
            subprocess.run(["runuser", "-u", owner, "--", "podman", "kill", *containers],
                           capture_output=True, text=True, timeout=10, env=env)
    for p in targets:
        try:
            os.kill(p, signal.SIGKILL)
        except ProcessLookupError:
            pass
    deadline = time.time() + 5
    alive = [p for p in targets if _state(p) not in ("", "Z", "X")]
    while alive and time.time() < deadline:
        time.sleep(0.05)
        alive = [p for p in alive if _state(p) not in ("", "Z", "X")]
    destroyed = destroy_sockets(sockets)
    return {"ok": not alive, "killed": sorted(targets), "containers": containers, "alive": alive,
            "sockets_destroyed": destroyed}


def _state(pid):
    """Process state letter, "" if gone. Parsed after the last ')' because comm may contain spaces."""
    stat = _read(f"{PROC}/{pid}/stat")
    return stat.rsplit(")", 1)[1].split()[0] if ")" in stat else ""


def status(sid):
    rc, _ = nft(args=("list", "table", "inet", table_name(sid)))
    return {"ok": True, "cut": rc == 0, "supervisors": supervisors(sid)}


OPS = {"cut": cut, "restore": restore, "kill": kill, "status": status}


def main(argv):
    if len(argv) != 2 or argv[0] not in OPS or not UUID.match(argv[1]):
        print(json.dumps({"ok": False, "error": "usage: redline-killhelper {cut|restore|kill|status} <sandbox-uuid>"}))
        return 2
    op, sid = argv
    t0 = time.time()
    try:
        result = OPS[op](sid)
    except Exception as e:  # report, never hide, a failed kill
        result = {"ok": False, "error": f"{type(e).__name__}: {e}"}
    result.update(op=op, sandbox_id=sid, ms=round((time.time() - t0) * 1000))
    line = json.dumps(result)
    try:
        with open(LOG, "a") as f:
            f.write(json.dumps({"ts": time.time(), "caller_uid": int(os.environ.get("SUDO_UID", os.getuid())),
                                **result}) + "\n")
    except OSError:
        pass
    print(line)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
