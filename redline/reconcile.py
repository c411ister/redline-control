"""Compares sandboxes in the runtime with Control Plane records (REQ-10, TH-39).

Findings:
  unmanaged      a sandbox runs that no registered agent owns
  should_not_run a sandbox runs for a retired agent or a closed/planned operation
  error_phase    a sandbox of a registered agent reports phase Error (e.g. after a gateway crash)
  not_running    a registered agent of an active operation has no sandbox (informational)

Killing flagged sandboxes is the Kill Switch's job (stage 9); this module only detects and records.
"""
import subprocess
from dataclasses import dataclass

from . import events


@dataclass
class RuntimeSandbox:
    name: str
    phase: str


class OpenShellRuntime:
    """Reads sandboxes from the OpenShell CLI of the enforcement host."""

    def __init__(self, cli="openshell", runner=None):
        self.cli = cli
        self.runner = runner or (lambda args: subprocess.run(args, capture_output=True, text=True, timeout=30))

    def list_sandboxes(self):
        p = self.runner([self.cli, "sandbox", "list"])
        if p.returncode != 0:
            raise RuntimeError(f"openshell sandbox list failed: {(p.stderr or p.stdout).strip()[:200]}")
        return parse_sandbox_list(p.stdout)


def parse_sandbox_list(text):
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines or lines[0].strip().startswith("No sandboxes"):
        return []
    header = lines[0].split()
    if header[:1] != ["NAME"] or "PHASE" not in header:
        raise ValueError(f"unexpected sandbox list header: {lines[0]!r}")
    result = []
    for line in lines[1:]:
        cols = line.split()
        result.append(RuntimeSandbox(name=cols[0], phase=cols[-1]))
    return result


def reconcile(store, runtime, actor="reconciler"):
    sandboxes = {s.name: s for s in runtime.list_sandboxes()}
    agents = {a["sandbox_name"]: a for a in store.list_agents()}
    findings = []

    for name, sb in sandboxes.items():
        agent = agents.get(name)
        if agent is None:
            findings.append({"kind": "unmanaged", "sandbox": name, "phase": sb.phase})
        elif agent["status"] != "registered" or agent["operation_status"] != "active":
            findings.append({"kind": "should_not_run", "sandbox": name, "phase": sb.phase,
                             "agent_id": agent["id"], "agent_status": agent["status"],
                             "operation_status": agent["operation_status"]})
        elif sb.phase.lower() == "error":
            findings.append({"kind": "error_phase", "sandbox": name, "phase": sb.phase, "agent_id": agent["id"]})

    for name, agent in agents.items():
        if agent["status"] == "registered" and agent["operation_status"] == "active" and name not in sandboxes:
            findings.append({"kind": "not_running", "sandbox": name, "agent_id": agent["id"]})

    for f in findings:
        if f["kind"] == "not_running":
            continue
        agent = agents.get(f["sandbox"])
        store.record(events.build(
            "enforcement.health", actor=actor, target=f"sandbox:{f['sandbox']}", action="reconcile",
            decision="Deny", reason=f"{f['kind']} (phase {f.get('phase')})",
            customer_id=agent["customer_id"] if agent else events.PLATFORM,
            operation_id=agent["operation_id"] if agent else events.PLATFORM,
            source="reconciler", details={"finding": f}))
    return {"sandboxes": len(sandboxes), "agents": len(agents), "findings": findings}
