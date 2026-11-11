"""Provisions and removes agent sandboxes on the enforcement host (stage 6, REQ-08).

Isolation rules enforced here, in addition to OpenShell:
  - one sandbox per agent, named after the agent record (unique across customers);
  - only registered agents of active operations of active customers get a sandbox;
  - credential providers must belong to the agent's customer (name prefix `cust-<customer>-`);
  - every policy passes the baseline lint before it reaches OpenShell;
  - Podman sandboxes get per-sandbox CPU and memory limits; MicroVM limits are set per driver
    in the gateway configuration (vcpus, mem_mib, overlay_disk_mib).
"""
import os
import subprocess
import tempfile

from . import events, policy
from .store import Conflict, Invalid

DEFAULT_IMAGE = os.environ.get(
    "REDLINE_SANDBOX_IMAGE",
    "nvcr.io/nvidia/base/ubuntu@sha256:885f91c0c28c2b58979825ee254ab9bdd3eee60b477afc557a213cbf8c81e066")
# The only OpenShell version the spike evaluated (ADR 0001). Any other version must go through the spike
# again before it is used for customer sandboxes (REQ-17).
SUPPORTED_OPENSHELL = "0.1.7"


def provider_prefix(customer_id):
    return f"cust-{customer_id}-"


class OpenShellEnforcer:
    def __init__(self, store, cli="openshell", driver="podman", runner=None, image=DEFAULT_IMAGE,
                 cpu="1", memory="1Gi", engine=None):
        if driver not in ("podman", "vm"):
            raise ValueError("driver must be podman or vm")
        self.store, self.cli, self.driver, self.image = store, cli, driver, image
        self.cpu, self.memory = cpu, memory
        # With a Policy Engine, sandboxes get the operation's active scope and are verified after creation.
        self.engine = engine
        self.runner = runner or (lambda args: subprocess.run(args, capture_output=True, text=True, timeout=600))

    def _event(self, agent, action, decision, reason, by, **details):
        self.store.record(events.build("agent.change", actor=by, target=f"sandbox:{agent['sandbox_name']}",
                                       action=action, decision=decision, reason=reason,
                                       customer_id=agent["customer_id"], operation_id=agent["operation_id"],
                                       source="enforcer", details=details or None))

    def check_version(self):
        p = self.runner([self.cli, "--version"])
        version = (p.stdout or "").strip().split()[-1] if p.returncode == 0 and (p.stdout or "").strip() else "unknown"
        if version != SUPPORTED_OPENSHELL:
            raise Invalid(f"OpenShell {version} is not the evaluated version {SUPPORTED_OPENSHELL}; "
                          "rerun the spike before using it (REQ-17)")
        return version

    def provision(self, agent_id, by, network_policies=None, providers=(), image=None):
        """network_policies=None: the active scope of the operation (deny-all without one)."""
        agent = self.store.get_agent(agent_id)
        op = self.store.get_operation(agent["operation_id"])
        customer = self.store.get_customer(agent["customer_id"])
        try:
            if not getattr(self, "_version_ok", False):
                self.check_version()
                self._version_ok = True
            if agent["status"] != "registered":
                raise Conflict("agent is retired")
            if op["status"] != "active":
                raise Conflict(f"operation is {op['status']}")
            if customer["status"] != "active":
                raise Conflict("customer is disabled")
            foreign = [p for p in providers if not p.startswith(provider_prefix(customer["id"]))]
            if foreign:
                raise Invalid(f"providers {foreign} do not belong to customer {customer['id']}")
            if network_policies is None and self.engine is not None:
                network_policies = self.engine.network_policies_for(op["id"])
            pol = policy.build(network_policies)
            problems = policy.lint(pol)
            if problems:
                raise Invalid("policy rejected: " + "; ".join(problems))
        except (Conflict, Invalid) as e:
            self._event(agent, "provision", "Deny", str(e), by)
            raise

        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write(policy.render(pol))
            path = f.name
        try:
            args = [self.cli, "sandbox", "create", "--name", agent["sandbox_name"], "--from", image or self.image,
                    "--policy", path, "--detach", "--no-tty",
                    "--label", f"redline.customer={customer['id']}",
                    "--label", f"redline.operation={op['id']}",
                    "--label", f"redline.agent={agent['id']}"]
            if self.driver == "podman":
                args += ["--cpu", self.cpu, "--memory", self.memory]
            for p in providers:
                args += ["--provider", p]
            result = self.runner(args)
        finally:
            os.unlink(path)
        if result.returncode != 0:
            err = (result.stderr or result.stdout or "").strip()[-300:]
            self._event(agent, "provision", "Deny", f"openshell create failed: {err}", by)
            raise RuntimeError(f"sandbox create failed: {err}")
        if self.engine is not None:
            problems = self.engine.verify(agent["sandbox_name"], pol["network_policies"])
            if problems:
                self.engine._set(agent["sandbox_name"], {})
                self._event(agent, "provision", "Deny-FailClosed", "; ".join(problems)[:500], by)
                raise RuntimeError(f"effective policy differs from the approved scope: {problems}")
        sandbox_id = self.sandbox_id(agent["sandbox_name"])
        self.store.set_agent_runtime(agent["id"], sandbox_id, providers)
        self._event(agent, "provision", "Allow", f"sandbox created ({self.driver})", by,
                    driver=self.driver, providers=list(providers), sandbox_id=sandbox_id)
        return agent["sandbox_name"]

    def sandbox_id(self, name):
        p = self.runner([self.cli, "sandbox", "get", name])
        for line in (p.stdout or "").splitlines():
            if line.strip().startswith("Id:"):
                return line.split(":", 1)[1].strip()
        return None

    def deprovision(self, agent_id, by):
        agent = self.store.get_agent(agent_id)
        result = self.runner([self.cli, "sandbox", "delete", agent["sandbox_name"]])
        ok = result.returncode == 0
        self._event(agent, "deprovision", "Allow" if ok else "Deny",
                    "sandbox deleted" if ok else f"delete failed: {(result.stderr or '').strip()[-200:]}", by)
        if not ok:
            raise RuntimeError(f"sandbox delete failed for {agent['sandbox_name']}")
