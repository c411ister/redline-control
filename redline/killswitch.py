"""Kill Switch (stage 9, REQ-01, REQ-12).

Order for every affected agent, phase by phase across all agents so that the network of every agent
is cut first:
  1. revoke the agent's Tool Gateway token (issuer-side, immediate)
  2. cut_network: L1 nftables drop on the sandbox supervisor          (criterion: <= 1 s)
  3. terminate:   L2 SIGKILL of workload, supervisor and VM processes   (criterion: <= 5 s)
  4. cleanup: delete the sandbox in OpenShell (this also drops its provider credentials), retire the
     agent, remove the L1 rule. The credentials are already unusable after step 2 (criterion: <= 5 s).

mode=network stops after step 2 and detaches the agent's providers while the sandbox is still alive to
acknowledge it, so a later restore_network does not bring the credentials back.

Steps 1-3 do not need the OpenShell gateway: the helper locates the sandbox through /proc using the
sandbox id recorded at provisioning (TH-30). Steps 4-5 need the gateway; when it is down they are
reported as pending and can be repeated with the same call.
"""
import json
import os
import subprocess
import time

from . import events

HELPER = os.environ.get("REDLINE_KILLHELPER", "/usr/local/sbin/redline-killhelper")


def sudo_helper(op, sandbox_id):
    p = subprocess.run(["sudo", "-n", HELPER, op, sandbox_id], capture_output=True, text=True, timeout=20)
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "error": (p.stderr or p.stdout).strip()[-300:] or f"helper exit {p.returncode}"}


class KillSwitch:
    def __init__(self, store, helper=sudo_helper, cli="openshell", runner=None):
        self.store, self.helper, self.cli = store, helper, cli
        self.runner = runner or (lambda args: subprocess.run(args, capture_output=True, text=True, timeout=60))

    def _event(self, agent, etype, ok, reason, by, ms=None, **details):
        self.store.record(events.build(
            etype, actor=by, target=f"sandbox:{agent['sandbox_name']}", action="kill-switch",
            decision="Deny" if ok else "Allow", reason=reason if ok else f"FAILED: {reason}",
            customer_id=agent["customer_id"], operation_id=agent["operation_id"], source="kill-switch",
            policy_id="kill-switch", details={"latency_ms": ms, **details}))


    def _timed(self, fn, *args):
        t = time.time()
        result = fn(*args)
        return result, round((time.time() - t) * 1000)

    def kill_agents(self, agent_ids, by, mode="full", reason="kill switch"):
        """mode=full: steps 1-5; mode=network: steps 1-2 only (processes kept for forensics)."""
        if mode not in ("full", "network"):
            raise ValueError("mode must be full or network")
        t0 = time.time()
        agents = [self.store.get_agent(a) for a in agent_ids]
        report = {a["id"]: {"sandbox": a["sandbox_name"], "steps": {}} for a in agents}
        ids = {}
        for a in agents:
            # No sandbox id: the agent was never provisioned, so there is nothing to stop at runtime.
            ids[a["id"]] = a.get("sandbox_id")
            with self.store.tx() as c:
                revoked = c.execute("DELETE FROM agent_tokens WHERE agent_id=?", (a["id"],)).rowcount
            self._event(a, "killswitch.credential", True, f"tool gateway token revoked ({revoked})", by, 0,
                        step="revoke_tool_token", trigger=reason)
            report[a["id"]]["steps"]["revoke_tool_token"] = {"ok": True}
        for a in agents:
            sid = ids[a["id"]]
            if not sid:
                report[a["id"]]["steps"]["runtime"] = {"ok": True, "not_provisioned": True}
                continue
            res, ms = self._timed(self.helper, "cut", sid)
            report[a["id"]]["steps"]["cut_network"] = {**res, "ms": ms}
            self._event(a, "killswitch.network", res.get("ok"), res.get("error") or "egress cut (L1)", by, ms,
                        step="cut_network", trigger=reason, migrated=res.get("migrated"))
        if mode == "full":
            for a in agents:
                sid = ids[a["id"]]
                if not sid:
                    continue
                res, ms = self._timed(self.helper, "kill", sid)
                report[a["id"]]["steps"]["terminate"] = {**res, "ms": ms}
                self._event(a, "killswitch.process", res.get("ok"), res.get("error") or
                            f"{len(res.get('killed', []))} processes killed (L2), "
                            f"{res.get('sockets_destroyed', 0)} sockets destroyed", by, ms, step="terminate",
                            trigger=reason, alive=res.get("alive"))
            for a in agents:
                if self.store.get_agent(a["id"])["status"] == "registered":
                    self.store.retire_agent(a["id"], by)
                if not ids[a["id"]]:
                    continue
                p = self.runner([self.cli, "sandbox", "delete", a["sandbox_name"]])
                gone = p.returncode == 0 or "not found" in ((p.stderr or "") + (p.stdout or "")).lower()
                if gone:
                    self.helper("restore", ids[a["id"]])
                report[a["id"]]["steps"]["cleanup"] = {"ok": gone, **({} if gone else {"pending": True})}
                providers = json.loads(a.get("providers") or "[]")
                if providers:
                    self._event(a, "killswitch.credential", True, "provider credentials unusable since the "
                                "network cut; removed with the sandbox" if gone else "provider credentials "
                                "unusable since the network cut; sandbox removal pending", by,
                                step="credentials", providers=providers, sandbox_removed=gone)
        else:
            for a in agents:
                providers = json.loads(a.get("providers") or "[]")
                if not ids[a["id"]] or not providers:
                    continue
                results = []
                for prov in providers:
                    p, ms = self._timed(self.runner, [self.cli, "sandbox", "provider", "detach", a["sandbox_name"],
                                                      prov, "--wait", "--timeout", "10"])
                    results.append({"provider": prov, "ok": p.returncode == 0, "ms": ms})
                ok = all(r["ok"] for r in results)
                report[a["id"]]["steps"]["detach_providers"] = {"ok": ok, "providers": results}
                self._event(a, "killswitch.credential", ok, "providers detached" if ok else
                            "provider detach pending (gateway unreachable?); egress already cut", by,
                            step="detach_providers", providers=results)
        report_total = round((time.time() - t0) * 1000)
        return {"mode": mode, "agents": report, "total_ms": report_total}

    def kill_operation(self, oid, by, mode="full", reason="operation kill switch"):
        agents = [a["id"] for a in self.store.list_agents(oid) if a["status"] == "registered"]
        return self.kill_agents(agents, by, mode, reason)

    def restore_network(self, aid, by):
        agent = self.store.get_agent(aid)
        if agent["status"] != "registered":
            raise ValueError("retired agents stay cut")
        sid = agent.get("sandbox_id")
        res = self.helper("restore", sid) if sid else {"ok": False, "error": "sandbox id unknown"}
        self.store.record(events.build(
            "killswitch.network", actor=by, target=f"sandbox:{agent['sandbox_name']}", action="restore",
            decision="Allow", reason="egress restored" if res.get("ok") else f"restore failed: {res.get('error')}",
            customer_id=agent["customer_id"], operation_id=agent["operation_id"], source="kill-switch",
            policy_id="kill-switch"))
        return res
