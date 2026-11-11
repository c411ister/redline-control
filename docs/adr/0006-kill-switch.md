# ADR 0006: Kill Switch

- **Status:** Accepted
- **Date:** 2026-11-10
- **Decision:** A root-owned helper with four fixed operations, driven by the Control Plane through a single sudo rule; network first, processes second, cleanup last; independent of the OpenShell gateway.

## Context
The guideline requires the Kill Switch to cut network, processes and credentials (stage 9) within the spike's fixed criteria: network ≤ 1 s, processes ≤ 5 s, credentials ≤ 5 s. ADR 0001 showed OpenShell alone needs 5.3–6.5 s and that an nftables drop (L1) and a runtime kill (L2) meet the criteria. ADR 0003 showed that under the MicroVM driver all supervisors share one cgroup. The final threat model adds REQ-01 (works while the gateway is down), REQ-02 (privileged helper with fixed operations) and REQ-12 (credential revocation).

## Decision
- **Helper (`redline/killhelper.py`, installed as `/usr/local/sbin/redline-killhelper`, root-owned).** Operations `cut`, `restore`, `kill`, `status`, each taking one OpenShell sandbox UUID; anything else is rejected before any action. No shell is involved. The sandbox is found through `/proc` (the supervisor's `OPENSHELL_SANDBOX_ID`, and processes naming the UUID), so the gateway is not needed. Every call is logged to `/var/log/redline-killhelper.log` with the caller's uid. The Control Plane account may run exactly this file through sudo (`/etc/sudoers.d/redline-killhelper`, written by `lab/vm/provision.sh`).
- **cut (L1):** nftables table `rl_<uuid>` dropping output of the supervisor's cgroup. If the cgroup holds another sandbox's supervisor (MicroVM driver), the supervisor is first moved to `/redline/<uuid>`.
- **kill (L2):** records the supervisor's TCP sockets, kills the runtime containers (`podman kill` as the gateway account) and every process of the sandbox (SIGKILL), waits until they are gone, then destroys the recorded sockets with `ss -K`.
- **Orchestration (`redline/killswitch.py`):** for all affected agents, phase by phase: revoke the Tool Gateway token (issuer side) → cut every sandbox → kill every sandbox → delete the sandbox in OpenShell (its provider credentials go with it), retire the agent, remove the L1 table. Mode `network` stops after the cut and detaches providers while the sandbox can still acknowledge it. Each step is a `killswitch.*` event with its latency.
- **Triggers:** `POST /agents/{id}/kill`, `POST /operations/{id}/kill`, closing an operation, scope expiry (`tick` cuts connections, then applies deny-all), and the CLI `python -m redline kill`, which needs neither the API nor the gateway.

## Evidence
- Unit tests: `tests/test_killswitch.py` (13 tests; seven deliberate defects all detected), including the helper's input validation and cgroup handling on a fake `/proc`.
- End to end in the spike VM with two customers (`evidence/stage9-killswitch-podman.json`, `evidence/stage9-killswitch-vm.json`): customer A held an established TCP stream, called the Tool Gateway with its token in a loop and ran child, `setsid` and busy-loop processes.

| Driver / case | Network cut | Processes gone | Credential last used | Customer B |
|---|---|---|---|---|
| Podman, gateway up | 207 ms | 449 ms | 165 ms | unaffected |
| Podman, gateway killed just before | 188 ms | 469 ms | 150 ms | unaffected |
| MicroVM, gateway up | 317 ms | 127 ms | 133 ms | unaffected |
| MicroVM, gateway killed just before | the crash itself stopped all sandboxes before the trigger (fail closed); the Kill Switch reported the missing sandbox | | | stopped by the crash |

## Findings during this stage
1. **Queued data after the cut.** Killed processes left orphaned sockets with data queued before the cut; when the L1 table was removed during cleanup, one queued segment and the FIN reached the target 30 s later. Fixed: `kill` destroys the sandbox's recorded sockets before the rule is removed.
2. **`provider detach --wait` after a kill** waits for an acknowledgement the dead sandbox never sends (30 s timeout). Full mode therefore deletes the sandbox instead; detach is used only in network mode.
3. **MicroVM sandboxes live inside the gateway's systemd unit.** A gateway crash stops every customer's sandbox (fail closed, but an availability risk). Podman sandboxes keep running and keep enforcing.
4. **Customer API credentials on scoped hosts.** A provider endpoint on a host that is also a scope target conflicts with the scope's `allowed_ips` (ADR 0001 F3); the end-to-end test therefore used the Tool Gateway token as the credential. Combining customer API providers with IP-pinned scope targets needs a design change in the Scope Engine (follow-up).

## Consequences
- REQ-12 is met for credentials we issue (Tool Gateway tokens are revoked at the issuer). Customer target credentials become unusable through L1 and disappear with the sandbox, but they are not rotated or expired at the customer's issuer; that stays an operator procedure.
- The helper is the most privileged component; its log and the `killswitch.*` events are inputs to the audit stage.
