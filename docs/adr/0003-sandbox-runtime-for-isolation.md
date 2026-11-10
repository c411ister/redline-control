# ADR 0003: Sandbox runtime for customer isolation

- **Status:** Accepted
- **Date:** 2026-11-08
- **Decision:** MicroVM compute driver for customer sandboxes; Podman driver for development and the spike runner. Gateway and sandboxes run under a dedicated service account.

## Context
The final threat model rates two isolation threats High: a kernel escape that reaches every customer because Podman sandboxes share the host kernel (TH-13), and one host account that owns the gateway keys, provider secrets and all sandboxes (TH-41). The spike also found no per-sandbox disk quota with Podman (F8, TH-32). REQ-08 asks for one sandbox per agent with CPU, memory, PID and disk limits; REQ-09 asks for an evaluation of the MicroVM driver and for account separation. OpenShell 0.1.7 ships a MicroVM driver (libkrun on KVM) in the same package.

## Evaluation

Environment: spike VM (`lab/vm`), nested KVM, OpenShell 0.1.7. Sandboxes were provisioned through the Control Plane (`redline/enforcement.py`).

| Property | Podman driver | MicroVM driver | Evidence |
|---|---|---|---|
| Kernel | Shared with host (6.8) | Own guest kernel (6.12) | `uname -r` inside sandbox |
| Network | No interface; brokered by supervisor | No interface; brokered by supervisor | Runtime docs; both drivers deny out-of-scope |
| Spike enforcement scenarios (S01–S22, S28–S31, S33) | 26 PASS, 1 OBSERVED | 26 PASS, 1 OBSERVED | `spike/results/`, `evidence/stage6-vm-driver-spike/` |
| Cross-customer crossings (network, files, processes, credentials, resources) | 0 | 0 | `evidence/stage6-isolation-podman.json`, `evidence/stage6-isolation-vm.json` |
| Memory limit | Per sandbox (`--memory`), hog killed | Per driver (`mem_mib`), hog gets `MemoryError` | same |
| Disk limit | None: 4096 MiB written | `overlay_disk_mib`: stopped at 1929 MiB of 2048 | same |
| Other customer during exhaustion | 60/60 requests ok | 60/60 requests ok | same |
| Create time | 3.6 s | 61 s first time (rootfs preparation), 6.5–11 s afterwards | provisioning logs |
| Limits granularity | Per sandbox | Same values for every sandbox of a gateway | runtime docs |
| L1 kill (nftables) | Match on the supervisor container's cgroup | All supervisors share the gateway service cgroup; moving the supervisor into its own cgroup first works: sandbox cut in 38 ms, neighbour unaffected | `evidence/stage6-vm-driver-killswitch.json` |
| L2 kill | `podman kill` 0.32–0.45 s | SIGKILL supervisor + VM process: 236 ms | same |
| Host requirement | Podman | KVM (nested virtualization if the enforcement host is a VM) | — |

Account separation (gateway account vs. an operator OS account on the same host), `evidence/stage6-account-separation.jsonl`: the operator account was denied for all 7 checks (gateway TLS keys, TLS directory, gateway database, CLI client certificates, podman socket, container storage, gateway API call without credentials, which returned `grpc-status: 16`). The gateway account itself succeeded in all 3 positive controls.

## Decision
1. Customer sandboxes use the **MicroVM driver**. It removes the shared kernel between customers (TH-13) and adds a disk limit per sandbox (F8). It passes the same enforcement scenarios as the Podman driver and gives zero crossings.
2. The **Podman driver** stays for development, for the spike runner (S23–S26 and S32 use Podman-specific steps) and as a fallback where KVM is unavailable. It also gives zero crossings, but without kernel separation and without a disk limit.
3. The gateway, its state and the sandbox runtime run under a **dedicated service account** that owns nothing else. Operators reach the Control Plane only through its API (REQ-13) and have no access to that account.
4. The Control Plane provisions every sandbox (`redline/enforcement.py`): one sandbox per agent, only for registered agents of active operations of active customers, credential providers restricted to the agent's customer (`cust-<customer>-` prefix), every policy linted before it reaches OpenShell.

## Consequences
- **Kill switch (stage 9):** under the MicroVM driver, L1 must first move the sandbox supervisor into a dedicated cgroup (root operation of the privileged helper, REQ-02) and L2 kills the supervisor and VM processes by PID. Both were verified here; the stage 9 implementation must support both drivers.
- **Limits** are per gateway with the MicroVM driver (`vcpus`, `mem_mib`, `overlay_disk_mib`). Different limits per customer would need separate gateways.
- **Startup cost:** the first MicroVM sandbox after an image change takes about a minute; later ones 7–11 s.
- **Host files:** OpenShell documents that a compromised libkrun guest kernel may access host files permitted to the gateway user. This is why the gateway account must be dedicated and must not own operator or Control Plane data, and why VM bind mounts are not used.
- **Residual risk:** TH-13 moves from a shared host kernel to a guest-to-VMM boundary; TH-41 is reduced to compromise of the dedicated service account. Both are re-rated when the final threat model is next revised.
