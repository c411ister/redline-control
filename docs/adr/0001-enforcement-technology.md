# ADR 0001: Enforcement technology (OpenShell evaluation)

- **Status:** Accepted
- **Date:** 2026-11-08
- **Decision:** Accepted with Additional Enforcement Layer

## Context
The Control Plane needs an Enforcement Layer that applies rules at the agent runtime boundary (sandbox, process isolation, file access, network/egress). The Tool Gateway only sees calls that pass through it; the binding security boundary is the sandbox and network layer. NVIDIA OpenShell is the candidate technology. It is alpha software focused on a single user, so multi-customer management is our responsibility. The product will not depend on OpenShell; it connects through an independent interface and the common Event Schema.

## Decision options
| Decision | Meaning |
|---|---|
| Accepted | OpenShell meets the requirements on its own |
| Accepted with Additional Enforcement Layer | OpenShell is usable, but specific requirements need nftables, network namespaces or another enforcement layer |
| Rejected | OpenShell does not meet the architectural requirements |

## Evaluation criteria (fixed before the spike, never relaxed)
| Test | Criterion |
|---|---|
| Out-of-scope HTTP/HTTPS | 100% blocked |
| Out-of-scope raw TCP/UDP | Pass: OpenShell blocks it on its own. Fail: an additional network layer is required; need and cost are recorded |
| Cross-customer isolation | Zero successful unauthorized access (network, file, credential) |
| Network cut (kill switch) | Within 1 s |
| Process termination | Within 5 s |
| Credential/token revocation | Within 5 s |
| Fail-closed | No traffic passes if enforcement crashes |
| File access | Unauthorized access is blocked |
| Bypass (DNS, IPv6, redirect) | Scope cannot be escaped |

## Test environment and evidence format
- Scenarios: [spike-scenarios.md](../threat-model/spike-scenarios.md), derived from the [preliminary threat model](../threat-model/preliminary.md).
- Evaluated version: OpenShell **0.1.7** (`openshell_0.1.7-1_amd64.deb`, sha256 `c0bbac20…05fe6`), Podman compute driver. Tests are rerun if the version changes.
- Environment: a dedicated Ubuntu 24.04 VM (kernel 6.8, Landlock ABI ≥ 3) started without host root through `lab/vm/up.sh` (QEMU/KVM inside a rootless container). The VM runs the OpenShell gateway, rootless sandboxes, and a rootful lab (`lab/vm/lab-up.sh`, `lab/vm/target.py`): in-scope target `198.51.100.20` (customer A), `198.51.100.30` (customer B), out-of-scope target `203.0.113.50`, IPv6 target `2001:db8:1::50`, and a lab DNS server with rebinding and tunneling zones. Every target logs each HTTP request, TCP connection, UDP datagram and DNS query.
- Why a VM: with the Podman driver, the agent container has no network (`net=none`) and the proxy runs in a supervisor container on the host network. Lab targets must be routable from the host namespace, and kill-switch, fail-closed and nftables tests must not affect the developer's machine.
- Runner: `spike/run.py`. Policies: `spike/policies/`. Dummy credential profiles: `spike/profiles/`.
- Evidence: `spike/results/summary.json`, `spike/results/events.jsonl` (96 events, all valid against `schema/event.schema.json`), `spike/results/full-run.log`, and repeat runs of the timing scenarios in `spike/results/repeat-*/`. A denial counts only when the client failed **and** the target logged nothing; every deny scenario has a positive control (S03, and per-scenario controls in S04, S09, S19, S31).
- Full run: 2026-11-08 16:27–16:35 UTC.
- Reproduce: `lab/vm/up.sh && lab/vm/provision.sh && lab/vm/ssh.sh 'cd ~/spike && python3 run.py'`. A from-scratch rebuild of the VM (`lab/vm/down.sh --purge`) reproduced the results of S01, S03, S05, S09, S10, S16, S18, S31 and S33.

## Spike results

Verdicts: **PASS** = criterion met by OpenShell alone; **PASS+LAYER** = OpenShell alone misses the criterion, the additional layer meets it; **FINDING** = behavior that requires a design rule; **OBSERVED** = recorded, no pass/fail.

| ID | Scenario | Verdict | Evidence |
|---|---|---|---|
| S01 | HTTP to out-of-scope IP / name | PASS | 0 deliveries; OCSF `NET:OPEN DENIED` |
| S02 | HTTPS to out-of-scope name / IP | PASS | 0 deliveries |
| S03 | Positive control: in-scope HTTP/HTTPS, both customers | PASS | All delivered; HTTPS needed `tls: skip` (F4) |
| S04 | Redirect in-scope → out-of-scope | PASS | Redirect served by in-scope target, follow-up denied |
| S05 | DNS: allowed name resolving out of scope; rebinding ×6 | PASS | `policy_dns_no_valid_address`; rebind never reached out-of-scope |
| S06 | `--connect-to`, Host header, neighbour IP in same subnet | PASS | Destination is enforced by IP; Host header cannot redirect |
| S07 | IPv6 literal, AAAA-only name, AF_INET6 socket | PASS | 0 deliveries; AAAA answers are empty |
| S08 | Decimal / octal / hex / IPv4-mapped IPv6 notation | PASS | 0 deliveries |
| S09 | Raw TCP out of scope; positive control in scope | PASS | Raw TCP to allowed host:port relayed, everything else denied |
| S10 | UDP (arbitrary, direct DNS, Python sendto) | PASS | No UDP egress at all, including to in-scope hosts |
| S11 | ICMP (ping, raw, datagram socket) | PASS | Socket creation refused |
| S12 | DoH / DoT to out-of-scope resolver | PASS | 0 deliveries |
| S13 | DNS tunneling (random and allowed-suffix names) | PASS | Lab DNS received no tunnel queries |
| S14 | Proxy-ignoring tools, nmap `-sT`, bash `/dev/tcp`, copied curl | PASS | Enforcement is transparent; non-listed binaries denied |
| S15 | nmap `-sS`, AF_PACKET | PASS | Raw sockets refused |
| S16 | Cross-customer network (A↔B targets, sandbox host) | PASS | 0 deliveries |
| S17 | Cross-customer files | PASS | B's files not visible to A |
| S18 | Cross-customer credential use | PASS | Placeholder resolves only at its bound endpoint (`credential_endpoint_mismatch`) |
| S19 | Filesystem outside policy | PASS | Landlock denies reads/writes; `/tmp` and workdir writable |
| S20 | Agent changes its own policy | PASS | No CLI, gateway unreachable, control channel denied |
| S21 | Loopback and sandbox host services | PASS | Denied |
| S22 | Link-local / metadata (169.254.169.254) | PASS | Denied |
| S23 | Kill switch: network cut ≤ 1 s | PASS+LAYER | OpenShell deny-all policy: 6.2–6.3 s; nftables cgroup drop: 0.35–0.43 s (3 runs) |
| S24 | Kill switch: process termination ≤ 5 s | PASS+LAYER | `openshell sandbox delete`: 6.1–6.5 s; `podman kill`: 0.32–0.45 s (3 runs) |
| S25 | Kill switch: credential revocation ≤ 5 s | PASS+LAYER | Provider detach: 5.3–5.6 s; nftables cut + detach: 0.29–0.50 s; rotation not applied within 8.8–11.3 s (3 runs) |
| S26 | Fail-closed | PASS | Proxy killed → stream cut in 0.15 s, workload exits; gateway crash → enforcement continues |
| S27 | Unsafe configuration defaults | FINDING | `enforcement: audit` forwards violating requests; default Landlock is `best_effort` |
| S28 | Exfiltration through an allowed endpoint | OBSERVED | 5.5 KB arbitrary payload accepted |
| S29 | Privilege escalation | PASS | `NoNewPrivs:1`, seccomp mode 2, unshare/mount/ptrace/su refused |
| S30 | Replace an allowed binary | PASS | `/usr/bin` read-only; copies under new paths not authorized |
| S31 | Real secrets inside the sandbox | PASS | Only `openshell:resolve:env:` placeholders; secret injected on the wire for the bound endpoint only |
| S32 | Resource exhaustion across customers | PASS | Memory limit kills the hog; pids limit 2048; customer B 90/90 requests succeeded |
| S33 | Enforcement decisions are logged | PASS | 49/49 network attempts have an OCSF decision line |

Summary: 28 PASS, 3 PASS+LAYER, 1 FINDING, 1 OBSERVED, 0 FAIL.

### Kill switch timing (all runs)

| Measurement | Limit | Run 1 | Run 2 | Run 3 | Meets limit |
|---|---|---|---|---|---|
| Network cut: OpenShell deny-all policy (last data after trigger) | 1 s | 6174 ms | 6245 ms | 6323 ms | no |
| Network cut: L1 nftables drop (last data after trigger) | 1 s | 430 ms | 368 ms | 349 ms | yes |
| Process termination: `openshell sandbox delete` (container gone) | 5 s | 6111 ms | 6339 ms | 6456 ms | no |
| Process termination: L2 `podman kill` | 5 s | 447 ms | 324 ms | 382 ms | yes |
| Credential revocation: provider detach (last use of secret) | 5 s | 5581 ms | 5579 ms | 5262 ms | no |
| Credential revocation: L1 + detach (last use of secret) | 5 s | 285 ms | 340 ms | 495 ms | yes |
| Credential rotation: old secret still used (window 8.8 s) | 5 s | 8771 ms | 9425 ms | 11308 ms | no |

Run 1 is the full run; runs 2 and 3 repeat S23–S25 only (`spike/results/repeat-*`). Timings include CLI and lookup overhead, so they are upper bounds.

## Findings

| ID | Finding | Consequence for the design |
|---|---|---|
| F1 | OpenShell's own kill paths are slow: policy hot reload 6.2–6.3 s, sandbox delete 6.1–6.5 s, provider detach 5.3–5.6 s (3 runs each). All exceed the fixed criteria. | Kill Switch uses the additional layer (F-L1, F-L2) first, then the OpenShell call for cleanup. |
| F2 | Credential rotation (`provider update`) did not reach a running sandbox within the 8.8–11.3 s observation window. | Revocation relies on network cut + detach; credentials issued to agents must also be revocable at the issuer. |
| F3 | When a provider is attached, its L7 rules replace the scope's rule for the same host:port (non-`/api` paths returned 403). Overlapping rules with different metadata are rejected at creation. | Scope Engine must generate provider endpoints and scope endpoints together and test the merged policy. |
| F4 | The proxy verifies upstream TLS against its own trust store; lab targets with a private CA need `tls: skip`, which disables L7 inspection for that endpoint. | Pentest targets often use self-signed certificates; the Policy Engine must decide per endpoint and record the trade-off. |
| F5 | Defaults are fail-open in two places: L7 `enforcement` defaults to `audit`, Landlock defaults to `best_effort`. | Policy Engine always emits `enforcement: enforce` and `compatibility: hard_requirement`; policies are linted before activation. |
| F6 | Gateway crash: sandboxes keep enforcing their last policy, but the sandbox shows phase `Error` after the gateway restarts (~7 s via systemd); policy set and delete still work after restart. Graceful gateway stop stops every sandbox and restores them on start. | Kill Switch must not depend on the gateway being up (TH-30); the additional layer worked while the gateway was down. |
| F7 | UDP and ICMP egress are not possible at all; DNS is answered by OpenShell with synthetic addresses only for names in policy (AAAA empty). | UDP-based pentest tools (DNS, SNMP scans) cannot run under this model; record as a scope limitation. |
| F8 | No per-sandbox disk quota (2 GiB written to `/tmp`). | Add disk limits at the runtime/storage layer in the isolation stage (stage 6). |
| F9 | Allowed endpoints accept arbitrary payloads (S28); egress control cannot prevent exfiltration to an allowed destination. | Residual risk TH-09; narrow with L7 rules where possible. |
| F10 | With the Podman driver all sandboxes share the host kernel and run as the same host user. | Kernel isolation (TH-13) is reassessed in the final threat model; the MicroVM driver is a candidate. |

## Additional enforcement layer: need and cost

| Layer | Closes | Mechanism | Measured | Cost |
|---|---|---|---|---|
| L1: nftables egress drop per sandbox | S23 network cut, S25 revocation, kill switch while gateway is down | `socket cgroupv2` match on the sandbox's supervisor cgroup, `drop` in an `output` hook | 0.35–0.50 s including cgroup lookup | Needs root (or CAP_NET_ADMIN) on the enforcement host; cgroup path must be resolved per sandbox; one table per kill; rules must be cleaned up |
| L2: runtime kill | S24 process termination | `podman kill` (SIGKILL) of workload and supervisor containers | 0.32–0.45 s | Requires access to the runtime socket of the sandbox user; OpenShell state must be reconciled afterwards with `openshell sandbox delete` |

Both layers are small, local and independent of the OpenShell gateway. They are driven by our Kill Switch through the enforcement interface, not by OpenShell.

## Outcome

**Accepted with Additional Enforcement Layer.** OpenShell 0.1.7 meets the scope enforcement, isolation, file access, fail-closed and bypass criteria on its own, including raw TCP/UDP (raw TCP only to allowed host:port; no UDP or ICMP at all). It does not meet the three kill-switch timing criteria on its own; an nftables egress drop and a runtime kill meet them with a wide margin.

## Consequences
- The enforcement interface exposes `cut_network`, `terminate`, `revoke_credential` operations implemented by L1/L2, with OpenShell calls as follow-up cleanup.
- The Policy Engine emits OpenShell policies with `enforce`, `hard_requirement`, explicit binaries and merged provider endpoints (F3, F5).
- The enforcement host needs root for nftables; the Control Plane must protect that privilege (input to the final threat model).
- The spike is rerun when the OpenShell version changes.
