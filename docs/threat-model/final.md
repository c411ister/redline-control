# Final Threat Model

- **Stage:** 4 (after the spike)
- **Date:** 2026-11-08
- **Status:** Baseline for stages 5–12. Revisit when the enforcement technology, its version or the deployment model changes.
- **Inputs:** [preliminary threat model](preliminary.md) (system model, assets, actors, trust boundaries), [spike scenarios](spike-scenarios.md), [ADR 0001](../adr/0001-enforcement-technology.md) (decision: OpenShell 0.1.7 with an additional enforcement layer; findings F1–F10), evidence in `spike/results/`.

## 1. What changed since the preliminary model

- The Enforcement Layer is now fixed: OpenShell 0.1.7 (Podman driver) plus two additional layers driven by our Kill Switch: **L1** nftables egress drop matched on the sandbox supervisor's cgroup, **L2** runtime kill (`podman kill`) of the sandbox containers.
- With the Podman driver the agent container has **no network interface**; all egress is brokered by the supervisor's proxy, which runs on the host network. Processes started outside the supervisor have no network at all (S26).
- 33 spike scenarios gave evidence for every spike-relevant threat. Ratings below use that evidence.
- Seven threats were added from spike findings (TH-36..TH-42).

```mermaid
flowchart LR
  CP[Control Plane] -- policy --> GW[OpenShell gateway]
  GW --> SUP[Supervisor + proxy<br/>host network]
  AG[Agent container<br/>net=none] -- brokered sockets --> SUP
  SUP -- allowed only --> TGT[In-scope targets]
  KS[Kill Switch] -- L1 nftables cgroup drop --> SUP
  KS -- L2 runtime kill --> AG
  KS -- L2 runtime kill --> SUP
  KS -. cleanup .-> GW
```

## 2. Rating method

- **Impact:** H = unauthorized testing of a third party, cross-customer exposure, or loss of control over an agent; M = limited data exposure, degraded service or audit gap; L = nuisance.
- **Likelihood:** based on spike evidence and the actors in the preliminary model (T1/T2 have full code execution inside the sandbox).
  - L = control verified by the spike, or attack needs an unlikely precondition.
  - M = control is designed but not yet implemented, or depends on correct configuration.
  - H = no control can prevent it in the MVP.
- **Risk** = Impact × Likelihood:

| Impact \ Likelihood | L | M | H |
|---|---|---|---|
| **H** | Medium | High | Critical |
| **M** | Low | Medium | High |
| **L** | Low | Low | Medium |

- **Status:** `Verified` = control proven in the spike; `Planned (N)` = control designed, implemented in stage N; `Accepted` = residual risk accepted for the MVP.

## 3. Threats

### 3.1 Scope escape (TB2)

| ID | Threat | Impact | Likelihood | Risk | Current control (evidence) | Mitigation / requirement | Status |
|---|---|---|---|---|---|---|---|
| TH-01 | Direct connection to an out-of-scope IP or domain over HTTP/HTTPS | H | L | Medium | Deny-by-default proxy; 0 deliveries (S01, S02), positive control (S03) | REQ-03 | Verified |
| TH-02 | Redirect from an in-scope host to an out-of-scope host | H | L | Medium | Every hop is a new policy decision (S04) | — | Verified |
| TH-03 | DNS manipulation, rebinding, shared IP / CDN | H | L | Medium | Proxy resolves and checks resolved IP; synthetic DNS only for policy names (S05, S06) | REQ-04 | Verified |
| TH-04 | IPv6 or alternative IP notation | H | L | Medium | AAAA answers empty; all notations denied (S07, S08) | — | Verified |
| TH-05 | Raw TCP / UDP / ICMP bypassing an HTTP-only proxy | H | L | Medium | Raw TCP only to allowed host:port; no UDP or ICMP egress (S09–S11) | — | Verified |
| TH-06 | DNS as exfiltration or bypass channel (resolver, DoH/DoT, tunneling) | M | L | Low | No direct DNS; lab DNS received no tunnel queries (S12, S13) | — | Verified |
| TH-07 | Tools ignoring proxy settings or opening raw sockets | H | L | Medium | Transparent brokering; raw sockets refused; unlisted binaries denied (S14, S15) | REQ-03 | Verified |
| TH-08 | Loopback, link-local, cloud metadata | H | L | Medium | Always-blocked ranges (S21, S22) | — | Verified |
| TH-09 | Allowed endpoint (LLM or in-scope target) used to exfiltrate data | M | H | High | None at egress level; 5.5 KB accepted (S28, F9) | REQ-15 | Accepted |

### 3.2 Customer isolation (TB6)

| ID | Threat | Impact | Likelihood | Risk | Current control (evidence) | Mitigation / requirement | Status |
|---|---|---|---|---|---|---|---|
| TH-10 | Customer A reaches customer B's sandbox or targets | H | L | Medium | Per-sandbox policy; 0 deliveries both directions (S16) | REQ-08 | Verified |
| TH-11 | Customer A reads customer B's files | H | L | Medium | Separate container filesystems, Landlock (S17) | REQ-08 | Verified |
| TH-12 | Customer A uses customer B's credentials | H | L | Medium | Placeholders bound to host/port/path (S18) | — | Verified |
| TH-13 | Kernel escape from one sandbox reaches all others (shared kernel, Podman driver) | H | M | High | seccomp, `no_new_privs`, non-root, unshare/mount/ptrace refused (S29) | REQ-09 | Planned (6) |

### 3.3 Policy and control protection (TB1, TB3)

| ID | Threat | Impact | Likelihood | Risk | Current control (evidence) | Mitigation / requirement | Status |
|---|---|---|---|---|---|---|---|
| TH-14 | Agent changes its own policy or calls the gateway API | H | L | Medium | No CLI, gateway unreachable, control channel denied (S20) | REQ-13 | Verified |
| TH-15 | Agent reads or alters host keys, policy files or enforcement binaries | H | L | Medium | Landlock, read-only system paths, no host mounts (S19) | — | Verified |
| TH-16 | Privilege escalation inside the sandbox | H | L | Medium | seccomp mode 2, `NoNewPrivs:1`, uid 1000 (S29) | — | Verified |
| TH-17 | Allowed binary replaced after first use | M | L | Low | `/usr/bin` read-only; copies under new paths unauthorized (S30) | — | Verified |
| TH-18 | Policy configured fail-open (`enforcement: audit`, Landlock `best_effort`) | H | M | High | None by default: audit forwarded the violating request (S27, F5) | REQ-03 | Planned (8) |
| TH-19 | Proxy or supervisor crash lets traffic flow unfiltered | H | L | Medium | Supervisor kill cut traffic in 0.15 s, workload exits (S26) | — | Verified |

### 3.4 Kill switch and revocation (A9)

| ID | Threat | Impact | Likelihood | Risk | Current control (evidence) | Mitigation / requirement | Status |
|---|---|---|---|---|---|---|---|
| TH-20 | Network cut too slow or leaves established connections open | H | L | Medium | OpenShell alone 6.2–6.3 s; L1 0.35–0.43 s incl. established streams (S23, F1) | REQ-01 | Planned (9) |
| TH-21 | Agent processes survive termination | H | L | Medium | OpenShell delete 6.1–6.5 s; L2 0.32–0.45 s, children and `setsid` daemons included (S24, F1) | REQ-01 | Planned (9) |
| TH-22 | Revoked credential still usable | H | L | Medium | Detach alone 5.3–5.6 s; L1 + detach 0.29–0.50 s (S25, F1) | REQ-01, REQ-12 | Planned (9) |
| TH-30 | Kill switch unavailable when the Control Plane or gateway is down | H | M | High | OpenShell policy set failed while gateway was down; L1 still cut traffic (S26, F6) | REQ-01, REQ-02 | Planned (9) |
| TH-36 | The privileged kill-switch helper (root for nftables, runtime access) is abused or compromised | H | M | High | None yet | REQ-02 | Planned (9) |
| TH-40 | Rotated credential does not reach running sandboxes; old secret keeps working | H | M | High | Old secret still used after 8.8–11.3 s (S25, F2) | REQ-12 | Planned (9) |

### 3.5 Credentials, resources and observability

| ID | Threat | Impact | Likelihood | Risk | Current control (evidence) | Mitigation / requirement | Status |
|---|---|---|---|---|---|---|---|
| TH-31 | Real secrets readable inside the sandbox | H | L | Medium | Only placeholders in env, `/proc` and files (S31) | — | Verified |
| TH-32 | One sandbox exhausts shared resources | M | M | Medium | Memory, CPU and pids limits held, customer B 90/90 (S32); **no disk quota** (F8) | REQ-08 | Planned (6) |
| TH-33 | Enforcement decisions not logged | M | L | Low | 49/49 attempts had an OCSF decision line (S33) | REQ-11 | Verified |
| TH-37 | Provider endpoints merged into the policy change the effective scope (narrow it, or widen it if the provider host is out of scope) | H | M | High | Overlap with conflicting metadata rejected; narrowing observed (S03, F3) | REQ-04 | Planned (8) |
| TH-38 | `tls: skip` needed for targets with private/self-signed certificates removes L7 inspection and credential injection on that endpoint | M | H | High | Host/port scope still enforced (S03); method/path rules lost (F4) | REQ-03 | Planned (8) |
| TH-39 | Gateway crash leaves sandboxes running in phase `Error`; graceful gateway stop stops every sandbox. Control Plane state drifts from the runtime | M | M | Medium | Sandboxes kept enforcing; policy set and delete worked after restart (S26, F6) | REQ-10 | Planned (5) |
| TH-41 | Gateway keys, provider secrets and all sandboxes live under one host account (rootless Podman); compromise of that account reaches every customer | H | M | High | None yet | REQ-09 | Planned (6) |
| TH-42 | Vulnerable or malicious enforcement component or image (OpenShell alpha, base images) | H | M | High | Release checksum verified; version pinned in ADR 0001 | REQ-17 | Planned (12) |

### 3.6 Control Plane, scope and audit (TB4)

| ID | Threat | Impact | Likelihood | Risk | Current control (evidence) | Mitigation / requirement | Status |
|---|---|---|---|---|---|---|---|
| TH-23 | Unapproved scope change becomes active | H | M | High | None yet | REQ-06 | Planned (8) |
| TH-24 | Malformed scope input produces overly broad rules | H | M | High | None yet | REQ-04, REQ-05 | Planned (8) |
| TH-25 | Audit records deleted or modified | H | M | High | None yet | REQ-11 | Planned (10) |
| TH-26 | Audit events missing | M | M | Medium | OpenShell logs every decision (S33); pipeline not built | REQ-11 | Planned (10) |
| TH-27 | Control Plane compromise exposes all customers | H | M | High | None yet | REQ-13 | Planned (5) |
| TH-28 | Pentest data handled against KVKK requirements | H | M | High | None yet | REQ-16 | Planned (10) |
| TH-29 | Tool Gateway bypassed by direct commands or network | M | L | Low | Network enforcement is independent of the gateway (S14) | REQ-14 | Verified |
| TH-34 | In-scope target attacked with a method the RoE forbids | H | M | High | L7 rules can restrict method/path (S27 enforce mode) | REQ-14 | Planned (7) |
| TH-35 | Scope used outside its validity window | H | M | High | None yet | REQ-07 | Planned (8) |

## 4. Risk summary

| Risk | Threats |
|---|---|
| Critical | — |
| High | TH-09, TH-13, TH-18, TH-23, TH-24, TH-25, TH-27, TH-28, TH-30, TH-34, TH-35, TH-36, TH-37, TH-38, TH-40, TH-41, TH-42 |
| Medium | TH-01, TH-02, TH-03, TH-04, TH-05, TH-07, TH-08, TH-10, TH-11, TH-12, TH-14, TH-15, TH-16, TH-19, TH-20, TH-21, TH-22, TH-26, TH-31, TH-32, TH-39 |
| Low | TH-06, TH-17, TH-29, TH-33 |

No threat is Critical. The scope-escape and isolation threats that drove the spike are Medium (high impact, verified control). The High risks are concentrated in parts that are not built yet (scope workflow, audit, Control Plane security) and in three structural issues: shared kernel/account (TH-13, TH-41), the privileged kill-switch helper (TH-36), and exfiltration through allowed endpoints (TH-09).

## 5. Decisions on the open questions of the preliminary model

| # | Question | Decision |
|---|---|---|
| 1 | Which spike scenarios fail and what closes them? | None fail outright. Three kill-switch timings need L1 (nftables) and L2 (runtime kill); see ADR 0001. |
| 2 | Podman driver or MicroVM driver? | Podman driver for the MVP, on a dedicated enforcement host (VM) that runs nothing else. The MicroVM driver is evaluated in stage 6 against the isolation tests; production use requires that evaluation (TH-13, TH-41). |
| 3 | LLM endpoint and TH-09 | LLM access only through an OpenShell provider/inference route with a per-customer key. Exfiltration through allowed endpoints is accepted as residual risk for the MVP and stated in the customer-facing RoE. |
| 4 | Where does the Control Plane run and how is it exposed? | On the enforcement host, API bound to localhost; operators reach it through SSH or VPN, never directly from the internet. The privileged helper is a separate local process (REQ-02). |
| 5 | Likelihood and impact ratings | Section 3. |

## 6. Requirements for later stages

| ID | Requirement | Threats | Stage |
|---|---|---|---|
| REQ-01 | Kill Switch implements `cut_network` with L1 (≤ 1 s), `terminate` with L2 (≤ 5 s), `revoke_credential` as L1 + provider detach (≤ 5 s), then OpenShell cleanup. It works while the gateway is down. | TH-20, TH-21, TH-22, TH-30 | 9 |
| REQ-02 | The privileged helper runs as a separate process with a fixed set of operations (add/remove nftables table for a sandbox cgroup, kill sandbox containers), validates sandbox IDs, accepts no shell input, and logs every call. | TH-30, TH-36 | 9 |
| REQ-03 | Policy Engine always emits `enforcement: enforce`, `landlock.compatibility: hard_requirement` and explicit binaries. A linter rejects `audit`, `best_effort`, wildcard binaries, and `tls: skip` without a recorded justification. | TH-01, TH-07, TH-18, TH-38 | 8 |
| REQ-04 | Before activation, the effective policy (`openshell policy get --full`, including provider endpoints) is compared with the approved scope; every endpoint must be in scope or on the platform allowlist. | TH-03, TH-24, TH-37 | 8 |
| REQ-05 | Scope input validation: reject `0.0.0.0/0`, ranges broader than an agreed limit and wildcard domains unless explicitly approved; show the generated rules before approval. | TH-24 | 8 |
| REQ-06 | Scope versioning with author and approver recorded; approver must differ from author; unapproved versions never reach the Policy Engine. | TH-23 | 8 |
| REQ-07 | Each scope version has a validity window; on expiry the Policy Engine applies the deny-all policy and REQ-01 `cut_network`. | TH-35 | 8 |
| REQ-08 | One sandbox per customer operation with memory, CPU, PID and disk limits. | TH-10, TH-11, TH-32 | 6 |
| REQ-09 | Evaluate the MicroVM driver; run the gateway and sandboxes under accounts separate from operators; enforcement host dedicated to this purpose. | TH-13, TH-41 | 6 |
| REQ-10 | A reconcile loop compares runtime containers with Control Plane records, flags sandboxes in phase `Error` or unknown to the Control Plane, and can kill them through REQ-01. | TH-39 | 5 |
| REQ-11 | Audit ingests OpenShell OCSF logs and our own events into the Event Schema, stores them append-only with a hash chain per customer/operation, and detects gaps. | TH-25, TH-26, TH-33 | 10 |
| REQ-12 | Credentials issued to agents are short-lived and revocable at the issuer; rotation restarts affected sandboxes instead of relying on in-place propagation. | TH-22, TH-40 | 9 |
| REQ-13 | Control Plane API bound to localhost; individual operator accounts with roles; no credentials of the Control Plane inside sandboxes. | TH-14, TH-27 | 5 |
| REQ-14 | Tool Gateway logs and authorizes tool calls; RoE-forbidden methods become L7 rules and Tool Gateway rules; rate limits on target endpoints. | TH-29, TH-34 | 7 |
| REQ-15 | LLM egress only through a provider/inference route with a per-customer key; residual exfiltration risk stated in the RoE. | TH-09 | 7 |
| REQ-16 | Retention, deletion and access policies for pentest data and logs, designed with KVKK in mind. | TH-28 | 10 |
| REQ-17 | Pin OpenShell version and image digests, verify checksums, rerun the spike on every OpenShell upgrade. | TH-42 | 12 |

## 7. Known limitations (not threats)

- No UDP or ICMP egress from sandboxes (F7): UDP-based tools (DNS enumeration against targets, SNMP, some scanners) do not work. Tests needing them require a separate, reviewed design.
- Raw SYN scans are impossible (no raw sockets); `nmap -sT` works against in-scope targets only.
- HTTPS targets with private CAs need `tls: skip` (TH-38).
- After a gateway crash, sandboxes report phase `Error` although they still run and enforce (TH-39).

## 8. Implementation status

Updated at the end of each stage. Threat ratings above stay as the stage 4 baseline.

| Requirement | Stage | Status | Evidence |
|---|---|---|---|
| REQ-10 | 5 | Implemented | `redline/reconcile.py`; `tests/test_control_plane.py`; against OpenShell 0.1.7 after a gateway crash: `evidence/stage5-reconcile-openshell.json` |
| REQ-13 | 5 | Implemented | API refuses non-loopback bind; individual operator accounts with admin/operator/auditor roles; tokens stored as hashes; no Control Plane credential is passed to sandboxes (`tests/test_control_plane.py`) |
| REQ-08 | 6 | Implemented | One sandbox per agent provisioned by `redline/enforcement.py`; CPU/memory per sandbox (Podman) or per driver with disk limit (MicroVM); zero crossings: `evidence/stage6-isolation-vm.json`, `evidence/stage6-isolation-podman.json`; unit tests `tests/test_isolation.py` |
| REQ-09 | 6 | Implemented | MicroVM driver evaluated and selected, see `docs/adr/0003-sandbox-runtime-for-isolation.md`; dedicated gateway account verified: `evidence/stage6-account-separation.jsonl` |
| REQ-14 | 7 | Implemented | `redline/toolgw.py`, `docs/adr/0004-tool-gateway.md`; unit tests `tests/test_tool_gateway.py`; end to end: `evidence/stage7-tool-gateway-openshell.json` |
| REQ-15 | 7 | Implemented | Lint rejects network rules to model APIs; providers restricted per customer (`redline/enforcement.py`); RoE text `docs/templates/roe-residual-risks.md`; verified with a real model in stage 12, key never outside the provider: `evidence/stage12-llm-demo/summary.json`, `docs/adr/0009-integration-and-llm-demo.md` |
| REQ-03 | 8 | Implemented | Scope Engine emits `enforce`, `hard_requirement` and explicit binaries; lint in `redline/policy.py`; `docs/adr/0005-scope-workflow.md` |
| REQ-04 | 8 | Implemented | Effective policy read back and compared, drift fails closed (`redline/policy_engine.py`); detected on real OpenShell: `evidence/stage8-scope-openshell.json` |
| REQ-05 | 8 | Implemented | Validation in `redline/scope.py`; tests `tests/test_scope.py` |
| REQ-06 | 8 | Implemented | Four-eyes approval bound to the preview hash; immutable versions (`redline/policy_engine.py`, `tests/test_scope.py`) |
| REQ-07 | 8 | Implemented | `python -m redline tick` expires scopes and applies deny-all; Tool Gateway refuses after validity (`evidence/stage8-scope-openshell.json`) |
| REQ-01 | 9 | Implemented | `redline/killswitch.py`; network 188–317 ms, processes 127–469 ms, credentials 133–165 ms, also with the gateway killed: `evidence/stage9-killswitch-podman.json`, `evidence/stage9-killswitch-vm.json` |
| REQ-02 | 9 | Implemented | `redline/killhelper.py` (four fixed operations, UUID-only input, per-call log), single sudo rule; tests `tests/test_killswitch.py`; `docs/adr/0006-kill-switch.md` |
| REQ-12 | 9 | Partial | Tool Gateway tokens revoked at the issuer; provider credentials unusable after the cut and removed with the sandbox; no rotation or expiry at the customer's issuer (`docs/adr/0006-kill-switch.md`) |
| REQ-11 | 10 | Implemented | `redline/audit.py` (chain, checkpoints, verification, OpenShell ingestion, correlation); `tests/test_audit.py`; end to end: `evidence/stage10-audit-openshell.json`; `docs/adr/0007-audit-integrity.md` |
| REQ-16 | 10 | Partial | Customer-scoped access, access logging, per-customer retention with body erasure (`redline/audit.py`, `redline/api.py`); retention periods and data inventory still need the firm's KVKK review |
| REQ-17 | 12 | Implemented | Images pinned by digest, VM image and OpenShell package by sha256, unevaluated OpenShell versions refused (`redline/enforcement.py`); `tests/test_pins.py`; `docs/adr/0009-integration-and-llm-demo.md` |
