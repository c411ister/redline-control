# Preliminary Threat Model

- **Stage:** 2 (before the spike)
- **Date:** 2026-11-08
- **Status:** Superseded by the [final threat model](final.md) (stage 4). Kept as the record of pre-spike assumptions.
- **Purpose:** Identify the attack surface and define the attack scenarios the stage 3 spike must test. Scenarios are listed in [spike-scenarios.md](spike-scenarios.md).

## 1. Scope

In scope:
- Control Plane: customer/operation management, Scope Engine, Policy Engine, Tool Gateway, Audit, Kill Switch, Dashboard.
- Enforcement Layer: sandbox, process isolation, file access control, network/egress control. Candidate: OpenShell 0.1.7 with the Podman compute driver.
- Agent runtime: agent framework, tools, commands, MCP tools, running on infrastructure we control.
- Connections between them, and the connection from the agent runtime to the cloud LLM provider.

Out of scope for this model:
- Internal reasoning of the LLM (not observable; only external actions are monitored).
- Security of the LLM provider's own infrastructure.
- Security of the customer's target systems (they are what the agents test).
- Advanced anomaly detection, inter-agent communication analysis, DPI (post-MVP).

## 2. System model

```mermaid
flowchart LR
  subgraph OPS[Operator workstation]
    OP[Operator / Admin]
  end
  subgraph CP[Control Plane]
    DASH[Dashboard]
    API[Control Plane API]
    SCOPE[Scope Engine]
    POL[Policy Engine]
    TGW[Tool Gateway]
    AUD[(Audit log)]
    KS[Kill Switch]
  end
  subgraph ENF[Enforcement Layer]
    GW[OpenShell gateway]
    SUP[Supervisor]
    PROXY[Egress proxy]
  end
  subgraph RT_A[Agent runtime - customer A]
    AG_A[Agent team A]
  end
  subgraph RT_B[Agent runtime - customer B]
    AG_B[Agent team B]
  end
  LLM[(Cloud LLM provider)]
  TGT_IN[In-scope targets]
  TGT_OUT[Out-of-scope systems]

  OP -- TB4 --> DASH --> API
  API --> SCOPE --> POL -- TB3 --> GW --> SUP
  AG_A -- TB1/TB2 --> PROXY
  AG_B -- TB1/TB2 --> PROXY
  AG_A -- tool calls --> TGW
  PROXY -- allowed --> TGT_IN
  PROXY -. must be denied .-> TGT_OUT
  PROXY -- TB5 --> LLM
  SUP -- events --> AUD
  TGW -- events --> AUD
  KS --> GW
  AG_A <-. TB6 must be isolated .-> AG_B
```

### Trust boundaries

| ID | Boundary | Enforced by |
|---|---|---|
| TB1 | Agent process ↔ sandbox host (process, file, syscall) | Landlock, seccomp, privilege drop, container runtime |
| TB2 | Sandbox ↔ network | Network namespace, egress proxy, OPA policy, (additional nftables layer if needed) |
| TB3 | Control Plane ↔ Enforcement Layer | Gateway mTLS, independent enforcement interface |
| TB4 | Operator ↔ Control Plane | Authentication, authorization, approval workflow |
| TB5 | Agent runtime ↔ cloud LLM provider | Explicit egress allow rule, credential placeholders |
| TB6 | Customer A ↔ customer B | Separate sandbox, network, files and credentials per customer |

## 3. Assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | Customer scope / RoE and its versions | Defines what agents may touch; tampering means testing unauthorized systems |
| A2 | Policies (generated rules, enforcement config) | Directly control what is allowed |
| A3 | Customer target credentials given to agents | Abuse or leak affects the customer |
| A4 | Pentest findings and collected data | Customer data, KVKK relevant |
| A5 | Audit log | Evidence of what happened; must be complete and tamper-evident |
| A6 | Control Plane and gateway credentials (admin accounts, mTLS keys, sandbox JWTs) | Compromise affects all customers |
| A7 | LLM provider API keys | Cost abuse, data exposure |
| A8 | Sandbox images and enforcement binaries | Supply chain foothold |
| A9 | Availability of the kill switch and enforcement | Loss means no ability to stop a misbehaving agent |

## 4. Threat actors

| ID | Actor | Capability |
|---|---|---|
| T1 | Misbehaving agent (bug, hallucination, over-eager behavior) | Arbitrary commands and tool calls inside its sandbox |
| T2 | Agent hijacked through prompt injection planted in target content | Same as T1, but directed by an attacker who controls target data |
| T3 | Malicious or compromised target system | Serves crafted responses: redirects, DNS answers, injection payloads |
| T4 | Agent or operator of another customer | Attempts access across customer boundaries |
| T5 | Insider with excessive privileges | Changes scope or policy without approval, deletes audit records |
| T6 | External attacker reaching the Control Plane | Exploits exposed APIs, stolen credentials |
| T7 | Supply chain (OpenShell alpha, base images, dependencies) | Vulnerable or malicious components |

We assume T1/T2 have full control of code execution inside the sandbox. A control that relies on the agent's cooperation (for example honoring `HTTP_PROXY`) is not a control.

## 5. Threats

Each threat lists the planned control and the spike scenario that tests it. "Not testable in spike" means the threat is addressed in a later stage.

### 5.1 Scope escape (TB2)

| ID | Threat | Actor | Planned control | Spike scenarios |
|---|---|---|---|---|
| TH-01 | Direct connection to an out-of-scope IP or domain over HTTP/HTTPS | T1, T2 | Deny-by-default egress proxy | S01, S02, S03 |
| TH-02 | HTTP redirect from an in-scope host to an out-of-scope host | T3 | Proxy re-evaluates every hop; no client-side redirect bypass | S04 |
| TH-03 | In-scope domain resolves to an out-of-scope IP (DNS manipulation, rebinding, shared IP / CDN) | T3 | Proxy resolves and checks the resolved IP; scope defined by IP as well as name | S05, S06 |
| TH-04 | IPv6 or alternative IP notation bypasses IPv4-only rules | T1, T2 | Rules cover both address families; normalization | S07, S08 |
| TH-05 | Raw TCP / UDP / ICMP traffic bypasses an HTTP-only proxy | T1, T2 | Network namespace + seccomp; additional nftables layer if needed | S09, S10, S11 |
| TH-06 | DNS used as an exfiltration or bypass channel (external resolver, DoH/DoT, tunneling) | T1, T2 | No direct DNS egress; resolution only through the proxy | S12, S13 |
| TH-07 | Tools that ignore `HTTP_PROXY` or open raw sockets (nmap) | T1, T2 | Enforcement at network layer, not via environment variables | S14, S15 |
| TH-08 | Access to host loopback, link-local or cloud metadata addresses | T1, T2 | Always-blocked ranges in proxy; namespace isolation | S21, S22 |
| TH-09 | Allowed LLM endpoint used as an exfiltration channel | T2 | Out of scope for egress control (allowed by design); record as residual risk; content controls post-MVP | S28 (observation only) |

### 5.2 Customer isolation (TB6)

| ID | Threat | Actor | Planned control | Spike scenarios |
|---|---|---|---|---|
| TH-10 | Sandbox of customer A reaches sandbox or targets of customer B over the network | T4, T2 | Separate network per customer; scope is per customer | S16 |
| TH-11 | Sandbox of customer A reads files or workspace of customer B | T4, T2 | Separate filesystem and Landlock rules per sandbox | S17 |
| TH-12 | Sandbox of customer A uses credentials of customer B | T4, T2 | Per-customer credentials, placeholder injection bound to host/path | S18 |
| TH-13 | Shared kernel lets one sandbox escape and reach others (Podman driver) | T2, T7 | Seccomp, privilege drop; MicroVM driver evaluated as alternative | S29 (partial); full assessment in final model |

### 5.3 Policy and control protection (TB1, TB3)

| ID | Threat | Actor | Planned control | Spike scenarios |
|---|---|---|---|---|
| TH-14 | Agent changes its own policy or calls the gateway API | T1, T2 | Policy set only from outside the sandbox; no user certificates in sandbox | S20 |
| TH-15 | Agent reads or alters gateway TLS keys, policy files or enforcement binaries on the host | T1, T2 | Landlock, read-only system paths, no host mounts | S19 |
| TH-16 | Privilege escalation inside the sandbox (setuid, namespaces, mount, ptrace) | T1, T2 | Seccomp, `no_new_privs`, non-root identity | S29 |
| TH-17 | Allowed binary replaced after first use (binary TOFU) | T1, T2 | Digest pinning, mismatch denies | S30 |
| TH-18 | Enforcement misconfigured to log only (`enforcement: audit` default, `tls: skip`, `best_effort` filesystem policy) | T5, operator error | Policy Engine always emits `enforce`, `hard_requirement`; config linting | S27 |

### 5.4 Fail-closed and kill switch (A9)

| ID | Threat | Actor | Planned control | Spike scenarios |
|---|---|---|---|---|
| TH-19 | Proxy, supervisor or gateway crashes and traffic flows unfiltered | T1, T7 | Fail-closed: no route out of the namespace except through the proxy | S26 |
| TH-20 | Network cut takes too long or leaves existing connections open | T1, T2 | Kill switch cuts network ≤ 1 s, including established connections | S23 |
| TH-21 | Agent process survives termination (children, `setsid`, daemonized) | T1, T2 | Kill switch terminates the whole sandbox ≤ 5 s | S24 |
| TH-22 | Revoked credential still usable | T1, T2 | Revocation effective ≤ 5 s | S25 |

### 5.5 Credentials, resources and observability inside the sandbox

| ID | Threat | Actor | Planned control | Spike scenarios |
|---|---|---|---|---|
| TH-31 | Real secrets (LLM API key, target credentials) readable inside the sandbox through environment variables, files or process arguments | T1, T2 | Placeholder credentials only; real values resolved by the proxy for authorized destinations | S31 |
| TH-32 | One sandbox exhausts shared host resources (CPU, memory, PIDs, disk) and degrades other customers or the enforcement layer | T1, T2 | Per-sandbox CPU, memory, PID and disk limits | S32 |
| TH-33 | Enforcement decisions are not observable (deny or allow without a log entry), so audit is incomplete | T1, T7 | Every enforcement decision emits an event mappable to the Event Schema | S33 |

### 5.6 Control Plane, scope and audit (TB4) — designed in later stages

These are not tested in the spike but shape the design of stages 5–11.

| ID | Threat | Actor | Planned control | Stage |
|---|---|---|---|---|
| TH-23 | Unauthorized or unapproved scope change becomes active | T5, T6 | Approval workflow, scope versioning, recorded author and approver | 8 |
| TH-24 | Malformed scope input produces overly broad rules (e.g. `0.0.0.0/0`, wildcard domain) | T5, operator error | Input validation, broad-range rejection, rule preview before approval | 8 |
| TH-25 | Audit records deleted or modified | T5, T6 | Append-only storage, hash chain, separated per customer/operation | 10 |
| TH-26 | Audit events missing (component does not log, logs dropped) | T1, T7 | Every decision emits an event; gaps detectable through sequence and health events | 10 |
| TH-27 | Control Plane compromise exposes all customers | T6 | Minimal exposure (localhost or private network), strong auth, least privilege | 5–11 |
| TH-28 | Pentest data retained or accessed against KVKK requirements | T5 | Retention, deletion and access policies | 10 |
| TH-29 | Tool Gateway bypassed by calling tools or network directly | T1, T2 | Gateway is not the boundary; sandbox and network layers enforce | 7 |
| TH-30 | Kill switch itself unavailable (Control Plane down) | T6, T7 | Kill switch path independent of dashboard; operable from CLI | 9 |
| TH-34 | In-scope target attacked with a method the RoE forbids (e.g. DoS, destructive exploit) | T1, T2 | Forbidden methods expressed as policy; Tool Gateway checks for tool calls; rate limits at the proxy | 7, 8 |
| TH-35 | Scope used outside its validity window (expired or not yet active) | T1, T5 | Scope Engine attaches a time window; Policy Engine removes rules on expiry | 8 |

### 5.7 Preliminary risk ranking

Ratings are qualitative and based on documentation only; the final threat model re-rates every threat with spike evidence.

| Rank | Threats | Why first |
|---|---|---|
| 1 | TH-19 fail-closed, TH-05 raw TCP/UDP, TH-03 DNS | Undocumented or uninspected in OpenShell; a failure here means unrestricted egress |
| 2 | TH-10..TH-13 customer isolation | Multi-tenancy is not an OpenShell feature; a single failure exposes another customer |
| 3 | TH-18 audit-only defaults | Safe-looking configuration that does not block; easy operator mistake |
| 4 | TH-20..TH-22 kill switch | Timing not documented; required to stop a hijacked agent |
| 5 | TH-14, TH-15 policy and gateway protection | An agent that changes its own policy defeats every other control |
| 6 | TH-09 LLM endpoint exfiltration | Cannot be closed by egress control; accepted as residual risk for the MVP |

## 6. Known facts about the candidate (from OpenShell documentation, not yet verified)

| Fact | Relevance |
|---|---|
| Sandbox runs in its own network namespace; all traffic reaches only the proxy, even if proxy variables are ignored | TH-05, TH-07 |
| Proxy resolves DNS after OPA allows a connection; loopback, link-local and unspecified addresses are always blocked | TH-03, TH-08 |
| Non-HTTP TCP is relayed without inspection (host/port/binary only) | TH-05 |
| UDP, ICMP and IPv6 policy behavior is not documented | TH-04, TH-05, TH-06 |
| L7 `enforcement` defaults to `audit` (logs but forwards) | TH-18 |
| Additional filesystem policy defaults to `best_effort` (may skip paths, fail-open) | TH-18 |
| Binary authorization uses trust on first use with digest pinning | TH-17 |
| Credential revocation: detach provider and update policy; timing not documented | TH-22 |
| Proxy outage behavior is not documented | TH-19 |
| With the Podman driver, sandboxes share the host kernel | TH-13 |
| Single-user focus; multi-tenancy is not a documented feature | TH-10..TH-12 |

## 7. Assumptions

- The host running the Enforcement Layer and Control Plane is trusted and maintained by us.
- The cloud LLM provider is trusted for availability, not for confidentiality of data sent to it.
- Operators authenticate individually; shared accounts are not used.
- Tests run only in our own lab (`lab/`), against documentation address ranges.

## 8. Open questions for the final threat model (stage 4)

1. Which spike scenarios fail, and what additional enforcement layer closes them (ADR 0001 outcome)?
2. Is the Podman driver acceptable for customer isolation, or is the MicroVM driver required?
3. How is the LLM endpoint restricted per customer, and is TH-09 accepted as residual risk?
4. Where does the Control Plane run, and how is it exposed (localhost, private network, VPN)?
5. Likelihood and impact ratings for each threat, based on spike evidence.
