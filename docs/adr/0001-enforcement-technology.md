# ADR 0001: Enforcement technology (OpenShell evaluation)

- **Status:** Proposed
- **Date:** 2026-11-08
- **Decision:** Pending (depends on the stage 3 spike results)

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
- Evaluated version: OpenShell **0.1.7** (`openshell_0.1.7-1_amd64.deb`, sha256 `c0bbac20…05fe6`). Tests are rerun if the version changes.
- Environment: `lab/` (rootless podman networks, in-scope and out-of-scope targets), OpenShell 0.1.7 with the Podman compute driver. A separate VM is planned for network-cut and fail-closed tests.
- Every test emits JSONL events in the `schema/event.schema.json` format, validated with `schema/validate.py`. Raw evidence is linked from this ADR.
- Preliminary finding (documentation only, not verified): UDP/ICMP/DNS/IPv6 behavior is not clearly documented by OpenShell. With the Podman driver, sandboxes share the host kernel.

## Spike results
_Not filled in yet. For each test: result (Pass/Fail), evidence (Event Schema log), finding._

## Findings, bypasses, additional layer cost
_Not filled in yet._

## Outcome
_Written after the spike._
