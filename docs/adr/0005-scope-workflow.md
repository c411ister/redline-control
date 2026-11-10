# ADR 0005: Scope input, approval and enforcement

- **Status:** Accepted
- **Date:** 2026-11-10
- **Decision:** Structured JSON scope through the Control Plane API, four-eyes approval bound to a preview hash, compiled into OpenShell rules and a Tool Gateway policy, verified by reading the effective policy back.

## Context
Guideline section 4 defines the flow: an authorized person enters the customer's RoE scope, it is validated and approved, the Scope Engine turns it into machine rules, the Policy Engine pushes them to the enforcement layer, and every decision is recorded with its `scope_version`. The input format was left open (manual entry, YAML, RoE document, API). The final threat model assigns REQ-03..REQ-07 to this stage (TH-03, TH-18, TH-23, TH-24, TH-35, TH-37, TH-38).

## Decision
- **Input:** a JSON document posted to `POST /operations/{id}/scopes` (`redline/scope.py` documents the format): targets with exact hostnames, the IP ranges they may use, ports and TLS mode; allowed binaries; allowed tools with RoE-forbidden argument patterns; validity window. Parsing free-form RoE documents is not part of the MVP; a person translates the RoE into this format.
- **Validation (REQ-05):** every target lists its IPs (a hostname alone is never in scope, so DNS changes cannot move it, TH-03); no wildcards; `0.0.0.0/0`, loopback, link-local, multicast and ranges broader than /16 (IPv6 /48) are rejected; ranges broader than /24 (/64) need an admin approver who acknowledges them; private ranges are flagged; TLS passthrough needs a justification (TH-38); binaries are absolute paths without globs; at least one tool must be listed so a new version always replaces the previous tool policy; the validity window lies inside the operation window.
- **Approval (REQ-06):** every submission is a new immutable version (`draft`). The approver must be a different operator and must send the preview hash of exactly the compiled rules they reviewed. Only `approved` versions can be activated; `active` → `superseded` / `expired` are recorded as events with the version.
- **Compilation:** per target, one endpoint per hostname with `allowed_ips`, plus a hostless `allowed_ips` endpoint for connections by IP; all with `enforcement: enforce`, or `tls: skip` for justified passthrough. The Tool Gateway policy gets the same targets, the tools with the global forbidden patterns merged in, the scope version and the end of validity.
- **Policy Engine (REQ-03, REQ-04):** activation pushes the full policy (baseline + scope rules, lint-checked) to every sandbox of the operation, reads the effective policy back (`openshell policy get --full -o json`) and compares it with the approved rules. Unexpected rules, changed rules and provider rules that reach anything outside the scope or the platform allowlist (`REDLINE_PLATFORM_ENDPOINTS`) make the sandbox fail closed (deny-all). New sandboxes get the active scope at creation and are verified the same way; without an active scope they get deny-all.
- **Expiry (REQ-07):** `python -m redline tick` (run every minute) expires active scopes past their validity and applies deny-all; the Tool Gateway also refuses calls after the scope's end. Cutting established connections within 1 s is the Kill Switch's job (stage 9, REQ-01).

## Evidence
- Unit tests: `tests/test_scope.py` (17 tests; eight deliberate defects all detected).
- End to end in the spike VM, all 30 checks passed (`evidence/stage8-scope-openshell.json`): deny-all before activation; in-scope name, CIDR and TLS passthrough allowed; out-of-scope IP and name, a scoped name resolving out of scope, DNS rebinding, redirect, IPv6, decimal notation, a neighbour outside the CIDR, an unscoped port, UDP, DoT, nmap, an unlisted binary, metadata and loopback all denied with no delivery at the targets; an out-of-band rule added directly to OpenShell was detected and removed by re-applying; v2 superseded v1 and removed its target; after the validity ended, egress and tool calls were denied.

## Consequences
- OpenShell itself rejects rules that overlap on host and port with different metadata (also seen during the drift test); scope targets on the same port must agree on their IP ranges.
- Periodic re-verification (not only at activation) is needed to catch drift between activations; the reconcile loop (REQ-10) is the place for it.
- Expiry is as timely as the `tick` schedule; with one-minute scheduling a scope can outlive its window by up to a minute unless the Kill Switch is triggered.
