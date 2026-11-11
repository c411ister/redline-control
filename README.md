# Redline Control

Control and enforcement platform for autonomous AI pentest agents.

Redline Control is designed for security firms that run autonomous AI agents during penetration tests. It keeps those agents within the client's authorized scope, isolates each client's operations from the others, records every security-relevant event, and provides an emergency shutdown when an agent misbehaves.

## Status

Working prototype; all twelve stages of the engineering guideline are implemented and tested in a lab. Every claim below is backed by a test or by evidence in `evidence/` and `spike/results/`.

- **Scope enforcement:** customer scopes are validated, approved by a second person and compiled into OpenShell rules; the applied policy is read back and compared. Out-of-scope HTTP/HTTPS, raw TCP, UDP, ICMP, DNS, IPv6, redirect and rebinding attempts are blocked.
- **Customer isolation:** one sandbox per agent, MicroVM driver for customer sandboxes, zero cross-customer crossings in network, files, processes, credentials and resources.
- **Kill switch:** network cut in 0.2–0.3 s, processes in 0.1–0.5 s, credentials unusable in 0.1–0.2 s, also while the OpenShell gateway is down.
- **Audit:** hash-chained, append-only event log per customer and operation, authenticated checkpoints, OpenShell decisions ingested, tool use outside the Tool Gateway detected, KVKK-aware retention.
- **Dashboard:** localhost web UI for operations, events, scope approval and the kill switch.

Open items are listed in `docs/threat-model/final.md` (implementation status) and in the ADRs.

## Architecture

| Layer | Responsibility |
|---|---|
| **Control Plane** (`redline/`) | Customers, operations, agents and operators; Scope Engine and Policy Engine; Tool Gateway; Kill Switch; audit log; dashboard |
| **Enforcement Layer** | NVIDIA OpenShell 0.1.7 (sandbox, Landlock, seccomp, egress proxy) plus an nftables egress cut and a runtime kill (ADR 0001) |
| **Agent Runtime** | Agent sandboxes on the enforcement host; models are reached through per-customer OpenShell providers |

Design notes:

- The Tool Gateway is a policy decision point for tool calls; the sandbox and the network layer remain the security boundary.
- The architecture is independent of any agent protocol (MCP is not required).
- The platform records and controls agent actions. It does not claim visibility into an LLM's internal reasoning.

## Documentation

- Architecture decisions: `docs/adr/` (0001 enforcement technology … 0009 integration)
- Threat model: `docs/threat-model/` (preliminary, spike scenarios, final with requirements and implementation status)
- Customer-facing residual risks: `docs/templates/roe-residual-risks.md`
- Event format: `schema/event.schema.json`

## Running it

Requirements: Linux, Python 3.12+, Podman, KVM for the lab VM.

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m redline --db redline.db init --admin alice     # prints the admin token once
.venv/bin/python -m redline --db redline.db serve                   # API and dashboard on http://127.0.0.1:8700/
```

Lab (an Ubuntu VM started without host root, with OpenShell, lab targets and the kill-switch helper):

```sh
lab/vm/up.sh && lab/vm/provision.sh                      # REDLINE_DRIVER=vm selects the MicroVM driver
lab/vm/ssh.sh '~/cp/tests/integration/run_all.sh'        # every scripted integration check
```

Tests on the developer host:

```sh
for t in tests/test_*.py schema/test_schema.py; do .venv/bin/python $t; done
.venv/bin/pip install -r requirements-dev.txt && .venv/bin/python tests/integration/dashboard_browser.py
```

## Contributing workflow

- No direct pushes to `main`.
- Work happens on feature branches and is merged through pull requests.
- Tasks are tracked as GitHub Issues.

## Responsible use

This project is intended for authorized security testing and for use in our own test environments. It is not intended for use against systems without explicit permission.

## Ownership and license

The project is jointly owned and maintained by its authors. A license has not been chosen yet.
