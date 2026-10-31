# Redline Control

Control and enforcement platform for autonomous AI pentest agents.

Redline Control is designed for security firms that run autonomous AI agents during penetration tests. It keeps those agents within the client's authorized scope, isolates each client's operations from the others, records every security-relevant event, and provides an emergency shutdown when an agent misbehaves.

## Status

Concept and design phase. There is no production code yet. The first milestone is a time-boxed spike that evaluates OpenShell as a candidate enforcement technology.

## Goals

Pentest agents should work fast and with autonomy, but only inside the boundaries a client has authorized. The project aims to provide:

- **Scope enforcement.** Authorized IPs and domains are translated into machine-enforceable rules. Access outside the scope is blocked.
- **Customer isolation.** Each customer's operation, agent team, scope, and credentials are separated from every other customer's.
- **Auditing and intervention.** Every relevant event is recorded in a common event schema. A kill switch can cut network access, terminate the agent process, and revoke credentials.

## Architecture overview

| Layer | Responsibility |
|---|---|
| **Control Plane** | Central management and control: customer and operation management, Scope Engine, Policy Engine, Tool Gateway, agent monitoring, Audit System, Kill Switch, Dashboard |
| **Enforcement Layer** | Applies the rules at the Agent Runtime boundary: sandbox, process isolation, file access control, network/egress control |
| **Agent Runtime** | The environment where agent teams run, under the firm's control, either locally or on a server |

Design notes:

- The Dashboard is the user interface of the Control Plane.
- The Tool Gateway is not a chokepoint for all network traffic. It governs tool calls; direct commands and network access are controlled at the sandbox and network layers.
- The architecture is independent of any specific protocol (for example, MCP is not required).
- OpenShell is a candidate under evaluation, not a committed dependency. The decision will be recorded in an ADR based on spike results.
- The platform records and controls agent actions. It does not claim visibility into an LLM's internal reasoning.

## Documentation

- Engineering guideline (PDF): `docs/`
- Architecture overview video: `docs/`

## Roadmap

- [ ] Spike: evaluate OpenShell enforcement (HTTP/HTTPS, direct IP, IPv6, DNS, raw TCP/UDP, file access)
- [ ] ADR: enforcement technology decision
- [ ] Finalize the event schema
- [ ] Design the Scope Engine and Policy Engine
- [ ] First working prototype

Current work is tracked in the Issues tab.

## Contributing workflow

- No direct pushes to `main`.
- Work happens on feature branches and is merged through pull requests.
- Tasks are tracked as GitHub Issues.

## Responsible use

This project is intended for authorized security testing and for use in our own test environments. It is not intended for use against systems without explicit permission.

## Ownership and license

The project is jointly owned and maintained by its authors. A license has not been chosen yet.