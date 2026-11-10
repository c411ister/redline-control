# Rules of Engagement: residual risks of AI-agent testing

This section is included in every customer's Rules of Engagement (REQ-15, TH-09). It states what the
platform controls and what it cannot prevent, so the customer can decide which data the agents may
handle.

## What is enforced
- Agents can reach only the systems listed in the approved scope; every other destination is blocked
  at the network layer, including DNS, IPv6, redirects, raw TCP, UDP and ICMP.
- Agents of different customers run in separate sandboxes with separate credentials.
- Every tool call routed through the Tool Gateway and every network decision is recorded.
- Operations can be stopped within one second (network) and five seconds (processes, credentials).

## What remains possible
- **Data sent to allowed destinations.** An agent can send data it has collected to any destination it
  is allowed to reach, including the AI model provider used for this operation. The platform cannot
  inspect or prevent this.
- **Data processed by the AI model provider.** Prompts and tool output are sent to the model provider
  under the provider's terms. The model provider and region used for this operation are: `<provider>`.
- **Actions inside the approved scope.** Within scope, agents act autonomously. Methods excluded below
  are blocked when they are called through the Tool Gateway or match network rules; the agents' internal
  reasoning is not observable.

## Customer decisions
- Systems or data the agents must not touch even though they are in scope: `<list>`
- Forbidden methods (e.g. denial of service, destructive exploits, UDP scans): `<list>`
- Model provider allowed for this operation: `<provider>`
