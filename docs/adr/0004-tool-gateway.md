# ADR 0004: Tool Gateway design

- **Status:** Accepted
- **Date:** 2026-11-08
- **Decision:** A policy decision point that agents call before running a tool, on a separate agent-facing listener, authenticated with per-agent tokens delivered as OpenShell provider credentials.

## Context
The guideline requires that tool calls are logged and allowed or denied by policy (stage 7), that the architecture is independent of MCP, and that the Tool Gateway is not a chokepoint for all traffic. The final threat model adds REQ-14 (log and authorize tool calls, RoE-forbidden methods, rate limits; TH-29, TH-34) and REQ-15 (LLM access only through a provider route; TH-09). The spike showed that sandboxes can never reach host loopback (S21) and that a credential provider keeps real secrets out of the sandbox (S31).

## Decision
- **Decision point, not proxy.** An agent framework (MCP server, wrapper or direct integration) sends `{tool, argv, targets}` to `POST /v1/tool-calls` and runs the tool only on `allow`, then reports the result. Tools run inside the agent's sandbox, so the sandbox and network layers stay the boundary (TH-29); the gateway adds intent-level policy and an audit trail. `redline/agent_tool.py` is the reference wrapper.
- **Policy per operation, versioned and immutable.** Default deny for unknown tools; RoE-forbidden methods as regular expressions on argv; declared targets and every IP, CIDR or URL in argv must be in the operation's target list (exact hostnames, no wildcards, nothing broader than /16 or /48); per-tool rate limit. Every decision, allow or deny, records the policy version. Stage 8 replaces the target list with the approved scope version.
- **Separate listener.** `python -m redline serve-tools --host <address>` binds one specific address that the sandbox policy allows (on the spike VM the host address `10.0.2.15:8701`). It exposes only the two agent endpoints; operator functions stay on the localhost API (REQ-13).
- **Agent tokens as provider credentials.** The Control Plane issues one token per agent (stored as a hash; reissue revokes the old one). The token is stored in an OpenShell provider named `cust-<customer>-…`, bound to the gateway's host, port and path. The sandbox sees only a placeholder; the proxy injects the token only on requests to the gateway.
- **LLM access (REQ-15).** Network rules to known model APIs are rejected by the policy lint; model access goes through a per-customer provider route. Residual exfiltration risk is stated in the RoE (`docs/templates/roe-residual-risks.md`).

## Evidence
- Unit tests: `tests/test_tool_gateway.py` (17 tests; six deliberate defects all detected).
- End to end in the spike VM: `evidence/stage7-tool-gateway-openshell.json`: allowed nmap runs and is logged with its result; RoE-forbidden flag, out-of-scope target and an out-of-scope destination smuggled into argv are denied before execution; a tool run without the gateway leaves no `tool.call` record but is still blocked by the network layer; the sandbox holds only a placeholder and the token is never sent to another endpoint; the rate limit applies.

## Consequences
- Calls that bypass the gateway are invisible to it; they appear only in OpenShell's network decisions. Stage 10 correlates network events with tool calls to flag activity without a matching `tool.call`.
- Bare hostnames in argv are not parsed (only IPs, CIDRs and URLs); they are confined by the network layer.
- The agent-facing listener is a new attack surface on the enforcement host; it has two endpoints, no operator functions and only token-authenticated access.
