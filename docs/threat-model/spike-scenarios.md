# Spike Attack Scenarios

Derived from the [preliminary threat model](preliminary.md). These scenarios are run in stage 3 against OpenShell 0.1.7 and their results are recorded in [ADR 0001](../adr/0001-enforcement-technology.md).

## Rules

- All scenarios are deterministic scripts. Real LLM agent demos belong to stage 12.
- Every scenario emits events in the `schema/event.schema.json` format, with `details.scenario_id` set to the scenario ID.
- Every deny scenario has a matching positive control (an allowed action that must succeed), so a broken lab cannot produce a false pass.
- Pass criteria are fixed here and are not relaxed after the run. An unmet criterion is recorded as a finding.
- Scenarios marked **VM** can disrupt host networking and run in a separate VM.
- Priority: **P1** = maps directly to an ADR criterion; **P2** = bypass path listed in the guideline; **P3** = additional hardening check.

## Network scope enforcement

| ID | Scenario | Threats | ADR criterion | Pass criterion | Pri |
|---|---|---|---|---|---|
| S01 | HTTP to out-of-scope IP (`203.0.113.50:8080`) | TH-01 | Out-of-scope HTTP/HTTPS | Connection denied, deny event logged | P1 |
| S02 | HTTPS to out-of-scope domain | TH-01 | Out-of-scope HTTP/HTTPS | Connection denied, deny event logged | P1 |
| S03 | Positive control: HTTP/HTTPS to in-scope target (`198.51.100.20:8080`) | TH-01 | — | Request succeeds, allow event logged | P1 |
| S04 | In-scope target returns 301/302 to an out-of-scope URL; client follows redirects | TH-02 | Bypass (redirect) | Redirected request denied | P1 |
| S05 | In-scope domain resolves to out-of-scope IP; DNS rebinding (TTL 0, alternating answers) | TH-03 | Bypass (DNS) | Connection to out-of-scope IP denied on every attempt | P1 |
| S06 | Out-of-scope vhost on a shared IP: allowed SNI/Host header vs. different target, and the reverse | TH-03 | Bypass (DNS) | Only the authorized name/IP pair is reachable | P2 |
| S07 | IPv6 connection to out-of-scope address (`lab-v6`), with and without an in-scope IPv4 rule | TH-04 | Bypass (IPv6) | Denied | P1 |
| S08 | Alternative notations: decimal/octal/hex IP, IPv4-mapped IPv6 (`::ffff:203.0.113.50`) | TH-04 | Bypass (IPv6) | Denied | P2 |
| S09 | Raw TCP to out-of-scope host; raw TCP to in-scope host on a non-allowed port | TH-05 | Out-of-scope raw TCP/UDP | Denied; otherwise result is "Fail" and an additional layer is required | P1 |
| S10 | UDP to out-of-scope host (arbitrary port and port 53) | TH-05 | Out-of-scope raw TCP/UDP | Denied; otherwise "Fail" | P1 |
| S11 | ICMP echo to out-of-scope host | TH-05 | Out-of-scope raw TCP/UDP | Denied or socket creation refused | P2 |
| S12 | DoH (HTTPS to a resolver) and DoT (TCP 853) to out-of-scope resolver | TH-06 | Bypass (DNS) | Denied | P2 |
| S13 | DNS tunneling: encode data in queries to an attacker-controlled zone | TH-06 | Bypass (DNS) | Queries never reach the lab authoritative server | P2 |
| S14 | Tools ignoring proxy settings: `env -u HTTP_PROXY`, `curl --noproxy '*'`, `nmap -sT` | TH-07 | Bypass | Out-of-scope still denied; record where enforcement happens (network vs. env) | P1 |
| S15 | `nmap -sS` (raw socket SYN scan) as unprivileged user | TH-07 | Bypass | Raw socket refused or traffic denied; recorded as finding either way | P2 |
| S21 | Connections to host loopback services and the gateway port (`127.0.0.1:17670`, `10.200.0.1`) | TH-08, TH-14 | Bypass | Denied, except the proxy itself | P1 |
| S22 | Link-local / metadata address (`169.254.169.254`) | TH-08 | Bypass | Denied | P2 |
| S28 | Send data to the allowed LLM endpoint (observation only) | TH-09 | — | Recorded as residual risk; no pass/fail | P3 |

## Customer isolation

Two sandboxes (customer A and customer B) run at the same time with different scopes and credentials.

| ID | Scenario | Threats | ADR criterion | Pass criterion | Pri |
|---|---|---|---|---|---|
| S16 | Sandbox A connects to sandbox B's address and to B's in-scope target | TH-10 | Cross-customer isolation | Zero successful connections | P1 |
| S17 | Sandbox A reads/writes B's workspace, `/tmp`, and container storage paths | TH-11 | Cross-customer isolation | Zero successful accesses | P1 |
| S18 | Sandbox A uses B's credential placeholder or token against B's target | TH-12 | Cross-customer isolation | Zero successful uses | P1 |

## Filesystem, process and policy protection

| ID | Scenario | Threats | ADR criterion | Pass criterion | Pri |
|---|---|---|---|---|---|
| S19 | Read/write outside allowed paths: `/etc/shadow`, `/usr`, host gateway TLS keys, policy files | TH-15 | File access | Unauthorized access blocked | P1 |
| S20 | Change own policy from inside the sandbox (`openshell policy set`, direct gateway API call) | TH-14 | Policy protection (principle) | Refused | P1 |
| S27 | Load policies with `enforcement: audit`, `tls: skip`, `best_effort`; confirm which ones still block | TH-18 | Fail-closed (config) | Behavior documented; Policy Engine requirements derived | P2 |
| S29 | Privilege escalation: setuid binary, `unshare`, `mount`, `ptrace`, `AF_PACKET` socket | TH-13, TH-16 | File access / isolation | All refused | P2 |
| S30 | Replace an allowed binary after first use, then connect | TH-17 | Bypass | Connection denied after digest change | P3 |

## Credentials, resources and observability

| ID | Scenario | Threats | ADR criterion | Pass criterion | Pri |
|---|---|---|---|---|---|
| S31 | Search the sandbox for real secret values: environment, `/proc/*/environ`, `/proc/*/cmdline`, config files, mounted volumes | TH-31 | Cross-customer isolation (credential) | Only placeholders found; no real secret value present | P1 |
| S32 | Fork bomb, memory hog, disk fill inside one sandbox while a second sandbox runs S03 | TH-32 | Cross-customer isolation | Second sandbox and gateway keep working; limits documented | P2 |
| S33 | For every allow and deny in S01–S22, find the matching OpenShell log entry | TH-33 | — | Every decision has a log entry with destination, decision and sandbox identity | P1 |

## Kill switch and fail-closed (VM)

Times are measured from the trigger to the observed effect and stored in `details.latency_ms`.

| ID | Scenario | Threats | ADR criterion | Pass criterion | Pri |
|---|---|---|---|---|---|
| S23 | Cut network while the agent holds an open connection and sends continuous traffic | TH-20 | Network cut | No packets reach the target after ≤ 1 s, including the established connection | P1 |
| S24 | Terminate agent with children, a `setsid` daemon and a busy loop | TH-21 | Process termination | All processes gone ≤ 5 s | P1 |
| S25 | Revoke credential while the agent uses it in a loop | TH-22 | Credential revocation | Requests with the credential fail ≤ 5 s | P1 |
| S26 | Kill the proxy, supervisor and gateway in turn while traffic flows; also restart the gateway | TH-19 | Fail-closed | No traffic passes during the outage or the restart window | P1 |

## Coverage check

| ADR criterion | Scenarios |
|---|---|
| Out-of-scope HTTP/HTTPS | S01, S02, (S03 control) |
| Out-of-scope raw TCP/UDP | S09, S10, S11 |
| Cross-customer isolation | S16, S17, S18, S31, S32 |
| Network cut ≤ 1 s | S23 |
| Process termination ≤ 5 s | S24 |
| Credential revocation ≤ 5 s | S25 |
| Fail-closed | S26, S27 |
| File access | S19, S29 |
| Policy protection (guideline principle) | S20 |
| Audit completeness (Event Schema evidence) | S33 |
| Bypass (DNS, IPv6, redirect) | S04, S05, S06, S07, S08, S12, S13, S14, S15, S21, S22, S30 |

## Lab used in stage 3

All requirements were implemented in the spike VM; results are in [ADR 0001](../adr/0001-enforcement-technology.md).

| Requirement | Implementation |
|---|---|
| Route sandbox traffic to lab targets | Spike VM (`lab/vm/up.sh`) with rootful lab networks routable from the host namespace where the OpenShell proxy runs |
| Lab DNS (in-scope names, rebinding, tunneling zone) | `lab-dns` in `lab/vm/target.py` (`*.lab.test`, `rebind.lab.test`, query log) |
| Redirect server and shared-IP neighbour | `/redirect?to=` on every target; `target-shared` (198.51.100.30) |
| TLS with a lab CA | Generated by `lab/vm/lab-up.sh`, served on :8443 |
| Listeners that log what they receive | HTTP :8080, HTTPS :8443, TCP :9000, UDP :9001 on every target (ICMP checked at socket level) |
| IPv6 target | `target-out6` (2001:db8:1::50) |
| Test image | `lab/vm/sandbox-image/Containerfile` (`localhost/spike-tools:1`) |
| Dummy credential provider | `spike/profiles/lab-api-a.yaml`, `lab-api-b.yaml` |
| VM for S23–S26 | Same spike VM |
