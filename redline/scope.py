"""Scope Engine (stage 8): validates a customer's RoE scope and compiles it into machine rules.

Scope document (JSON):
  {
    "targets": [
      {"name": "web", "hosts": ["in.lab.test"], "ips": ["198.51.100.20/32"], "ports": [8080, 8443],
       "tls": "inspect" | "passthrough", "justification": "required for passthrough"}
    ],
    "binaries": ["/usr/bin/curl", "/usr/bin/nmap"],
    "tools": {"nmap": {"forbidden_args": ["-sU"], "max_per_minute": 10, "requires_targets": true}},
    "forbidden_args": ["--script\\\\s*=?\\\\s*\\\\S*dos"],
    "valid_from": "2026-11-08T00:00:00Z", "valid_until": "2026-11-15T00:00:00Z"
  }

Every target must list the IPs it may resolve to: a hostname is only allowed together with the
addresses it may resolve to, so DNS manipulation cannot move it out of scope (TH-03).
"""
import copy
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone

from .store import Invalid
from .toolgw import validate_policy as validate_tool_policy

HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
BINARY = re.compile(r"^/[A-Za-z0-9._/+-]+$")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
# Rejected outright / needs an admin's explicit acknowledgement (REQ-05).
REJECT_BROADER = {4: 16, 6: 48}
ACK_BROADER = {4: 24, 6: 64}
# Address space a customer's internal network may use; worth a second look before approval. Python's
# is_private would also flag documentation and other reserved ranges, so the list is explicit.
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                             "fc00::/7")]
TARGET_KEYS = {"name", "hosts", "ips", "ports", "tls", "justification"}
SCOPE_KEYS = {"targets", "binaries", "tools", "forbidden_args", "valid_from", "valid_until"}


def _time(value, what):
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        raise Invalid(f"{what} must be an ISO 8601 timestamp")
    if t.tzinfo is None:
        raise Invalid(f"{what} must include a timezone")
    return t.astimezone(timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def validate(body, operation):
    """Return (normalized scope, warnings). Raises Invalid for anything that must never be approved."""
    if not isinstance(body, dict) or set(body) - SCOPE_KEYS:
        raise Invalid(f"scope accepts only {sorted(SCOPE_KEYS)}")
    warnings = []
    targets = body.get("targets")
    if not isinstance(targets, list) or not 1 <= len(targets) <= 64:
        raise Invalid("targets must list 1..64 entries")
    norm_targets, names = [], set()
    for i, t in enumerate(targets):
        where = f"targets[{i}]"
        if not isinstance(t, dict) or set(t) - TARGET_KEYS:
            raise Invalid(f"{where}: allowed fields are {sorted(TARGET_KEYS)}")
        name = t.get("name") or f"t{i + 1}"
        if not NAME.match(name) or name in names:
            raise Invalid(f"{where}: name must be unique, lowercase, max 31 chars")
        names.add(name)
        ips = t.get("ips")
        if not isinstance(ips, list) or not ips:
            raise Invalid(f"{where}: ips is required (a hostname is in scope only with the addresses it may use)")
        nets = []
        for raw in ips:
            try:
                net = ipaddress.ip_network(str(raw), strict=False)
            except ValueError:
                raise Invalid(f"{where}: {raw!r} is not an IP or CIDR")
            if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified or \
                    net.network_address.is_unspecified:
                raise Invalid(f"{where}: {net} is loopback, link-local, multicast or unspecified")
            if net.prefixlen < REJECT_BROADER[net.version]:
                raise Invalid(f"{where}: {net} is broader than /{REJECT_BROADER[net.version]}")
            if net.prefixlen < ACK_BROADER[net.version]:
                warnings.append({"code": "broad_range", "target": name, "value": str(net),
                                 "detail": f"broader than /{ACK_BROADER[net.version]}; needs an admin approver"})
            if any(net.version == p.version and net.subnet_of(p) for p in PRIVATE):
                warnings.append({"code": "private_range", "target": name, "value": str(net),
                                 "detail": "private address space; confirm it belongs to the customer"})
            nets.append(str(net))
        hosts = t.get("hosts") or []
        if not isinstance(hosts, list):
            raise Invalid(f"{where}: hosts must be a list")
        for h in hosts:
            if not isinstance(h, str) or not HOSTNAME.match(h.lower()):
                raise Invalid(f"{where}: {h!r} is not an exact hostname (wildcards are not accepted)")
        ports = t.get("ports")
        if not isinstance(ports, list) or not 1 <= len(ports) <= 64 or \
                not all(isinstance(p, int) and 1 <= p <= 65535 for p in ports):
            raise Invalid(f"{where}: ports must list 1..64 port numbers")
        tls = t.get("tls", "inspect")
        if tls not in ("inspect", "passthrough"):
            raise Invalid(f"{where}: tls must be inspect or passthrough")
        if tls == "passthrough" and not str(t.get("justification", "")).strip():
            raise Invalid(f"{where}: tls passthrough disables L7 inspection and needs a justification")
        norm_targets.append({"name": name, "hosts": sorted({h.lower() for h in hosts}), "ips": sorted(set(nets)),
                             "ports": sorted(set(ports)), "tls": tls,
                             "justification": str(t.get("justification", "")).strip()})

    binaries = body.get("binaries")
    if not isinstance(binaries, list) or not binaries or \
            not all(isinstance(b, str) and BINARY.match(b) and "*" not in b for b in binaries):
        raise Invalid("binaries must list absolute executable paths without globs")

    tools = body.get("tools") or {}
    forbidden = body.get("forbidden_args") or []
    if not isinstance(forbidden, list):
        raise Invalid("forbidden_args must be a list")
    scope = {"targets": norm_targets, "binaries": sorted(set(binaries)), "tools": tools,
             "forbidden_args": forbidden}
    validate_tool_policy(_tool_policy_body(scope))

    start, end = _time(body.get("valid_from"), "valid_from"), _time(body.get("valid_until"), "valid_until")
    if end <= start:
        raise Invalid("valid_until must be after valid_from")
    if start < _time(operation["starts_at"], "") or end > _time(operation["ends_at"], ""):
        raise Invalid("scope validity must lie inside the operation window")
    scope.update(valid_from=iso(start), valid_until=iso(end))
    return scope, warnings


def _tool_policy_body(scope):
    targets = sorted({ip for t in scope["targets"] for ip in t["ips"]} | {h for t in scope["targets"] for h in t["hosts"]})
    tools = copy.deepcopy(scope["tools"]) or {}
    for rule in tools.values():
        rule["forbidden_args"] = list(rule.get("forbidden_args", [])) + list(scope["forbidden_args"])
    return {"targets": targets, "tools": tools}


def compile_scope(scope, version):
    """Scope -> OpenShell network rules and Tool Gateway policy. Deterministic for the preview hash."""
    endpoints = []
    for t in scope["targets"]:
        ports = {"port": t["ports"][0]} if len(t["ports"]) == 1 else {"ports": t["ports"]}
        if t["tls"] == "passthrough":
            mode = {"tls": "skip", "x_justification": t["justification"]}
        else:
            mode = {"enforcement": "enforce"}
        for host in t["hosts"]:
            endpoints.append({"host": host, **ports, "allowed_ips": t["ips"], **mode})
        # Connections by IP literal; the resolved address must be inside the target's ranges.
        endpoints.append({**ports, "allowed_ips": t["ips"], **mode})
    network = {"scope": {"name": f"scope-v{version}", "endpoints": endpoints,
                         "binaries": [{"path": b} for b in scope["binaries"]]}}
    tool = _tool_policy_body(scope)
    tool.update(scope_version=version, valid_until=scope["valid_until"])
    return {"network_policies": network, "tool_policy": tool}


def preview_hash(scope, compiled):
    blob = json.dumps({"scope": scope, "compiled": compiled}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()
