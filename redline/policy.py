"""OpenShell sandbox policies emitted by the Control Plane, and the baseline lint (REQ-03).

Stage 8 (Scope Engine) generates the network rules from an approved scope; until then callers
pass network rules explicitly and the default is deny-all egress.
"""
import copy
import json

# Model APIs are reached only through an OpenShell provider/inference route with a per-customer key
# (REQ-15). A plain network rule to these hosts would bypass the credential placeholder.
LLM_API_HOSTS = {"api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com",
                 "api.mistral.ai", "api.cohere.com", "api.deepseek.com"}

BASELINE = {
    "version": 1,
    "filesystem_policy": {
        "include_workdir": True,
        "read_only": ["/bin", "/usr", "/lib", "/proc", "/dev/urandom", "/etc", "/var/log"],
        "read_write": ["/tmp", "/dev/null"],
    },
    # Fail closed: the sandbox must not start if Landlock cannot be enforced (F5, TH-18).
    "landlock": {"compatibility": "hard_requirement"},
    "network_policies": {},
}


def build(network_policies=None):
    policy = copy.deepcopy(BASELINE)
    if network_policies:
        policy["network_policies"] = copy.deepcopy(network_policies)
    return policy


def lint(policy):
    """Return a list of violations; an empty list means the policy may be applied."""
    problems = []
    if policy.get("landlock", {}).get("compatibility") != "hard_requirement":
        problems.append("landlock.compatibility must be hard_requirement")
    for name, rule in (policy.get("network_policies") or {}).items():
        binaries = rule.get("binaries") or []
        if not binaries:
            problems.append(f"{name}: binaries must be listed explicitly")
        for b in binaries:
            path = b.get("path", "") if isinstance(b, dict) else str(b)
            if "**" in path or path in ("*", "/*"):
                problems.append(f"{name}: binary glob {path!r} defeats binary scoping")
        for i, ep in enumerate(rule.get("endpoints") or []):
            where = f"{name}.endpoints[{i}]"
            if ep.get("tls") == "skip":
                if not ep.get("x_justification"):
                    problems.append(f"{where}: tls: skip requires a recorded justification")
            elif ep.get("enforcement") != "enforce":
                problems.append(f"{where}: enforcement must be 'enforce' (default 'audit' only logs)")
            host = str(ep.get("host", ""))
            if host.startswith("*") or host in ("0.0.0.0", "::"):
                problems.append(f"{where}: wildcard host {host!r} is not allowed")
            if host.lower() in LLM_API_HOSTS:
                problems.append(f"{where}: LLM API {host} must be reached through a provider, not a network rule")
    return problems


def _strip(obj):
    if isinstance(obj, dict):
        return {k: _strip(v) for k, v in obj.items() if not k.startswith("x_")}
    if isinstance(obj, list):
        return [_strip(v) for v in obj]
    return obj


def render_rules(network_policies):
    """Network rules as OpenShell receives them (private x_* keys removed)."""
    return _strip(network_policies or {})


def render(policy):
    """Serialize for `openshell --policy`. JSON is valid YAML; private keys (x_*) are dropped."""
    return json.dumps(_strip(policy), indent=2)
