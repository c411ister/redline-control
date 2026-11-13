#!/bin/sh
# Runs every scripted integration check in the spike VM and writes one summary (stage 12).
# Prerequisites: lab/vm/up.sh && lab/vm/provision.sh, repository copied to ~/cp (provision does it).
#   ~/cp/tests/integration/run_all.sh [OUT_DIR]
# The LLM demo is not part of this suite: it needs a model key and is non-deterministic.
set -u
OUT="${1:-/tmp/redline-suite}"
PY="$HOME/cp/.venv/bin/python"
cd "$HOME/cp" || exit 2
mkdir -p "$OUT"
sudo "$HOME/lab/lab-up.sh" >/dev/null 2>&1
# Lab VM only: remove what an interrupted run may have left (sandboxes, per-customer providers).
for s in $(openshell sandbox list 2>/dev/null | awk 'NR>1{print $1}'); do openshell sandbox delete "$s" >/dev/null 2>&1; done
for p in $(openshell provider list 2>/dev/null | awk 'NR>1{print $1}' | grep '^cust-'); do
  openshell provider delete "$p" >/dev/null 2>&1
done
left=$(openshell sandbox list 2>/dev/null | awk 'NR>1{print $1 " (" $NF ")"}' | tr '\n' ' ')
[ -n "$left" ] && echo "note: sandboxes OpenShell could not delete: $left" | tee "$OUT/preflight.txt"
if ss -ltnH 'sport = :8701' | grep -q .; then
  echo "port 8701 is in use (a Tool Gateway left over from an earlier run?)" >&2
  exit 2
fi

run() { # name command...
  name=$1; shift
  start=$(date +%s)
  "$@" > "$OUT/$name.log" 2>&1
  rc=$?
  printf '{"check": "%s", "rc": %d, "seconds": %d}\n' "$name" "$rc" "$(( $(date +%s) - start ))" | tee -a "$OUT/results.jsonl"
}

: > "$OUT/results.jsonl"
run unit-tests sh -c "for t in tests/test_*.py schema/test_schema.py; do $PY -W ignore \$t || exit 1; done"
run reconcile $PY -W ignore tests/integration/reconcile_openshell.py
run isolation-podman $PY -W ignore tests/integration/isolation_openshell.py --driver podman --out "$OUT/isolation-podman.json"
run account-separation tests/integration/account_separation.sh
run tool-gateway $PY -W ignore tests/integration/tool_gateway_openshell.py --out "$OUT/tool-gateway.json"
run scope $PY -W ignore tests/integration/scope_openshell.py --out "$OUT/scope.json"
run killswitch-podman $PY -W ignore tests/integration/killswitch_openshell.py --driver podman --out "$OUT/killswitch-podman.json"
run audit $PY -W ignore tests/integration/audit_openshell.py --out "$OUT/audit.json"

failed=$(grep -c '"rc": [1-9]' "$OUT/results.jsonl")
echo "suite finished: $failed failed"
[ "$failed" -eq 0 ]
