#!/bin/sh
# Stage 6 / ADR 0003: kill-switch layers L1 and L2 under the MicroVM driver (runs in the spike VM,
# gateway configured with compute_driver = "vm", lab up). With this driver every sandbox supervisor
# runs in the gateway service's cgroup, so L1 first moves one supervisor into its own cgroup.
# Expects: L1 cuts only sandbox ks-a, ks-b keeps working; L2 kills ks-a's VM within 5 s.
set -u
X="openshell sandbox exec --no-tty"
POL="$HOME/spike/policies/customer-a.yaml"
for n in ks-a ks-b; do
  openshell sandbox delete $n >/dev/null 2>&1
  openshell sandbox create --name $n --from localhost/spike-tools:1 --policy "$POL" --detach --no-tty >/dev/null 2>&1
done
sleep 3
code() { $X -n "$1" -- sh -c "curl -s -m4 -o /dev/null -w %{http_code} http://198.51.100.20:8080/$2"; }
ID=$(openshell sandbox get ks-a | awk '/Id:/{print $2}')
SUP=$(for p in $(pgrep -x openshell-super); do tr '\0' '\n' < /proc/$p/environ | grep -q "OPENSHELL_SANDBOX_ID=$ID" && echo $p; done)
VMP=$(for p in $(pgrep -f internal-run-vm); do tr '\0' ' ' < /proc/$p/cmdline | grep -q "$ID" && echo $p; done | tr '\n' ' ')
shared=$(cut -d: -f3 /proc/$SUP/cgroup)
a0=$(code ks-a before); b0=$(code ks-b before)
CG=redline-ks-$ID
sudo mkdir -p /sys/fs/cgroup/$CG && echo $SUP | sudo tee /sys/fs/cgroup/$CG/cgroup.procs >/dev/null
T=$(date +%s%N)
printf 'table inet redline_ks {\n chain out {\n  type filter hook output priority -10; policy accept;\n  socket cgroupv2 level 1 "%s" counter drop\n }\n}\n' "$CG" | sudo nft -f -
l1_ms=$(( ($(date +%s%N) - T) / 1000000 ))
a1=$(code ks-a after-l1); b1=$(code ks-b after-l1)
sudo nft delete table inet redline_ks
T=$(date +%s%N)
kill -9 $SUP $VMP
for _ in $(seq 1 100); do ps -p "$(echo $SUP $VMP | tr ' ' ',')" >/dev/null 2>&1 || break; sleep 0.05; done
l2_ms=$(( ($(date +%s%N) - T) / 1000000 ))
alive=$(ps -p "$(echo $SUP $VMP | tr ' ' ',')" -o pid= | wc -l)
b2=$(code ks-b after-l2)
openshell sandbox delete ks-a ks-b >/dev/null 2>&1
sudo rmdir /sys/fs/cgroup/$CG 2>/dev/null
pass=false
[ "$a0" = 200 ] && [ "$b0" = 200 ] && [ "$a1" = 000 ] && [ "$b1" = 200 ] && [ "$alive" = 0 ] && [ "$b2" = 200 ] \
  && [ "$l2_ms" -le 5000 ] && pass=true
printf '{"shared_supervisor_cgroup": "%s", "before": {"ks_a": "%s", "ks_b": "%s"}, "after_l1": {"ks_a": "%s", "ks_b": "%s"}, "l1_apply_ms": %s, "l2_kill_ms": %s, "l2_processes_left": %s, "ks_b_after_l2": "%s", "passed": %s}\n' \
  "$shared" "$a0" "$b0" "$a1" "$b1" "$l1_ms" "$l2_ms" "$alive" "$b2" "$pass"
[ "$pass" = true ]
