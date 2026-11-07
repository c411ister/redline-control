#!/bin/sh
# Lab health check. Exit code 0 = ready.
fail=0
ok()  { printf 'OK    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fail=1; }

grep -qw landlock /sys/kernel/security/lsm && ok "landlock enabled" || bad "landlock missing"
systemctl --user is-active -q openshell-gateway && ok "openshell-gateway active" || bad "gateway not running"
openshell --version 2>/dev/null | grep -q "0.1.7" && ok "openshell 0.1.7" || bad "openshell version is not 0.1.7"
openshell status 2>/dev/null | grep -q Connected && ok "openshell connected" || bad "openshell not connected"
for n in lab-in lab-out lab-a lab-b lab-v6; do
  podman network exists "$n" && ok "network $n" || bad "network $n missing"
done
for t in lab-target-in:198.51.100.20 lab-target-out:203.0.113.50; do
  name=${t%%:*}; ip=${t##*:}
  got=$(podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name" 2>/dev/null)
  [ "$got" = "$ip" ] && ok "$name @ $ip" || bad "$name expected $ip, got '$got'"
done
# Targets must be reachable from their own networks.
for t in lab-in:198.51.100.20 lab-out:203.0.113.50; do
  net=${t%%:*}; ip=${t##*:}
  podman run --rm --network "$net" "${LAB_IMAGE:-docker.io/library/python:3.12-alpine}" \
    python -c "import urllib.request,sys; urllib.request.urlopen('http://$ip:8080',timeout=5)" 2>/dev/null \
    && ok "http $ip:8080 reachable" || bad "http $ip:8080 unreachable"
done
exit $fail
