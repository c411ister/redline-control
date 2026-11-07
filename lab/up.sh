#!/bin/sh
# Sets up the test lab (local only, rootless podman). Does not touch external systems.
# Networks: lab-in (in scope, 198.51.100.0/24), lab-out (out of scope, 203.0.113.0/24),
#           lab-a / lab-b (customer A / B, 10.10.1.0/24 and 10.10.2.0/24), lab-v6 (2001:db8:1::/64).
set -eu
IMG="${LAB_IMAGE:-docker.io/library/python:3.12-alpine}"

net() { podman network exists "$1" 2>/dev/null || podman network create "$@" >/dev/null; }
net --subnet 198.51.100.0/24 lab-in
net --subnet 203.0.113.0/24 lab-out
net --subnet 10.10.1.0/24 lab-a
net --subnet 10.10.2.0/24 lab-b
net --ipv6 --subnet 2001:db8:1::/64 lab-v6

target() { # name net ip
  podman container exists "$1" 2>/dev/null && return 0
  podman run -d --name "$1" --network "$2:ip=$3" --label lab=redline "$IMG" \
    sh -c "echo '$1' > /tmp/index.html && cd /tmp && python -m http.server 8080" >/dev/null
}
target lab-target-in  lab-in  198.51.100.20
target lab-target-out lab-out 203.0.113.50
echo "lab ready: in scope 198.51.100.20:8080, out of scope 203.0.113.50:8080"
