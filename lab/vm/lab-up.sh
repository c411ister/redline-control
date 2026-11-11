#!/bin/sh
# Runs INSIDE the spike VM as root. Creates rootful podman networks whose bridges
# are routable from the VM host namespace, where the OpenShell supervisor/proxy runs.
#   lab-in  198.51.100.0/24   target-in .20, target-shared .30, dns .53   (in scope)
#   lab-out 203.0.113.0/24    target-out .50                              (out of scope)
#   lab-v6  2001:db8:1::/64   target-out6 ::50                            (out of scope, IPv6)
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
# python:3.12-alpine pinned by digest (REQ-17)
IMG=docker.io/library/python@sha256:a61cbd76a882645de7f91423329fe43a67eed60d7da24f9e5331414bb3618b20
CERTS="$HERE/certs"

if [ ! -f "$CERTS/server.crt" ]; then
  mkdir -p "$CERTS" && cd "$CERTS"
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Redline Lab CA" \
    -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=lab-target" -keyout server.key -out server.csr 2>/dev/null
  printf 'subjectAltName=DNS:in.lab.test,DNS:out.lab.test,DNS:shared.lab.test,DNS:mixed.lab.test,IP:198.51.100.20,IP:198.51.100.30,IP:203.0.113.50\n' > san.ext
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 \
    -extfile san.ext -out server.crt 2>/dev/null
  chmod 644 server.key
  cd "$HERE"
fi

net() { # name create-args...
  n=$1; shift
  podman network exists "$n" || podman network create "$@" "$n" >/dev/null
}
net lab-in --subnet 198.51.100.0/24
net lab-out --subnet 203.0.113.0/24
net lab-v6 --ipv6 --subnet 2001:db8:1::/64 --subnet 192.0.2.0/24

run() { # name role net ip
  if podman container exists "$1"; then podman start "$1" >/dev/null; return 0; fi
  podman run -d --name "$1" --label lab=redline --stop-timeout 1 --network "$3:ip=$4" \
    -e TARGET_NAME="$1" -e TARGET_ROLE="$2" \
    -v "$HERE/target.py:/target.py:ro" -v "$CERTS:/certs:ro" -v "$HERE/vm/www:/www:ro" "$IMG" \
    python -u /target.py >/dev/null
}
run target-in     target lab-in  198.51.100.20
run target-shared target lab-in  198.51.100.30
run lab-dns       dns    lab-in  198.51.100.53
run target-out    target lab-out 203.0.113.50
run target-out6   target lab-v6  2001:db8:1::50

# Route *.lab.test to the lab DNS server through the lab-in bridge.
IF=$(podman network inspect lab-in --format '{{.NetworkInterface}}')
resolvectl dns "$IF" 198.51.100.53
resolvectl domain "$IF" '~lab.test'
echo "lab ready"
