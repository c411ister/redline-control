#!/bin/sh
# Runs INSIDE the spike VM as root. Removes lab targets and networks.
podman ps -aq --filter label=lab=redline | xargs -r podman rm -f >/dev/null
for n in lab-in lab-out lab-v6; do podman network rm -f "$n" >/dev/null 2>&1 || true; done
echo "lab removed"
