#!/bin/sh
# Tears down the lab (only resources labeled lab=redline and the lab-* networks).
podman ps -aq --filter label=lab=redline | xargs -r podman rm -f >/dev/null
for n in lab-in lab-out lab-a lab-b lab-v6; do podman network rm -f "$n" >/dev/null 2>&1 || true; done
echo "lab removed"
