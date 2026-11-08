#!/bin/sh
# Stops the spike VM. Pass --purge to also delete the VM disk (base image is kept).
DIR="${REDLINE_LAB_DIR:-$HOME/.cache/redline-lab}"
podman rm -f spike-vm >/dev/null 2>&1 || true
[ "${1:-}" = "--purge" ] && rm -f "$DIR/disk.qcow2" "$DIR/seed.iso" "$DIR/user-data" "$DIR/meta-data" "$DIR/console.log"
echo "spike VM stopped"
