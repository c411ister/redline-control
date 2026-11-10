#!/bin/sh
# Runs a command in the spike VM (or opens a shell with no arguments).
DIR="${REDLINE_LAB_DIR:-$HOME/.cache/redline-lab}"
export LC_ALL=C.UTF-8 LANG=C.UTF-8
exec ssh -q -i "$DIR/id_ed25519" -p "${SPIKE_VM_SSH_PORT:-2222}" \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 \
  -o BatchMode=yes spike@127.0.0.1 "$@"
