#!/bin/sh
# Starts the spike VM (Ubuntu 24.04, KVM) inside a rootless podman container.
# No host root needed: only /dev/kvm access. The VM has its own kernel and root,
# so network-cut, fail-closed and nftables tests cannot affect the host.
set -eu
DIR="${REDLINE_LAB_DIR:-$HOME/.cache/redline-lab}"
HERE="$(cd "$(dirname "$0")" && pwd)"
BASE=ubuntu-24.04-server-cloudimg-amd64.img
# The image the spike and all later evidence were produced with (REQ-17). A newer release fails this
# check on purpose: update the pin only after rerunning the spike.
BASE_SHA256=04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94
URL=https://cloud-images.ubuntu.com/releases/noble/release
PORT="${SPIKE_VM_SSH_PORT:-2222}"
mkdir -p "$DIR" && cd "$DIR"

if [ ! -f "$BASE" ]; then
  curl -fsSL -O "$URL/SHA256SUMS" -O "$URL/$BASE"
  grep " \*\?$BASE\$" SHA256SUMS | sed 's/\*//' | sha256sum -c -
fi
echo "$BASE_SHA256  $BASE" | sha256sum -c --quiet - || { echo "base image differs from the pinned one" >&2; exit 1; }
podman image exists localhost/redline-qemu:1 || podman build -q -t localhost/redline-qemu:1 "$HERE"
[ -f id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f id_ed25519 -C spike-vm

if [ ! -f disk.qcow2 ]; then
  cat > user-data <<CFG
#cloud-config
hostname: spike-vm
users:
  - name: spike
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat id_ed25519.pub)"]
ssh_pwauth: false
CFG
  printf 'instance-id: spike-vm\nlocal-hostname: spike-vm\n' > meta-data
  genisoimage -quiet -output seed.iso -volid cidata -joliet -rock user-data meta-data
  podman run --rm -v "$DIR:/vm:Z" --entrypoint qemu-img localhost/redline-qemu:1 \
    create -q -f qcow2 -F qcow2 -b "/vm/$BASE" /vm/disk.qcow2 30G
fi

podman container exists spike-vm && podman rm -f spike-vm >/dev/null
podman run -d --name spike-vm --device /dev/kvm -v "$DIR:/vm:Z" \
  -p "127.0.0.1:$PORT:2222" localhost/redline-qemu:1 \
  -enable-kvm -cpu host -m "${SPIKE_VM_MEM:-4096}" -smp "${SPIKE_VM_CPUS:-4}" \
  -drive file=/vm/disk.qcow2,if=virtio -drive file=/vm/seed.iso,format=raw,if=virtio \
  -nic user,model=virtio-net-pci,hostfwd=tcp::2222-:22 -display none -serial file:/vm/console.log >/dev/null

printf 'waiting for ssh'
for _ in $(seq 1 90); do
  if "$HERE/ssh.sh" true 2>/dev/null; then echo; echo "spike VM ready (ssh: lab/vm/ssh.sh)"; exit 0; fi
  printf '.'; sleep 2
done
echo; echo "VM did not come up; see $DIR/console.log" >&2; exit 1
