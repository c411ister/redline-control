#!/bin/sh
# Provisions the spike VM from the host (run after lab/vm/up.sh). Idempotent.
# Installs OpenShell 0.1.7 (pinned sha256), podman and tooling, starts the gateway,
# builds the lab and the sandbox test image, and creates the dummy credential providers.
# REDLINE_DRIVER=vm selects the MicroVM compute driver (ADR 0003); default is podman (spike runner).
set -eu
DRIVER="${REDLINE_DRIVER:-podman}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SSH="$HERE/ssh.sh"
DEB=openshell_0.1.7-1_amd64.deb
SHA=c0bbac200db9a4cf691b0bc6dd23e1cf03c0e8156dd71f368ae6bf8e48405fe6

# The tracked repository goes to ~/cp; the lab and spike files are also placed where earlier stages use them.
git -C "$ROOT" ls-files -z | tar -C "$ROOT" --null -T - -cf - | "$SSH" 'rm -rf ~/cp.new && mkdir -p ~/cp.new && tar -C ~/cp.new -xf - && mkdir -p ~/cp && cp -r ~/cp.new/. ~/cp/ && rm -rf ~/cp.new && mkdir -p ~/lab ~/spike && cp -r ~/cp/lab/vm ~/lab/ && cp -r ~/cp/spike/. ~/spike/ && cp ~/lab/vm/target.py ~/lab/vm/lab-up.sh ~/lab/vm/lab-down.sh ~/lab/ && cp -r ~/lab/vm/sandbox-image ~/lab/'

"$SSH" "set -e
if ! command -v openshell >/dev/null; then
  curl -fsSL -o /tmp/$DEB https://github.com/NVIDIA/OpenShell/releases/download/v0.1.7/$DEB
  echo '$SHA  /tmp/$DEB' | sha256sum -c -
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman nftables curl dnsutils nmap \
    netcat-openbsd python3 jq iproute2 conntrack /tmp/$DEB >/dev/null
fi
sudo loginctl enable-linger \$USER
mkdir -p ~/.config/openshell
if [ $DRIVER = vm ]; then
  sudo usermod -aG kvm \$USER
  printf '[openshell]\\nversion = 2\\n\\n[openshell.gateway]\\ncompute_driver = \"vm\"\\n\\n[openshell.drivers.vm]\\nvcpus = 1\\nmem_mib = 1024\\noverlay_disk_mib = 2048\\n' > ~/.config/openshell/gateway.toml
else
  rm -f ~/.config/openshell/gateway.toml
fi
systemctl --user enable --now podman.socket openshell-gateway
systemctl --user restart openshell-gateway
for i in \$(seq 1 30); do openshell status 2>/dev/null | grep -q Connected && break
  openshell gateway add https://127.0.0.1:17670 --local --name openshell >/dev/null 2>&1 || true; sleep 1; done
sudo ~/lab/lab-up.sh
# Kill-switch helper (REQ-02): root-owned, the gateway account may run exactly this file through sudo.
sed '1s|.*|#!/usr/bin/python3|' ~/cp/redline/killhelper.py | sudo install -o root -g root -m 755 /dev/stdin /usr/local/sbin/redline-killhelper
echo \"\$USER ALL=(root) NOPASSWD: /usr/local/sbin/redline-killhelper\" | sudo install -o root -g root -m 440 /dev/stdin /etc/sudoers.d/redline-killhelper
sudo visudo -cq
sudo install -o \$USER -m 644 ~/lab/certs/ca.crt ~/lab/sandbox-image/lab-ca.crt
podman image exists localhost/spike-tools:1 || podman build -q -t localhost/spike-tools:1 ~/lab/sandbox-image
for c in a b; do
  openshell profile import -f ~/spike/profiles/lab-api-\$c.yaml --global >/dev/null 2>&1 || true
done
C=\$(printf 'REAL-SECRET-A-7f3e9c'); openshell provider get prov-a >/dev/null 2>&1 || \
  openshell provider create --name prov-a --type lab-api-a --credential LAB_API_TOKEN_A=\$C
C=\$(printf 'REAL-SECRET-B-91d2aa'); openshell provider get prov-b >/dev/null 2>&1 || \
  openshell provider create --name prov-b --type lab-api-b --credential LAB_API_TOKEN_B=\$C
openshell status | grep Status"
echo "spike VM provisioned; run: lab/vm/ssh.sh 'cd ~/spike && python3 run.py'"
