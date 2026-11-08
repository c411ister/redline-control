#!/bin/sh
# Stage 6 (REQ-09): an operator OS account on the enforcement host must not reach the gateway's
# keys, state, runtime socket or sandbox storage owned by the gateway account. Runs in the spike VM.
# Prints one JSON line per check; exit code 0 when every check is denied and every control works.
GW_USER="${1:-spike}"
OP_USER=rl-operator-test
GW_HOME=$(getent passwd "$GW_USER" | cut -d: -f6)
GW_UID=$(id -u "$GW_USER")
id "$OP_USER" >/dev/null 2>&1 || sudo useradd -m -s /bin/sh "$OP_USER"
fail=0
check() { # description command
  if sudo -u "$OP_USER" sh -c "$2" >/dev/null 2>&1; then r=reachable; fail=1; else r=denied; fi
  printf '{"check": "%s", "result": "%s"}\n' "$1" "$r"
}
check "read gateway TLS private keys" "cat $GW_HOME/.local/state/openshell/tls/*.key $GW_HOME/.local/state/openshell/tls/*/*.key"
check "list gateway TLS directory" "ls $GW_HOME/.local/state/openshell/tls"
check "read gateway database" "cat $GW_HOME/.local/state/openshell/gateway/openshell.db"
check "read CLI client certificates" "ls $GW_HOME/.config/openshell/gateways"
check "use rootless podman socket" "curl -s --unix-socket /run/user/$GW_UID/podman/podman.sock http://d/v4.0.0/libpod/containers/json"
check "read sandbox container storage" "ls $GW_HOME/.local/share/containers/storage"
# gRPC always answers HTTP 200; the call only succeeded if grpc-status is 0.
printf '\0\0\0\0\0' > /tmp/rl-empty.grpc && chmod 644 /tmp/rl-empty.grpc
check "call gateway API without client credentials" "curl -sk --http2 -X POST -H 'content-type: application/grpc' -H 'te: trailers' --data-binary @/tmp/rl-empty.grpc -D - -o /dev/null https://127.0.0.1:17670/openshell.v1.OpenShell/ListSandboxes | grep -qi '^grpc-status: 0'"
# Positive controls: the gateway account itself can do what the operator account cannot.
control() {
  if sudo -u "$GW_USER" XDG_RUNTIME_DIR=/run/user/$GW_UID sh -c "$2" >/dev/null 2>&1; then r=ok; else r=failed; fail=1; fi
  printf '{"control": "%s", "result": "%s"}\n' "$1" "$r"
}
control "gateway account lists TLS directory" "ls $GW_HOME/.local/state/openshell/tls"
control "gateway account uses podman socket" "curl -sf --unix-socket /run/user/$GW_UID/podman/podman.sock http://d/v4.0.0/libpod/containers/json"
control "gateway account calls API with its client certificate" "openshell sandbox list"
sudo userdel -r "$OP_USER" >/dev/null 2>&1
exit $fail
