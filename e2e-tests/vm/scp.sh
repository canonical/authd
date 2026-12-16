#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
# shellcheck source=lib/libprovision.sh
source "$SCRIPT_DIR/lib/libprovision.sh"

if [ -z "${VM_NAME:-}" ] && [ -z "${RELEASE:-}" ]; then
    echo >&2 "Error: Missing VM_NAME or RELEASE"
    exit 1
fi

if [ "$#" -ne 2 ]; then
    echo >&2 "Usage: $0 <local_path> <remote_path>"
    exit 1
fi

VM_NAME=${VM_NAME:-"e2e-runner-${RELEASE}"}
export VM_NAME RELEASE

# shellcheck source=lib/ssh-config.sh
source "$SCRIPT_DIR/lib/ssh-config.sh"
identity=$(vm_ssh_identity "$SCRIPT_DIR")
identity_args=()
if [[ -n "$identity" ]]; then
  identity_args=(-o IdentitiesOnly=yes -i "$identity")
fi

CID=$(virsh dumpxml "${VM_NAME}" | \
      xmllint --xpath 'string(//vsock/cid/@address)' -)

exec scp \
  "${identity_args[@]}" \
  -o ProxyCommand="socat - VSOCK-CONNECT:${CID}:22" \
  -o UserKnownHostsFile=/dev/null \
  -o StrictHostKeyChecking=no \
  -o LogLevel=ERROR \
  "$1" "root@localhost:$2"
