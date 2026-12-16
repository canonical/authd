#!/usr/bin/env bash

vm_ssh_identity() {
    if [[ -v SSH_IDENTITY_FILE ]]; then
        printf '%s' "$SSH_IDENTITY_FILE"
        return
    fi

    local config_file="$1/config.env" common_dir
    if [[ ! -f "$config_file" ]] &&
        common_dir=$(git -C "$1" rev-parse --path-format=absolute --git-common-dir 2>/dev/null); then
        config_file="$(dirname "$common_dir")/e2e-tests/vm/config.env"
    fi

    [[ -f "$config_file" ]] || return 0
    (
        # shellcheck disable=SC1090
        source "$config_file" >/dev/null
        printf '%s' "${SSH_IDENTITY_FILE:-}"
    )
}
