#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
LIB_DIR="${SCRIPT_DIR}/lib"
SSH="${SCRIPT_DIR}/ssh.sh"
LIBVIRT_XML_TEMPLATE="${SCRIPT_DIR}/e2e-runner-template.xml"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/authd-e2e-tests"
DATA_DIR_ARG=

usage(){
    cat << EOF
Usage: $0 [--config-file <file>] [--release <release>] [--data-dir <directory>] [--force]

Options:
   --config-file <file>  Path to the configuration file (default: config.env)
   --release <release>   Ubuntu release to provision (e.g. noble, resolute); overrides config file
   --data-dir <directory>
                         Base directory for VM artifacts (or AUTHD_E2E_DATA_DIR)
   --force               Force provisioning: remove existing VM and artifacts and create a fresh VM
   --no-snapshot         Do not create a snapshot after initial setup
  -h, --help             Show this help message and exit

Provisions the VM for end-to-end tests
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --config-file)
            CONFIG_FILE="$2"
            shift 2
            ;;
        --release)
            RELEASE_ARG="$2"
            shift 2
            ;;
        --data-dir)
            DATA_DIR_ARG="$2"
            shift 2
            ;;
        --force)
            FORCE=true
            shift
            ;;
        --no-snapshot)
            NO_SNAPSHOT=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo >&2 "Unknown option: $1"
            exit 1
            ;;
        *)
            echo >&2 "Unexpected positional argument: $1"
            exit 1
    esac
done

# Validate config file if provided
if [ -n "${CONFIG_FILE:-}" ] && [ ! -f "${CONFIG_FILE}" ]; then
    echo "Configuration file '${CONFIG_FILE}' not found." >&2
    exit 1
fi

# Set default config file if not provided
if [ -z "${CONFIG_FILE:-}" ]; then
    CONFIG_FILE="${SCRIPT_DIR}/config.env"
    # A linked worktree does not have its own copy of the gitignored config.
    # Reuse the config from the main worktree when it is available.
    if [[ ! -f "${CONFIG_FILE}" ]]; then
        _git_common_dir=
        if command -v git >/dev/null 2>&1; then
            _git_common_dir="$(git -C "${SCRIPT_DIR}" rev-parse --git-common-dir 2>/dev/null || true)"
        fi
        if [[ "${_git_common_dir}" == /* ]]; then
            _linked_config="$(dirname "${_git_common_dir}")/e2e-tests/vm/config.env"
            if [[ -f "${_linked_config}" ]]; then
                CONFIG_FILE="${_linked_config}"
            fi
        fi
        unset _git_common_dir _linked_config
    fi
fi

# Load the configuration file (if it exists)
if [ -f "${CONFIG_FILE}" ]; then
    set -a
    # shellcheck source=config.env disable=SC1091
    source "${CONFIG_FILE}"
    set +a
fi

# shellcheck source=lib/libprovision.sh
source "${LIB_DIR}/libprovision.sh"

# CLI --release overrides the config file value
RELEASE="${RELEASE_ARG:-${RELEASE:-}}"

VM_NAME_BASE="${VM_NAME_BASE:-e2e-runner}"

assert_env_vars RELEASE

DATA_DIR="${DATA_DIR_ARG:-${AUTHD_E2E_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/authd-e2e-tests}}"
if [[ -n "${DATA_DIR_ARG}" || -n "${AUTHD_E2E_DATA_DIR:-}" ]]; then
    ARTIFACTS_DIR="${DATA_DIR}/${RELEASE}"
fi
ARTIFACTS_DIR="${ARTIFACTS_DIR:-${DATA_DIR}/${RELEASE}}"
export VM_NAME="${VM_NAME:-${VM_NAME_BASE}-${RELEASE}}"
export VM_NAME_BASE RELEASE

if [[ -n "${AUTHD_E2E_HOOKS_DIR:-}" ]]; then
    AUTHD_E2E_DATA_DIR="${DATA_DIR}" ARTIFACTS_DIR="${ARTIFACTS_DIR}" \
        AUTHD_E2E_NO_SNAPSHOT="${NO_SNAPSHOT:-false}" \
        "${AUTHD_E2E_HOOKS_DIR}/prepare-vm" "${VM_NAME}" "${RELEASE}" "${FORCE:-false}"
    if [[ ! -f "${ARTIFACTS_DIR}/${VM_NAME}.qcow2" ||
          ! -f "${ARTIFACTS_DIR}/${VM_NAME_BASE}.xml" ]]; then
        echo "E2E backend did not create the VM disk and definition in ${ARTIFACTS_DIR}" >&2
        exit 1
    fi
    virsh dominfo "${VM_NAME}" >/dev/null
    if [[ -z "${NO_SNAPSHOT:-}" ]]; then
        if ! has_snapshot initial-setup; then
            echo "E2E backend did not provide the initial-setup snapshot for ${VM_NAME}" >&2
            exit 1
        fi
    fi
    exit 0
fi

if [ -z "${CI:-}" ]; then
    assert_env_vars SSH_PUBLIC_KEY_FILE

    if [ ! -f "${SSH_PUBLIC_KEY_FILE}" ]; then
        echo "SSH public key file not found: ${SSH_PUBLIC_KEY_FILE}"
        exit 1
    fi

    if [[ "${SSH_PUBLIC_KEY_FILE}" != *.pub ]]; then
        echo "SSH public key file must have a .pub extension"
        exit 1
    fi
fi

# Resolve the actual release name if "devel" is specified
# shellcheck disable=SC2153 # RELEASE is not misspelled
RELEASE_NAME=$(resolve_devel_release "${RELEASE}")

# Cache sudo password early unless we're run by an agent harness
if [[ -z "${AGENTS:-}" && -z "${COPILOT_CLI:-}" && -z "${CLAUDECODE:-}" ]]; then
    sudo -v
fi

# Installing all the packages can take some time, so we set the timeout to 15 minutes
CLOUT_INIT_TIMEOUT=900

CLOUD_INIT_TEMPLATE="${SCRIPT_DIR}/cloud-init-template-${RELEASE_NAME}.yaml"

function cloud_init_finished() {
    local image=$1
    sudo guestfish --ro -a "${image}" -i stat /var/lib/cloud/instance/boot-finished &>/dev/null
}

function cloud_init_successful() {
    local image=$1
    if ! sudo guestfish --ro -a "${image}" -i cat /var/lib/cloud/data/result.json | grep '"errors": \[\]' >/dev/null; then
        # Print the result.json to show the errors
        sudo guestfish --ro -a "${image}" -i cat /var/lib/cloud/data/result.json
        return 1
    fi
}

# Print executed commands to ease debugging
set -x

# Download the image
IMAGE_URL="https://cloud-images.ubuntu.com/${RELEASE_NAME}/current/${RELEASE_NAME}-server-cloudimg-amd64.img"
SOURCE_IMAGE="${CACHE_DIR}/$(basename "${IMAGE_URL}")"
if [ ! -f "${SOURCE_IMAGE}" ]; then
    mkdir -p "${CACHE_DIR}"
    wget ${CI:+--progress=dot:giga} -O "${SOURCE_IMAGE}" "${IMAGE_URL}"
else
    echo "Source image already exists: ${SOURCE_IMAGE}"
fi

if [ "${FORCE:-}" = true ]; then
    echo "Force provisioning enabled. Removing existing VM and artifacts."

    # Destroy and undefine the VM if it exists
    if virsh dominfo "${VM_NAME}" &> /dev/null; then
        if virsh domstate "${VM_NAME}" | grep '^running' >/dev/null; then
            virsh destroy "${VM_NAME}"
        fi
        virsh undefine "${VM_NAME}" --snapshots-metadata
    fi

    # Remove artifacts of this VM
    rm -rf "${ARTIFACTS_DIR}"
fi

# Copy and resize the image
IMAGE="${ARTIFACTS_DIR}/${VM_NAME}.qcow2"
if [ ! -f "${IMAGE}" ]; then
    mkdir -p "${ARTIFACTS_DIR}"
    cp "${SOURCE_IMAGE}" "${IMAGE}"

    qemu-img resize "${IMAGE}" 10G
else
    echo "Image already exists: ${IMAGE}"
fi

# Create a cloud-init ISO
CLOUD_INIT_ISO="${ARTIFACTS_DIR}/seed.iso"
if [ ! -f "${CLOUD_INIT_ISO}" ]; then
    CLOUD_INIT_DIR="$(mktemp -d)"
    trap 'rm -rf ${CLOUD_INIT_DIR}' EXIT

    systemd_ver=$(systemctl --version | awk 'NR==1 {print $2}')
    if dpkg --compare-versions "$systemd_ver" "ge" "256" && [ -z "${FORCE_JOURNAL_TCP:-}" ]; then
        SOCAT_ADDRESS="VSOCK-CONNECT:2:55000"
    else
        SOCAT_ADDRESS="TCP-LISTEN:55000,bind=0.0.0.0,reuseaddr"
    fi

    # In CI environments, we want to allow the root user to log in without a
    # password to avoid having to create a secret SSH key which must be shared
    # between the job that provisions the VM and the jobs that run the tests.
    if [ -n "${CI:-}" ]; then
        CI_ROOT_SSHD_CONFIG="$(cat <<-EOF
			Match User root
		        PasswordAuthentication yes
		        PermitEmptyPasswords yes
		        PermitRootLogin yes
		EOF
        )"
        CI_ROOT_PASSWD_CMD="- passwd -d root"
        SSH_PUBLIC_KEY=""
    else
        CI_ROOT_SSHD_CONFIG=""
        CI_ROOT_PASSWD_CMD=""
        SSH_PUBLIC_KEY=$(cat "${SSH_PUBLIC_KEY_FILE}")
    fi

    # Limit substitutions to the template placeholders. Unrestricted envsubst
    # would also replace literal $ sequences such as the needrestart $nrconf.
    # shellcheck disable=SC2016 # envsubst needs literal placeholders.
    cloud_init_vars='${SSH_PUBLIC_KEY} ${SOCAT_ADDRESS} ${CI_ROOT_SSHD_CONFIG} ${CI_ROOT_PASSWD_CMD}'
    SSH_PUBLIC_KEY="${SSH_PUBLIC_KEY}" \
      SOCAT_ADDRESS="${SOCAT_ADDRESS}" \
      CI_ROOT_SSHD_CONFIG="${CI_ROOT_SSHD_CONFIG}" \
      CI_ROOT_PASSWD_CMD="${CI_ROOT_PASSWD_CMD}" \
      envsubst "${cloud_init_vars}" < "${CLOUD_INIT_TEMPLATE}" > "${CLOUD_INIT_DIR}/cloud-config.yaml"

    # MIME script parts run in filename order after cloud-init installs packages.
    cloud_init_scripts_dir="${SCRIPT_DIR}/cloud-init-scripts"
    if ! compgen -G "${cloud_init_scripts_dir}/*" >/dev/null; then
        echo "No cloud-init scripts found in ${cloud_init_scripts_dir}." >&2
        exit 1
    fi
    cloud_init_script_parts=()
    for script in "${cloud_init_scripts_dir}/"*; do
        if [[ ! -f "${script}" ]]; then
            echo "Cloud-init script path is not a file: ${script}" >&2
            exit 1
        fi
        cloud_init_script_parts+=("${script}:text/x-shellscript")
    done

    write-mime-multipart \
      --output "${CLOUD_INIT_DIR}/user-data" \
      "${CLOUD_INIT_DIR}/cloud-config.yaml:text/cloud-config" \
      "${cloud_init_script_parts[@]}"

    cloud-localds "${CLOUD_INIT_ISO}" "${CLOUD_INIT_DIR}/user-data"
else
    echo "Cloud-init ISO already exists: ${CLOUD_INIT_ISO}"
fi

# Create the libvirt XML
LIBVIRT_XML="${ARTIFACTS_DIR}/${VM_NAME_BASE}.xml"
if [ ! -f "${LIBVIRT_XML}" ]; then
    IMAGE_FILE=${IMAGE} \
    VM_NAME=${VM_NAME} \
      envsubst < "${LIBVIRT_XML_TEMPLATE}" > "${LIBVIRT_XML}"
else
    echo "Libvirt XML file already exists: ${LIBVIRT_XML}"
fi

# Define the VM
if ! virsh dominfo "${VM_NAME}" &> /dev/null; then
    virsh define "${LIBVIRT_XML}"
else
    echo "VM already defined: ${VM_NAME}"
fi

# Attach the cloud-init ISO
if ! virsh domblklist "${VM_NAME}" | grep "seed.iso" >/dev/null; then
    virsh attach-disk "${VM_NAME}" "${CLOUD_INIT_ISO}" vdb --targetbus virtio --type disk --mode readonly --config
else
    echo "Cloud-init ISO already attached to VM: ${VM_NAME}"
fi

# Ensure the VM is shut off before proceeding
if virsh domstate "${VM_NAME}" | grep '^running' >/dev/null; then
    virsh destroy "${VM_NAME}"
fi

# Start the VM and wait for it to finish the initial setup
if ! cloud_init_finished "${IMAGE}"; then
    # Start the VM to let cloud-init do its work
    virsh start "${VM_NAME}"

    # Print the console output and wait until cloud-init has finished and the VM has shut down
    echo "Waiting for VM to finish cloud-init setup..."
    script -q -e -f /dev/null -c "virsh console $VM_NAME" &
    VM_CONSOLE_PID=$!

    timeout "${CLOUT_INIT_TIMEOUT}" retry --delay 1 -- \
      sh -c "virsh domstate \"${VM_NAME}\" | grep -q '^shut off'"

    kill "${VM_CONSOLE_PID}" || true

    # Check if the cloud-init finished successfully
    if ! cloud_init_successful "${IMAGE}"; then
        echo "cloud-init did not finish successfully." >&2
        exit 1
    fi

    # Detach the cloud-init ISO
    virsh detach-disk "${VM_NAME}" vdb --config

    # Disable cloud-init now that its first run is done. The VM is booted
    # again for the snapshot below. Without this, cloud-init would run its
    # power_state: poweroff directive from the cached config on that boot
    # and on every later one.
    sudo guestfish -a "${IMAGE}" -i touch /etc/cloud/cloud-init.disabled

    if [ -z "${NO_SNAPSHOT:-}" ]; then
        boot_system
        # Create a snapshot of the initial setup
        force_create_snapshot "initial-setup"
    fi
else
    echo "Cloud-init has already finished."
    restore_snapshot_and_sync_time "initial-setup"
fi
