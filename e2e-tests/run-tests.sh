#!/usr/bin/env bash

set -euo pipefail
set -x

usage() {
    cat << EOF
Usage: $0 [options] [test.robot...]

Runs YARF end-to-end tests against a libvirt VM configured with the specified broker.
For each test the script reverts the VM to a broker-specific snapshot, links
test resources and launches the test via robot framework.

Required environment variables (or use the corresponding command-line options):
  E2E_USER           The username used for authd login in the tests
  E2E_PASSWORD       The password used for authd login in the tests
  TOTP_SECRET        The secret used to generate OTP codes for the E2E_USER's MFA
  BROKER             The broker to test (e.g., authd-msentraid)

Prerequisites:
  - A libvirt domain as set up by the vm/provision.sh script, with the snapshots:
      \${BROKER}-installed
      \${BROKER}-stable-installed

  - YARF must be installed via the setup_yarf.sh script

Optional environment variables:
  AUTHD_E2E_TEST_RUNS_DIR
                      Directory for test run artifacts (default: \${XDG_RUNTIME_DIR:-/tmp}/authd-e2e-test-runs)
    E2E_UNIX_IDS_USER, E2E_UNIX_IDS_PASSWORD, E2E_UNIX_IDS_TOTP_SECRET
                                            Dedicated credentials for entra_unix_uid_gid_provisioning.robot
    E2E_UNIX_IDS_NO_GID_USER, E2E_UNIX_IDS_NO_GID_PASSWORD, E2E_UNIX_IDS_NO_GID_TOTP_SECRET
                                            Account for the missing-GID test in entra_unix_uid_gid_provisioning.robot
  AUTHD_DEB           Host path to the authd package for migration tests
  APT_SOURCE          Comma-separated PPA/archive source list; defaults to the
                      matching -proposed suite and authd-edge
  AUTHD_APT_SOURCE    Comma-separated PPA/archive source list for authd
  AUTHD_APT_SOURCE_BASE
                      Explicit stable authd baseline source
  BROKER_SNAP         Host path to the broker snap for migration tests
  E2E_TEST_SNAPSHOT   Existing snapshot to use when starting the VM and before
                      each test; must include memory state if the VM is stopped

Options:
  -u, --user <name>            Username for the tests (can also be set via E2E_USER environment variable)
  -p, --password <password>    Password for the tests (can also be set via E2E_PASSWORD environment variable)
  -s, --totp-secret <secret>   Secret to generate OTP codes for the user's MFA (can also be set via TOTP_SECRET environment variable)
  -b, --broker <broker>        Broker to test (can also be set via BROKER environment variable)
  -r, --release <release>      Ubuntu release to test (e.g., 'resolute', can also be set via RELEASE environment variable)
  -o, --output-dir DIR         Directory to store test outputs (default: temporary directory)
      --test-runs-dir DIR      Directory for test run artifacts (overrides AUTHD_E2E_TEST_RUNS_DIR)
  -t, --test <name>            Run only the named test case (can be repeated)
  -h, --help                   Show this help message and exit
      --rerunfailed            Re-run only the tests that failed in the previous run
EOF
}

ROOT_DIR=$(dirname "$(readlink -f "$0")")
TESTS_DIR="${ROOT_DIR}/tests"
LISTENER_DIR="${ROOT_DIR}/listener"
# shellcheck source=vm/lib/libprovision.sh
source "${ROOT_DIR}/vm/lib/libprovision.sh"

# Load broker-specific credentials from e2e-tests-<broker>.env before argument
# parsing, so that explicit CLI flags take priority over values from the file.
_scan_broker="${BROKER:-}"
_scan_args=("$@")
for ((i=0; i<${#_scan_args[@]}; i++)); do
    if [[ "${_scan_args[$i]}" == "--broker" || "${_scan_args[$i]}" == "-b" ]]; then
        _scan_broker="${_scan_args[$((i+1))]:-}"
        break
    fi
done
if [[ -n "${_scan_broker:-}" ]]; then
    _env_file="${ROOT_DIR}/e2e-tests-${_scan_broker#authd-}.env"
    if [[ ! -f "${_env_file}" ]]; then
        # Fall back to the main worktree when running from a linked worktree.
        # git rev-parse --git-common-dir returns an absolute path only for
        # linked worktrees; in the main worktree it returns a relative ".git".
        _git_common_dir=$(git -C "${ROOT_DIR}" rev-parse --git-common-dir 2>/dev/null || true)
        if [[ "${_git_common_dir}" == /* ]]; then
            _env_file="$(dirname "${_git_common_dir}")/e2e-tests/e2e-tests-${_scan_broker#authd-}.env"
        fi
    fi
    if [[ -f "${_env_file}" ]]; then
        set -a
        # shellcheck disable=SC1090
        source "${_env_file}"
        set +a
    fi
fi
unset _scan_broker _scan_args _env_file _git_common_dir

TEST_RUNS_DIR="${AUTHD_E2E_TEST_RUNS_DIR:-${XDG_RUNTIME_DIR:-/tmp}/authd-e2e-test-runs}"

# Parse command line arguments
TESTS_TO_RUN=()
TEST_CASES_TO_RUN=()
while [[ $# -gt 0 ]]; do
    key="$1"

    case $key in
        --user|-u)
            E2E_USER="$2"
            shift 2
            ;;
        --password|-p)
            E2E_PASSWORD="$2"
            shift 2
            ;;
        --broker|-b)
            BROKER="$2"
            shift 2
            ;;
        --release|-r)
            RELEASE="$2"
            shift 2
            ;;
        --totp-secret|-s)
            TOTP_SECRET="$2"
            shift 2
            ;;
        --rerunfailed)
            RERUNFAILED=1
            shift
            ;;
        --output-dir|-o)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --test-runs-dir)
            if [[ $# -lt 2 ]]; then
                echo >&2 "Error: $1 requires an argument"
                usage
                exit 1
            fi
            TEST_RUNS_DIR="$2"
            shift 2
            ;;
        --test|-t)
            if [[ $# -lt 2 ]]; then
                echo >&2 "Error: $1 requires an argument"
                usage
                exit 1
            fi
            TEST_CASES_TO_RUN+=("$2")
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            for t in "$@"; do
                TESTS_TO_RUN+=("${TESTS_DIR}/$(basename "${t}")")
            done
            shift "$#"
            break
            ;;
        -*)
            echo "Unknown option: $1"
            usage
            exit 1
            ;;
        *)
            TESTS_TO_RUN+=("${TESTS_DIR}/$(basename "${1}")")
            shift
            ;;
    esac
done

if [ -z "${E2E_USER:-}" ] || [ -z "${E2E_PASSWORD:-}" ] || [ -z "${BROKER:-}" ] || [ -z "${RELEASE:-}" ] || [ -z "${TOTP_SECRET:-}" ]; then
    echo >&2  "Error: E2E_USER, E2E_PASSWORD, BROKER, RELEASE, and TOTP_SECRET must be set either as environment variables or via command line arguments."
    usage
    exit 1
fi

VM_RELEASE=$(resolve_devel_release "${RELEASE}")

APT_SOURCES=()
if [[ -n "${APT_SOURCE:-}" ]]; then
    if ! normalize_apt_sources_into_array APT_SOURCES "${APT_SOURCE}"; then
        echo >&2 "Invalid APT source list '${APT_SOURCE}'."
        exit 1
    fi
else
    APT_SOURCES=("${VM_RELEASE}-proposed" "${AUTHD_DEFAULT_APT_SOURCE}")
fi
for source in "${APT_SOURCES[@]}"; do
    if ! validate_apt_source_for_release "${source}" "${VM_RELEASE}" system; then
        exit 1
    fi
done
APT_SOURCE="$(join_apt_sources "${APT_SOURCES[@]}")"

requested_authd_apt_sources="${AUTHD_APT_SOURCE:-}"
AUTHD_APT_SOURCES=()
if [[ -n "${requested_authd_apt_sources}" ]]; then
    if ! normalize_apt_sources_into_array AUTHD_APT_SOURCES "${requested_authd_apt_sources}"; then
        echo >&2 "Invalid authd APT source list '${requested_authd_apt_sources}'."
        exit 1
    fi
fi
for source in "${AUTHD_APT_SOURCES[@]}"; do
    if ! validate_apt_source_for_release "${source}" "${VM_RELEASE}" authd; then
        exit 1
    fi
done
AUTHD_APT_SOURCE="$(join_apt_sources "${AUTHD_APT_SOURCES[@]}")"
unset requested_authd_apt_sources

if ((${#AUTHD_APT_SOURCES[@]})) && [ -n "${AUTHD_DEB:-}" ]; then
    echo >&2 "AUTHD_APT_SOURCE cannot be used together with AUTHD_DEB."
    exit 1
fi

VM_NAME=${VM_NAME:-"e2e-runner-${RELEASE}"}
export VM_NAME RELEASE

if [ ${#TESTS_TO_RUN[@]} -eq 0 ]; then
    echo "Running all tests in ${TESTS_DIR}"
    TESTS_TO_RUN=("${TESTS_DIR}")
fi

PREVIOUS_TEST_RUN_DIR=$(readlink -f "${TEST_RUNS_DIR}/${BROKER}-latest" || true)
if [ -n "${RERUNFAILED:-}" ] && [ -z "${PREVIOUS_TEST_RUN_DIR}" ]; then
    echo >&2 "Error: No previous test run found to rerun failed tests from."
    exit 1
fi

systemd_ver=$(systemctl --version | awk 'NR==1 {print $2}')
if dpkg --compare-versions "$systemd_ver" "ge" "256" && [ -z "${FORCE_JOURNAL_TCP:-}" ]; then
    SYSTEMD_SUPPORTS_VSOCK=1
fi

ROBOT_ARGS=()
for test_case in "${TEST_CASES_TO_RUN[@]}"; do
    ROBOT_ARGS+=(--test "$test_case")
done
if [ -n "${RERUNFAILED:-}" ]; then
    echo "Rerunning failed tests from previous run in ${PREVIOUS_TEST_RUN_DIR}"
    ROBOT_ARGS+=(--rerunfailed "${PREVIOUS_TEST_RUN_DIR}/output.xml")
fi
if [[ "${BROKER}" != "authd-msentraid" ]]; then
    ROBOT_ARGS+=(--exclude requires:msentraid)
fi

# Launch the domain if it's not already running, so that we can get its VNC port
if ! virsh domstate "${VM_NAME}" | grep '^running' >/dev/null; then
    # For some reason, when using external snapshot and the host was rebooted,
    # `virsh start` fails with a permission denied error.
    # Reverting to a snapshot first fixes this (and since it's a live snapshot,
    # we don't need to start the VM afterwards).
    startup_snapshot="${E2E_TEST_SNAPSHOT:-${BROKER}-installed}"
    virsh snapshot-revert "${VM_NAME}" "${startup_snapshot}"
fi
VNC_PORT=$(virsh vncdisplay "${VM_NAME}" | cut -d':' -f2)

if [ -z "${OUTPUT_DIR:-}" ]; then
    # Create a temporary output directory
    mkdir -p "${TEST_RUNS_DIR}"
    OUTPUT_DIR=$(mktemp -d --tmpdir="${TEST_RUNS_DIR}" "${BROKER}-XXXXXX")
else
    mkdir -p "${OUTPUT_DIR}"
fi

# Create a symlink to the output directory for easier access and to keep the
# latest test results available for rerunning failed tests.
mkdir -p "${TEST_RUNS_DIR}"
ln -sf --no-target-directory "${OUTPUT_DIR}" "${TEST_RUNS_DIR}/${BROKER}-latest"

# Set up YARF if its revision or the combined dependency lock has changed.
# shellcheck source=yarf-env.sh
source "${ROOT_DIR}/yarf-env.sh"
YARF_DIR="${ROOT_DIR}/.yarf"
YARF_ENVIRONMENT_REVISION_FILE="${YARF_DIR}/.venv/.authd-yarf-revision"
# The marker lives inside the venv, so a missing marker also means no venv.
if [ ! -f "${YARF_ENVIRONMENT_REVISION_FILE}" ] ||
    ! grep -Fqx "$(yarf_environment_revision)" "${YARF_ENVIRONMENT_REVISION_FILE}"; then
    "${ROOT_DIR}/setup-yarf.sh"
fi

# Activate YARF environment
if [ ! -d "${YARF_DIR}" ]; then
    echo >&2  "YARF directory not found at ${YARF_DIR}. Please run setup_yarf.sh first."
    exit 1
fi
# shellcheck disable=SC1091 # Avoid info message about not following sourced file
source "${YARF_DIR}/.venv/bin/activate"

# Make YARF not log videos, we log them ourselves in the test case error message.
YARF_LOG_VIDEO=0

# Make YARF log the image where it found a text match, for debugging
YARF_LOG_LEVEL=DEBUG

env \
    E2E_USER="$E2E_USER" \
    E2E_PASSWORD="$E2E_PASSWORD" \
    E2E_UNIX_IDS_UID_ATTRIBUTE="${E2E_UNIX_IDS_UID_ATTRIBUTE:-}" \
    E2E_UNIX_IDS_GID_ATTRIBUTE="${E2E_UNIX_IDS_GID_ATTRIBUTE:-}" \
    E2E_UNIX_IDS_UID_SHORT_ATTRIBUTE="${E2E_UNIX_IDS_UID_SHORT_ATTRIBUTE:-Linux_UID}" \
    E2E_UNIX_IDS_GID_SHORT_ATTRIBUTE="${E2E_UNIX_IDS_GID_SHORT_ATTRIBUTE:-Linux_GID}" \
    E2E_UNIX_IDS_EXPECTED_UID="${E2E_UNIX_IDS_EXPECTED_UID:-}" \
    E2E_UNIX_IDS_EXPECTED_GID="${E2E_UNIX_IDS_EXPECTED_GID:-}" \
    E2E_UNIX_IDS_EXPECTED_UGID="${E2E_UNIX_IDS_EXPECTED_UGID:-}" \
    E2E_UNIX_IDS_GROUP="${E2E_UNIX_IDS_GROUP:-}" \
    E2E_UNIX_IDS_GENERIC_GROUP="${E2E_UNIX_IDS_GENERIC_GROUP:-}" \
    E2E_UNIX_IDS_NO_GID_EXPECTED_UID="${E2E_UNIX_IDS_NO_GID_EXPECTED_UID:-}" \
    E2E_UNIX_IDS_USER="${E2E_UNIX_IDS_USER:-}" \
    E2E_UNIX_IDS_PASSWORD="${E2E_UNIX_IDS_PASSWORD:-}" \
    E2E_UNIX_IDS_TOTP_SECRET="${E2E_UNIX_IDS_TOTP_SECRET:-}" \
    E2E_UNIX_IDS_NO_GID_USER="${E2E_UNIX_IDS_NO_GID_USER:-}" \
    E2E_UNIX_IDS_NO_GID_PASSWORD="${E2E_UNIX_IDS_NO_GID_PASSWORD:-}" \
    E2E_UNIX_IDS_NO_GID_TOTP_SECRET="${E2E_UNIX_IDS_NO_GID_TOTP_SECRET:-}" \
    E2E_PASSWORDLESS_USER="${E2E_PASSWORDLESS_USER:-}" \
    E2E_PASSWORDLESS_PASSKEY_USER="${E2E_PASSWORDLESS_PASSKEY_USER:-}" \
    E2E_PASSKEY_USER="${E2E_PASSKEY_USER:-}" \
    TOTP_SECRET="$TOTP_SECRET" \
    BROKER="$BROKER" \
    RELEASE="$RELEASE" \
    VM_NAME="$VM_NAME" \
    AUTHD_DEB="${AUTHD_DEB:-}" \
    APT_SOURCE="${APT_SOURCE:-}" \
    AUTHD_APT_SOURCE="${AUTHD_APT_SOURCE:-}" \
    AUTHD_APT_SOURCE_BASE="${AUTHD_APT_SOURCE_BASE:-}" \
    BROKER_SNAP="${BROKER_SNAP:-}" \
    VNC_PORT="$VNC_PORT" \
    SYSTEMD_SUPPORTS_VSOCK="${SYSTEMD_SUPPORTS_VSOCK:-}" \
    YARF_LOG_VIDEO="${YARF_LOG_VIDEO}" \
    YARF_LOG_LEVEL="${YARF_LOG_LEVEL}" \
    robot \
        --consolecolors on \
        --loglevel DEBUG \
        --pythonpath "${ROOT_DIR}" \
        --pythonpath "${YARF_DIR}/yarf/rf_libraries/libraries/vnc" \
        --pythonpath "${YARF_DIR}/yarf/rf_libraries/resources" \
        --pythonpath "${YARF_DIR}/yarf/rf_libraries/variables" \
        --outputdir "${OUTPUT_DIR}" \
        --listener "${LISTENER_DIR}/Listener.py" \
        --console quiet \
        "${ROBOT_ARGS[@]}" \
        "$@" \
        "${TESTS_TO_RUN[@]}" \
        || test_result=$?

if [ "${test_result:-0}" -eq 0 ]; then
    vm_state="$(virsh domstate "${VM_NAME}")"
    if [ "${vm_state}" = "shut off" ]; then
        echo "E2E tests passed; ${VM_NAME} is already stopped"
    else
        echo "E2E tests passed; stopping ${VM_NAME}"
        virsh destroy "${VM_NAME}"
    fi
else
    echo "E2E tests failed; leaving ${VM_NAME} running for investigation" >&2
fi

exit "${test_result:-0}"
