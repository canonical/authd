import os.path
import shlex
import subprocess

import ExecUtils
from robot.api import logger
from robot.api.deco import keyword, library  # type: ignore

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SSH_SCRIPT = os.path.abspath(os.path.join(SCRIPT_DIR, "ssh.sh"))
SCP_SCRIPT = os.path.abspath(os.path.join(SCRIPT_DIR, "../vm/scp.sh"))

PARTIAL_OUTPUT_LIMIT = 4000
DIAGNOSTICS_TIMEOUT = 20
DIAGNOSTICS_SECTION_TIMEOUT = 4
DIAGNOSTICS_OUTPUT_LIMIT = 16000

# Read-only commands that show what a timed-out command was waiting for. Each
# section runs under its own timeout so a stuck command does not hide the
# others. Each command limits its own output so the report stays short even
# when the guest is stuck.
DIAGNOSTIC_SECTIONS = (
    (
        "overview",
        "date -u; uptime; systemctl is-system-running 2>&1",
    ),
    (
        "processes",
        "ps -eo pid,ppid,stat,etime,wchan:32,args --sort=-start_time "
        "| grep -E '[a]pt|[d]pkg|[n]eedrestart|[u]nattended|[p]ackagekit"
        "|[u]cf|[w]hiptail|[d]ebconf|[d]eb-systemd-helper|[u]pdate-initramfs"
        "|/usr/lib/snapd/"
        "| (^|[[:space:]])snap[[:space:]]+"
        "(install|refresh|change|restart|start|stop)' "
        "| cut -c1-220 | head -n 40",
    ),
    (
        "locks",
        "command -v fuser >/dev/null && "
        "fuser -v /var/lib/dpkg/lock /var/lib/dpkg/lock-frontend "
        "/var/lib/apt/lists/lock /var/cache/apt/archives/lock 2>&1 "
        "|| true",
    ),
    (
        "systemd jobs",
        "systemctl list-jobs --no-pager 2>&1 | head -n 20",
    ),
    (
        "network",
        "ss -tnp 2>&1 | head -n 30",
    ),
    (
        "snap changes",
        "snap changes 2>&1 | tail -n 15; "
        "id=$(snap changes 2>&1 "
        "| awk '$1 ~ /^[0-9]+$/ && /Doing/ {print $1}' | tail -n 1); "
        '[ -z "$id" ] || snap change "$id" 2>&1 | tail -n 30',
    ),
    (
        "apt term.log",
        "tail -n 15 /var/log/apt/term.log 2>&1 | cut -c1-200",
    ),
    (
        "apt and dpkg logs",
        "tail -n 10 /var/log/apt/history.log 2>&1 | cut -c1-200; "
        "tail -n 15 /var/log/dpkg.log 2>&1 | cut -c1-200",
    ),
    (
        "snapd journal",
        "journalctl -u snapd --no-pager -n 15 2>&1 | cut -c1-200",
    ),
)


def _diagnostic_command() -> str:
    parts = []
    for label, command in DIAGNOSTIC_SECTIONS:
        parts.append(
            f"printf '\\n--- {label}\\n'; "
            f"timeout {DIAGNOSTICS_SECTION_TIMEOUT} "
            f"sh -c {shlex.quote(command)} 2>&1"
        )
    return "; ".join(parts)


TIMEOUT_DIAGNOSTICS = _diagnostic_command()


def _as_text(output: object) -> str:
    if not output:
        return ""
    if isinstance(output, bytes):
        return output.decode(errors="replace")
    return str(output)


def _bounded_output(output: object, limit: int) -> str:
    text = _as_text(output).strip()
    if len(text) <= limit:
        return text
    half = limit // 2
    omitted = len(text) - 2 * half
    return f"{text[:half]}\n... ({omitted} characters omitted) ...\n{text[-half:]}"


def log_timeout_output(
    command: str, timeout: int | None, error: subprocess.TimeoutExpired
) -> None:
    """
    Log the command output captured before the timeout killed the process.

    The output is bounded and only reported. The caller still raises the
    original exception.
    """
    stdout = _bounded_output(getattr(error, "stdout", None), PARTIAL_OUTPUT_LIMIT)
    stderr = _bounded_output(getattr(error, "stderr", None), PARTIAL_OUTPUT_LIMIT)
    if not stdout and not stderr:
        return

    message = [f"Command output before {command!r} timed out after {timeout} seconds:"]
    if stdout:
        message.append(f"stdout:\n{stdout}")
    if stderr:
        message.append(f"stderr:\n{stderr}")
    logger.warn("\n".join(message))


def log_vm_state_after_timeout(command: str, timeout: int | None) -> None:
    """
    Log what the VM is doing after an SSH command timed out.

    This only reports. It never raises, so the caller still fails with the
    original timeout.
    """
    try:
        result = ExecUtils.run(
            [SSH_SCRIPT, "--", TIMEOUT_DIAGNOSTICS],
            check=False,
            capture_output=True,
            text=True,
            timeout=DIAGNOSTICS_TIMEOUT,
        )
        output = _bounded_output(
            _as_text(result.stdout) + _as_text(result.stderr),
            DIAGNOSTICS_OUTPUT_LIMIT,
        )
        logger.warn(
            f"VM state after {command!r} timed out after {timeout} seconds "
            f"(diagnostics exit status {result.returncode}):\n{output}"
        )
    except subprocess.TimeoutExpired as e:
        partial = _bounded_output(
            _as_text(e.stdout) + _as_text(e.stderr),
            DIAGNOSTICS_OUTPUT_LIMIT,
        )
        message = (
            f"VM state diagnostics for {command!r} timed out after "
            f"{DIAGNOSTICS_TIMEOUT} seconds"
        )
        if partial:
            message += f"; partial output:\n{partial}"
        logger.warn(message)
    except Exception as e:
        logger.warn(
            f"Could not get the VM state after {command!r} timed out "
            f"after {timeout} seconds: {e!r}"
        )


@library
class SSH:
    def _run(self, command: str, check: bool, timeout: int | None):
        try:
            return ExecUtils.run(
                [SSH_SCRIPT, "--", command],
                check=check,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as e:
            log_timeout_output(command, timeout, e)
            log_vm_state_after_timeout(command, timeout)
            raise

    @keyword
    async def execute(self, command: str, timeout: int | None = 30) -> str:
        """
        Run a command via SSH and return its output.

        Args:
            command: The command to run.
            timeout: Duration in seconds after which the command is terminated
                     if it's still running. The default timeout is 30 seconds.
                     Use 'None' to run without timeout.
        Returns:
            The output of the command.
        """
        result = self._run(command, check=True, timeout=timeout)

        stdout = result.stdout.strip()
        if len(stdout) == 0:
            logger.debug("stdout: <empty>")
        else:
            logger.debug(f"stdout: {stdout}")

        stderr = result.stderr.strip()
        if len(stderr) == 0:
            logger.debug("stderr: <empty>")
        else:
            logger.debug(f"stderr: {stderr}")

        return stdout

    @keyword
    async def execute_with_status(
        self, command: str, timeout: int | None = 30
    ) -> tuple[str, str, int]:
        """
        Run a command via SSH and return stdout, stderr, and its exit status.
        """
        result = self._run(command, check=False, timeout=timeout)

        stdout = result.stdout.strip()
        if len(stdout) == 0:
            logger.debug("stdout: <empty>")
        else:
            logger.debug(f"stdout: {stdout}")

        stderr = result.stderr.strip()
        if len(stderr) == 0:
            logger.debug("stderr: <empty>")
        else:
            logger.debug(f"stderr: {stderr}")

        return stdout, stderr, result.returncode

    @keyword
    async def copy_to_vm(self, local_path: str, remote_path: str) -> None:
        """
        Copy a local file to the VM over its VSOCK SSH connection.

        Args:
            local_path: Path to the local file.
            remote_path: Destination path in the VM.
        """
        ExecUtils.run(
            [SCP_SCRIPT, local_path, remote_path],
            check=True,
            capture_output=True,
            text=True,
        )

    @keyword
    async def execute_as_user(
        self, user: str, command: str, timeout: int | None = 30
    ) -> str:
        """
        Run a command via SSH as a specific user and return its output.
        """
        command = (
            f"sudo -u {user} "
            f"XDG_RUNTIME_DIR=/run/user/$(id -u {user}) "
            f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u {user})/bus "
            "-- "
            f'sh -c "{command}"'
        )
        return await self.execute(command, timeout)

    @keyword
    async def execute_as_current_user(
        self, command: str, timeout: int | None = 30
    ) -> str:
        # Get the user that is currently logged in by checking which user the
        # gnome-shell process runs as
        stdout = await self.execute("ps -C gnome-shell -o user=")
        users = stdout.strip().split("\n")
        if len(users) == 0:
            raise RuntimeError("No user is currently logged in")
        elif len(users) > 1:
            raise RuntimeError(f"Multiple users are logged in: {users}")
        user = users[0].strip()
        logger.info(f"Running command as user '{user}'")
        return await self.execute_as_user(user, command, timeout)
