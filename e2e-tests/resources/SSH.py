import os.path
import subprocess

import ExecUtils
from robot.api import logger
from robot.api.deco import keyword, library  # type: ignore

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SSH_SCRIPT = os.path.abspath(os.path.join(SCRIPT_DIR, "ssh.sh"))
SCP_SCRIPT = os.path.abspath(os.path.join(SCRIPT_DIR, "../vm/scp.sh"))

# Shell commands that show what a timed-out command was waiting for. Each part
# has its own time limit and output limit, and a failing part does not stop the
# others, so the report stays short even when the guest is stuck.
TIMEOUT_DIAGNOSTICS = (
    "date -u; uptime; systemctl is-system-running; "
    "echo '--- processes'; "
    "ps -eo pid,ppid,stat,etime,args --sort=start_time "
    "| grep -E '[a]pt|[d]pkg|[s]nap|[n]eedrestart|[u]nattended|[p]ackagekit' "
    "| cut -c1-200 | head -n 30; "
    "echo '--- systemd jobs'; timeout 5 systemctl list-jobs --no-pager | head -n 20; "
    "echo '--- snap changes'; timeout 5 snap changes 2>&1 | tail -n 10; "
    "echo '--- apt term.log'; tail -n 15 /var/log/apt/term.log 2>&1 | cut -c1-200; "
    "echo '--- snapd journal'; "
    "timeout 5 journalctl -u snapd --no-pager -n 15 2>&1 | cut -c1-200"
)
DIAGNOSTICS_TIMEOUT = 20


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
        output = (result.stdout + result.stderr).strip()
        logger.warn(
            f"VM state after {command!r} timed out after {timeout} seconds "
            f"(diagnostics exit status {result.returncode}):\n{output}"
        )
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
        except subprocess.TimeoutExpired:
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
