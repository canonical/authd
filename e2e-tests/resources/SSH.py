import os.path
import re

import ExecUtils
from robot.api import logger
from robot.api.deco import keyword, library  # type: ignore

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SSH_SCRIPT = os.path.abspath(os.path.join(SCRIPT_DIR, "ssh.sh"))
SCP_SCRIPT = os.path.abspath(os.path.join(SCRIPT_DIR, "../vm/scp.sh"))


@library
class SSH:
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
        result = ExecUtils.run(
            [SSH_SCRIPT, "--", command],
            check=True,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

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
        result = ExecUtils.run(
            [SSH_SCRIPT, "--", command],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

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
        stdout, _, returncode = await self.execute_with_status(
            "ps -C gnome-shell -o uid="
        )
        uids = [uid.strip() for uid in stdout.splitlines() if uid.strip()]
        if returncode != 0 or len(uids) == 0:
            raise RuntimeError("No user is currently logged in")
        elif len(uids) > 1:
            raise RuntimeError(f"Multiple users are logged in: {uids}")
        uid = uids[0]
        if not re.fullmatch(r"[0-9]+", uid):
            raise RuntimeError(f"Invalid UID for logged-in user: {uid}")

        passwd_entry, _, returncode = await self.execute_with_status(
            f"getent passwd {uid}"
        )
        if returncode != 0 or not passwd_entry:
            raise RuntimeError(f"No account found for logged-in UID: {uid}")
        user = passwd_entry.split(":", 1)[0]
        logger.info(f"Running command as user '{user}'")
        return await self.execute_as_user(user, command, timeout)
