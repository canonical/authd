import subprocess
import unittest
from unittest.mock import patch

import SSH as ssh_module
from SSH import SSH


def completed(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class TimeoutDiagnosticsTest(unittest.IsolatedAsyncioTestCase):
    async def test_timeout_logs_vm_state_and_still_raises(self):
        timeout = subprocess.TimeoutExpired("ssh", 30)
        calls = []

        def run(args, **kwargs):
            calls.append(args[-1])
            if len(calls) == 1:
                raise timeout
            return completed(stdout="1234 apt-get full-upgrade")

        with (
            patch("SSH.ExecUtils.run", side_effect=run),
            patch.object(ssh_module.logger, "warn") as warn,
        ):
            with self.assertRaises(subprocess.TimeoutExpired) as raised:
                await SSH().execute("apt-get full-upgrade -y", timeout=30)

        self.assertIs(raised.exception, timeout)
        self.assertEqual(calls[1], ssh_module.TIMEOUT_DIAGNOSTICS)
        self.assertIn("1234 apt-get full-upgrade", warn.call_args.args[0])

    async def test_unreachable_vm_does_not_hide_the_timeout(self):
        timeout = subprocess.TimeoutExpired("ssh", 30)

        with (
            patch("SSH.ExecUtils.run", side_effect=timeout),
            patch.object(ssh_module.logger, "warn") as warn,
        ):
            with self.assertRaises(subprocess.TimeoutExpired) as raised:
                await SSH().execute_with_status("snap install x", timeout=30)

        self.assertIs(raised.exception, timeout)
        self.assertIn("Could not get the VM state", warn.call_args.args[0])

    async def test_command_failure_does_not_run_diagnostics(self):
        failure = subprocess.CalledProcessError(100, "ssh")

        with (
            patch("SSH.ExecUtils.run", side_effect=failure) as run,
            patch.object(ssh_module.logger, "warn") as warn,
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                await SSH().execute("false")

        run.assert_called_once()
        warn.assert_not_called()


if __name__ == "__main__":
    unittest.main()
