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

    async def test_timeout_logs_partial_command_output(self):
        timeout = subprocess.TimeoutExpired("ssh", 30)
        timeout.stdout = "Get:1 http://archive.ubuntu.com/ubuntu noble\n" + "x" * 9000
        timeout.stderr = "W: warning"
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
        messages = [call.args[0] for call in warn.call_args_list]
        self.assertEqual(len(messages), 2)
        self.assertIn("Command output before", messages[0])
        self.assertIn("Get:1 http://archive.ubuntu.com/ubuntu noble", messages[0])
        self.assertIn("characters omitted", messages[0])
        self.assertIn("stderr:\nW: warning", messages[0])
        self.assertIn("VM state after", messages[1])

    async def test_diagnostic_timeout_keeps_partial_output(self):
        timeout = subprocess.TimeoutExpired("ssh", 30)
        diagnostic_timeout = subprocess.TimeoutExpired("ssh", 20)
        diagnostic_timeout.stdout = "--- processes\n1234 dpkg --configure -a"
        calls = []

        def run(args, **kwargs):
            calls.append(args[-1])
            if len(calls) == 1:
                raise timeout
            raise diagnostic_timeout

        with (
            patch("SSH.ExecUtils.run", side_effect=run),
            patch.object(ssh_module.logger, "warn") as warn,
        ):
            with self.assertRaises(subprocess.TimeoutExpired) as raised:
                await SSH().execute("apt-get full-upgrade -y", timeout=30)

        self.assertIs(raised.exception, timeout)
        self.assertEqual(calls[1], ssh_module.TIMEOUT_DIAGNOSTICS)
        self.assertEqual(len(warn.call_args_list), 1)
        message = warn.call_args.args[0]
        self.assertIn("VM state diagnostics", message)
        self.assertIn("1234 dpkg --configure -a", message)

    def test_every_diagnostic_section_is_time_limited(self):
        self.assertEqual(
            ssh_module.TIMEOUT_DIAGNOSTICS.count(
                f"timeout {ssh_module.DIAGNOSTICS_SECTION_TIMEOUT} sh -c"
            ),
            len(ssh_module.DIAGNOSTIC_SECTIONS),
        )

    async def test_unreachable_vm_does_not_hide_the_timeout(self):
        timeout = subprocess.TimeoutExpired("ssh", 30)

        with (
            patch(
                "SSH.ExecUtils.run",
                side_effect=[timeout, ConnectionError("unreachable")],
            ),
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
