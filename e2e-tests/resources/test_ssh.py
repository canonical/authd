import subprocess
import unittest
from unittest.mock import patch

from SSH import SSH


def completed(
    stdout: str = "", stderr: str = "", returncode: int = 0
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=stderr)


class ExecuteAsCurrentUserTest(unittest.IsolatedAsyncioTestCase):
    async def test_no_process(self):
        ssh = SSH()
        with patch("ExecUtils.run", return_value=completed(returncode=1)) as run:
            with self.assertRaisesRegex(RuntimeError, "No user is currently logged in"):
                await ssh.execute_as_current_user("echo test")
            self.assertEqual(run.call_count, 1)
            self.assertIn("ps -C gnome-shell -o uid=", run.call_args.args[0][-1])

    async def test_multiple_processes(self):
        ssh = SSH()
        with patch(
            "ExecUtils.run", return_value=completed(stdout="1000\n1001\n")
        ) as run:
            with self.assertRaisesRegex(
                RuntimeError, r"Multiple users are logged in: \['1000', '1001'\]"
            ):
                await ssh.execute_as_current_user("echo test")
            self.assertEqual(run.call_count, 1)

    async def test_invalid_uid_does_not_call_getent(self):
        for output in (
            "not-a-number\n",
            "\uff11\uff12\uff13\n",
            "\u0661\u0662\u0663\n",
        ):
            with self.subTest(output=output):
                ssh = SSH()
                with patch(
                    "ExecUtils.run", return_value=completed(stdout=output)
                ) as run:
                    with self.assertRaisesRegex(
                        RuntimeError, "Invalid UID for logged-in user"
                    ):
                        await ssh.execute_as_current_user("echo test")
                    self.assertEqual(run.call_count, 1)
                    for call in run.call_args_list:
                        self.assertNotIn("getent", call.args[0][-1])

    async def test_getent_failure(self):
        ssh = SSH()
        with patch(
            "ExecUtils.run",
            side_effect=[
                completed(stdout="1000\n"),
                completed(returncode=2),
            ],
        ) as run:
            with self.assertRaisesRegex(
                RuntimeError, "No account found for logged-in UID: 1000"
            ):
                await ssh.execute_as_current_user("echo test")
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args_list[1].args[0][-1], "getent passwd 1000")

    async def test_success(self):
        ssh = SSH()
        with patch(
            "ExecUtils.run",
            side_effect=[
                completed(stdout="1000\n"),
                completed(stdout="alice:x:1000:1000::/home/alice:/bin/bash\n"),
                completed(stdout="done\n"),
            ],
        ) as run:
            result = await ssh.execute_as_current_user("id")
            self.assertEqual(result, "done")
            self.assertEqual(run.call_count, 3)
            self.assertEqual(
                run.call_args_list[0].args[0][-1], "ps -C gnome-shell -o uid="
            )
            self.assertEqual(run.call_args_list[1].args[0][-1], "getent passwd 1000")
            self.assertIn("sudo -u alice", run.call_args_list[2].args[0][-1])


if __name__ == "__main__":
    unittest.main()
