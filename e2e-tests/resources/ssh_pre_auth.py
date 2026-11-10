"""Exercise stale SSH identities inside the E2E VM.

This helper changes the test account's stored alias. Do not run it on a
production system.
"""

import contextlib
import json
import os
import platform
import pwd
import re
import select
import shlex
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

OLD_ALIAS = "old-alias@example.com"

IDENTITY_COMMAND = """
import json, os, pwd, sys, tempfile
def identity():
    fd, path = tempfile.mkstemp()
    file_uid = os.fstat(fd).st_uid
    os.close(fd)
    os.unlink(path)
    print(json.dumps(dict(name=pwd.getpwuid(os.getuid()).pw_name,
        uid=os.getuid(), gid=os.getgid(), home=os.environ["HOME"],
        groups=sorted(os.getgroups()), file_uid=file_uid)), flush=True)
identity()
for line in sys.stdin:
    identity()
"""


def askpass(path):
    """Wait for the test to release a password prompt."""
    if os.environ.get("SSH_ASKPASS_PROMPT") == "none":
        return
    with socket.socket(socket.AF_UNIX) as connection:
        connection.connect(path)
        connection.sendall(json.dumps(sys.argv[-1]).encode() + b"\n")
        with connection.makefile("r") as response:
            print(response.readline().rstrip("\n"))


class SSHConnection:
    """An SSH client whose password prompt can be held open."""

    def __init__(self, directory, name, username, password, attempts=1):
        self.password = password
        self.pending = None
        path = str(Path(directory, f"{name}.socket"))
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(path)
        self.listener.listen()
        self.listener.settimeout(45)
        askpass_path = Path(directory, f"{name}.askpass")
        askpass_path.write_text(
            "#!/bin/sh\nexec python3 "
            f'{shlex.quote(__file__)} askpass {shlex.quote(path)} "$@"\n'
        )
        askpass_path.chmod(0o700)
        self.process = subprocess.Popen(
            [
                "ssh",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "PreferredAuthentications=keyboard-interactive",
                "-o",
                f"NumberOfPasswordPrompts={attempts}",
                f"{username}@localhost",
                f"python3 -u -c {shlex.quote(IDENTITY_COMMAND)}",
            ],
            env={
                **os.environ,
                "SSH_ASKPASS": str(askpass_path),
                "SSH_ASKPASS_REQUIRE": "force",
                "DISPLAY": ":0",
            },
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )

    def wait_for_password(self):
        """Reach a password challenge without completing authentication."""
        try:
            while True:
                connection, _ = self.listener.accept()
                connection.settimeout(45)
                with connection.makefile("r") as prompt_file:
                    prompt = json.loads(prompt_file.readline()).lower()
                if "choose your provider" in prompt:
                    response = "2"
                elif "choose action" in prompt:
                    response = "1"
                elif "password" in prompt:
                    self.pending = connection
                    return
                else:
                    connection.close()
                    raise AssertionError(f"Unexpected SSH prompt: {prompt}")
                connection.sendall(response.encode() + b"\n")
                connection.close()
        except TimeoutError as error:
            if self.process.poll() is None:
                detail = "the SSH client is still running"
            else:
                detail = self.process.stderr.read()
            raise AssertionError(
                f"SSH did not reach a password prompt: {detail}"
            ) from error

    def release(self):
        """Let the pending authentication complete."""
        self.pending.sendall(self.password.encode() + b"\n")
        self.pending.close()
        self.pending = None

    def read_identity(self):
        """Read a live session's identity without a timing-based sleep."""
        ready, _, _ = select.select([self.process.stdout], [], [], 45)
        assert ready, "SSH did not start a session"
        line = self.process.stdout.readline()
        assert line, (
            f"SSH exited before starting a session: {self.process.stderr.read()}"
        )
        return json.loads(line)

    def finish(self, allowed, expected_identity):
        """Check that SSH rejects the connection or uses the expected identity."""
        stdout, stderr = self.process.communicate(timeout=45)
        if not allowed:
            assert self.process.returncode == 255, (stdout, stderr)
            assert not stdout, f"A rejected connection started a session: {stdout}"
            return
        assert self.process.returncode == 0, stderr
        identity = json.loads(stdout)
        assert identity == expected_identity, (identity, expected_identity)

    def close(self):
        """Release sockets and stop only this client's process."""
        if self.pending is not None:
            self.pending.close()
        self.listener.close()
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.communicate()


def canonical_identity(unix_name):
    """Read the expected session identity before testing authentication."""
    stored = pwd.getpwnam(unix_name)
    return {
        "name": stored.pw_name,
        "uid": stored.pw_uid,
        "gid": stored.pw_gid,
        "home": stored.pw_dir,
        "groups": sorted(os.getgrouplist(unix_name, stored.pw_gid)),
        "file_uid": stored.pw_uid,
    }


def check_alias_recovered(username, unix_name):
    """Check that NSS resolves the current alias and no longer knows the old one."""
    assert pwd.getpwnam(username) == pwd.getpwnam(unix_name)
    try:
        pwd.getpwnam(OLD_ALIAS)
    except KeyError:
        return
    raise AssertionError(f"Old alias {OLD_ALIAS} still resolves")


def descriptor_count():
    output = subprocess.run(
        ["systemctl", "show", "authd.service", "-p", "NFileDescriptorStore", "--value"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert output.isdigit(), f"Unexpected authd descriptor count {output!r}"
    return int(output)


def wait_descriptor_count(expected):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if descriptor_count() == expected:
            return
        time.sleep(0.2)
    raise AssertionError(
        f"authd descriptor count stayed at {descriptor_count()}, expected {expected}"
    )


def journal_cursor():
    output = subprocess.run(
        ["journalctl", "-u", "authd.service", "-n", "0", "--show-cursor"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    for line in output.splitlines():
        if line.startswith("-- cursor: "):
            return line.removeprefix("-- cursor: ")
    raise AssertionError(f"journalctl did not return a cursor: {output!r}")


def granted_since(cursor):
    subprocess.run(["journalctl", "--sync"], check=True)
    journal = subprocess.run(
        [
            "journalctl",
            "-u",
            "authd.service",
            f"--after-cursor={cursor}",
            "-o",
            "cat",
            "--no-pager",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return journal.count("Authentication result: granted")


def temporary_uids(username):
    """Read all pre-auth UIDs logged for this authd invocation."""
    invocation = subprocess.run(
        ["systemctl", "show", "--property=InvocationID", "--value", "authd.service"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert invocation, "authd.service has no current invocation"
    subprocess.run(["journalctl", "--sync"], check=True)
    journal = subprocess.run(
        [
            "journalctl",
            f"_SYSTEMD_INVOCATION_ID={invocation}",
            "-o",
            "cat",
            "--no-pager",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    pattern = rf'Using new UID (\d+) for temporary user "{re.escape(username.lower())}"'
    uids = [int(uid) for uid in re.findall(pattern, journal)]
    assert uids, f"authd did not log a temporary UID for {username}"
    return uids


def temporary_uid(username):
    """Read the pre-auth UID from this authd invocation's journal."""
    return temporary_uids(username)[-1]


def set_unix_name(unix_name, provider_name):
    """Rename a bound account's Unix name and local groups in the test VM."""
    subprocess.run(["systemctl", "stop", "authd.socket", "authd.service"], check=True)
    try:
        with contextlib.closing(
            sqlite3.connect("/var/lib/authd/authd.sqlite3")
        ) as database:
            with database:
                changed = database.execute(
                    "UPDATE users SET name = ? "
                    "WHERE name = ? AND provider_username = ? AND provider_id != ''",
                    (unix_name, provider_name, provider_name),
                )
                assert changed.rowcount == 1, (
                    "Expected one account bound to a provider ID"
                )
                database.execute(
                    "UPDATE groups SET name = ?, ugid = ? "
                    "WHERE gid = (SELECT gid FROM users WHERE name = ?) AND name = ugid",
                    (unix_name, unix_name, unix_name),
                )
        group_file = Path("/etc/group")
        lines = group_file.read_text().splitlines()
        for index, line in enumerate(lines):
            fields = line.split(":")
            if len(fields) >= 4 and provider_name in fields[3].split(","):
                members = [
                    unix_name if member == provider_name else member
                    for member in fields[3].split(",")
                ]
                fields[3] = ",".join(dict.fromkeys(members))
                lines[index] = ":".join(fields)
        mode = group_file.stat().st_mode
        new_content = "\n".join(lines) + "\n"
        with tempfile.NamedTemporaryFile(
            dir=group_file.parent, mode="w", delete=False
        ) as tmp:
            tmp_path = Path(tmp.name)
            try:
                tmp.write(new_content)
                tmp.flush()
                os.fsync(tmp.fileno())
                os.chmod(tmp_path, mode)
                os.replace(tmp_path, group_file)
            except BaseException:
                tmp_path.unlink(missing_ok=True)
                raise
    finally:
        _start_authd()


def forget_alias(unix_name):
    """Keep an old alias so the next login must replace it."""
    subprocess.run(["systemctl", "stop", "authd.socket", "authd.service"], check=True)
    try:
        with contextlib.closing(
            sqlite3.connect("/var/lib/authd/authd.sqlite3")
        ) as database:
            with database:
                changed = database.execute(
                    "UPDATE users SET provider_username = ? "
                    "WHERE name = ? AND provider_id != ''",
                    (OLD_ALIAS, unix_name),
                )
                assert changed.rowcount == 1, "Expected one provider-ID-bound account"
    finally:
        _start_authd()


def _start_authd():
    """Restart authd after an offline DB edit, surfacing systemd diagnostics on failure."""
    subprocess.run(
        ["systemctl", "reset-failed", "authd.socket", "authd.service"],
        check=False,
    )
    # Remove any leftover socket file if systemd kept an fd store entry across stop.
    Path("/run/authd.sock").unlink(missing_ok=True)
    result = subprocess.run(
        ["systemctl", "start", "authd.socket", "authd.service"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        status = subprocess.run(
            ["systemctl", "status", "--no-pager", "authd.socket", "authd.service"],
            capture_output=True,
            text=True,
        )
        raise RuntimeError(
            f"systemctl start authd failed ({result.returncode}): {result.stderr}\n"
            f"{status.stdout}\n{status.stderr}"
        )


def alias_login_policy():
    """Return the expected policy for a stored provider alias on this VM."""
    if platform.freedesktop_os_release().get("VERSION_ID") == "24.04":
        return "deny"

    version = subprocess.run(
        ["dpkg-query", "-W", "-f=${Version}", "openssh-server"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    comparison = subprocess.run(
        ["dpkg", "--compare-versions", version, "ge", "1:10.2p1-2ubuntu3.7"],
        check=False,
    )
    if comparison.returncode == 1:
        return "unix-only"
    comparison.check_returncode()
    return "allow"


def run(username, unix_name, password):
    """Cover overlapping stale connections and a restart with a live session."""
    alias_policy = alias_login_policy()
    if alias_policy == "unix-only":
        print(
            "Skipping stale alias login checks: the installed OpenSSH does not "
            "compare account UIDs."
        )
        return
    expected_identity = canonical_identity(unix_name)
    with tempfile.TemporaryDirectory(prefix="authd-ssh-") as directory:
        with contextlib.ExitStack() as cleanup:

            def connect(name, login_name, attempts=1):
                client = SSHConnection(directory, name, login_name, password, attempts)
                cleanup.callback(client.close)
                client.wait_for_password()
                return client

            baseline_descriptors = descriptor_count()
            forget_alias(unix_name)
            first_cursor = journal_cursor()
            first = connect("first", username)
            first_descriptors = descriptor_count()
            assert first_descriptors > baseline_descriptors, (
                first_descriptors,
                baseline_descriptors,
            )
            temporary = temporary_uid(username)
            second = connect("second", username, attempts=2)
            second_descriptors = descriptor_count()
            assert second_descriptors > first_descriptors, (
                second_descriptors,
                first_descriptors,
            )
            assert temporary_uids(username) == [temporary], (
                "second connection must reuse the first temporary UID",
                temporary_uids(username),
                temporary,
            )
            assert expected_identity["uid"] != temporary

            first.release()
            first.finish(False, expected_identity)
            assert granted_since(first_cursor) == 1, (
                "first login must authenticate once"
            )
            check_alias_recovered(username, unix_name)
            second_cursor = journal_cursor()
            second.release()
            second.wait_for_password()
            second.release()
            second.finish(False, expected_identity)
            assert granted_since(second_cursor) == 2, (
                "both retries must authenticate before denial"
            )
            fresh_cursor = journal_cursor()
            fresh = connect("fresh", username)
            fresh.release()
            fresh.finish(alias_policy == "allow", expected_identity)
            assert granted_since(fresh_cursor) == 1, (
                "fresh alias login must authenticate once"
            )

            live = connect("live", unix_name)
            live.release()
            identity = live.read_identity()
            assert identity == expected_identity, (identity, expected_identity)
            # Updating the stored alias also restarts authd.
            forget_alias(unix_name)
            live.process.stdin.write("check\n")
            live.process.stdin.flush()
            live.finish(True, expected_identity)

            recovery_cursor = journal_cursor()
            recovery = connect("recovery", username)
            recovery.release()
            recovery.finish(False, expected_identity)
            assert granted_since(recovery_cursor) == 1, (
                "recovery login must authenticate once"
            )
            check_alias_recovered(username, unix_name)
            fresh = connect("after-restart", unix_name)
            fresh.release()
            fresh.finish(True, expected_identity)
            cleanup.close()
            wait_descriptor_count(baseline_descriptors)
    print("Overlapping SSH connections and the live-session restart passed.")


if __name__ == "__main__":
    if sys.argv[1] == "askpass":
        askpass(sys.argv[2])
    elif sys.argv[1] == "set-unix-name":
        set_unix_name(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "alias-login-policy":
        print(alias_login_policy())
    else:
        run(sys.argv[1], sys.argv[2], sys.argv[3])
