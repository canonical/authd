import os
import subprocess
import sys
import threading
from dataclasses import dataclass

from RecordingUtils import current_test_name_for_filename
from robot.api import logger
from robot.api.deco import keyword, library  # type: ignore

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BROWSER_LOGIN_DIR = os.path.join(SCRIPT_DIR, "browser_login")

# Map broker names to their broker-specific browser login scripts.
_BROKER_LOGIN_SCRIPTS = {
    "authd-msentraid": os.path.join(BROWSER_LOGIN_DIR, "msentraid.py"),
    "authd-google": os.path.join(BROWSER_LOGIN_DIR, "google.py"),
}

# Write directly to the real stderr, bypassing Robot Framework's capture.
# This matches what Listener.py does so the output ends up in the same stream.
_out = sys.__stderr__


def _stream_to_stderr(stream, lines):
    """Read *stream* line by line, write each line to stderr immediately, and
    collect all lines into *lines* for later logging via Robot Framework."""
    for line in stream:
        stripped = line.rstrip("\n")
        if stripped:
            _out.write(stripped + "\n")
            _out.flush()
            lines.append(stripped)


@dataclass(repr=False)
class _Login:
    process: subprocess.Popen[str]
    stdout_thread: threading.Thread
    lines: list[str]


@library
class Browser:
    """Library for browser automation using a headless browser."""

    @keyword
    def start_login(self, usercode: str, output_dir: str = ".") -> _Login:
        """Start device-code login using the script selected by ``BROKER``.

        The browser runs off screen unless ``SHOW_WEBVIEW`` is set. Its
        output is streamed to stderr. Call ``Wait For Login`` to check its
        result and add the output to the Robot Framework log.
        """
        broker = os.environ.get("BROKER")
        script = _BROKER_LOGIN_SCRIPTS.get(broker)
        if not script:
            raise ValueError(
                f"Unknown broker: {broker!r}. "
                f"Known brokers: {sorted(_BROKER_LOGIN_SCRIPTS.keys())}"
            )

        command = [
            script,
            usercode,
            "--output-dir",
            output_dir,
            "--recording-name",
            f"Webview_Recording_{current_test_name_for_filename()}",
        ]
        if not os.getenv("SHOW_WEBVIEW"):
            command = [
                "/usr/bin/env",
                "GDK_BACKEND=x11",
                "xvfb-run",
                "-a",
                "--",
            ] + command

        lines = []
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        stdout_thread = threading.Thread(
            target=_stream_to_stderr, args=(process.stdout, lines), daemon=True
        )
        stdout_thread.start()
        return _Login(process, stdout_thread, lines)

    @keyword
    def wait_for_login(self, login: _Login) -> None:
        """Wait for a started login and check the browser exit status."""
        returncode = login.process.wait()
        login.stdout_thread.join()

        for line in login.lines:
            logger.info(line)

        if returncode != 0:
            raise RuntimeError(f"Browser login failed (exit code {returncode})")
