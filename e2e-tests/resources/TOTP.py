"""Robot Framework library for generating TOTP codes."""

import os
import time

from generate_totp import generate_totp
from robot.api import logger
from robot.api.deco import keyword, library


@library
class TOTP:
    """Generates time-based one-time passwords (TOTP) for use in e2e tests."""

    @keyword
    def generate_totp_code(self, previous_code: str = "") -> str:
        """Return a code, waiting for a fresh TOTP value after a rejection.

        Waits until there are at least 5 seconds left in the current time window
        before generating each code (see generate_totp.py).
        """
        secret = os.environ.get("TOTP_SECRET", "")
        if not secret:
            raise ValueError("TOTP_SECRET environment variable is not set")
        code = generate_totp(secret, previous_code)
        # Log the host clock, so that a rejected code can be compared with the
        # time step the code was generated for.
        now = time.time()
        logger.info(
            f"Generated TOTP code for time step {int(now) // 30}, "
            f"{now % 30:.1f}s into the 30s window, host epoch time {now:.1f}"
        )
        return code
