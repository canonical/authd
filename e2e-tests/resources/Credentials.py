"""Robot Framework library for selecting Entra test credentials.

The keywords change ``os.environ`` for the duration of a test, so they assume
tests run one after another in a process. That is how the suite runs.
"""

import os

from robot.api.deco import keyword, library

_ACCOUNT_VARIABLES = {
    "E2E_USER": "USER",
    "E2E_PASSWORD": "PASSWORD",
    "TOTP_SECRET": "TOTP_SECRET",
}


@library
class Credentials:
    """Selects the credentials used by the shared Entra login keywords."""

    def __init__(self) -> None:
        self._originals: dict[str, str | None] | None = None

    @keyword
    def use_entra_account(self, prefix: str) -> None:
        """Copy the account variables for ``prefix`` to the standard names.

        Copies ``<prefix>_USER``, ``<prefix>_PASSWORD`` and
        ``<prefix>_TOTP_SECRET`` into ``E2E_USER``, ``E2E_PASSWORD`` and
        ``TOTP_SECRET``. Saves the original values for Restore Entra Account.
        Raises ValueError naming the variable when a source is unset or empty.
        Values are never logged.
        """
        if self._originals is None:
            self._originals = {
                target: os.environ.get(target) for target in _ACCOUNT_VARIABLES
            }
        for target, suffix in _ACCOUNT_VARIABLES.items():
            source = f"{prefix}_{suffix}"
            value = os.environ.get(source, "")
            if not value:
                raise ValueError(f"{source} environment variable is not set or empty")
            os.environ[target] = value

    @keyword
    def restore_entra_account(self) -> None:
        """Restore the standard variables saved by Use Entra Account.

        Calling this keyword more than once is safe. It is also safe after Use
        Entra Account failed partway through.
        """
        if self._originals is None:
            return
        originals = self._originals
        self._originals = None
        for target, value in originals.items():
            if value is None:
                os.environ.pop(target, None)
            else:
                os.environ[target] = value
