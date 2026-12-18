import io
import logging
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from Credentials import Credentials


class CredentialsTest(unittest.TestCase):
    def test_use_copies_dedicated_values_and_restore_puts_originals_back(self):
        environment = {
            "E2E_USER": "shared-user",
            "E2E_PASSWORD": "shared-password",
            "TOTP_SECRET": "shared-totp",
            "E2E_UNIX_IDS_USER": "dedicated-user",
            "E2E_UNIX_IDS_PASSWORD": "dedicated-password",
            "E2E_UNIX_IDS_TOTP_SECRET": "dedicated-totp",
        }
        with patch.dict(os.environ, environment, clear=True):
            credentials = Credentials()
            credentials.use_entra_account("E2E_UNIX_IDS")
            self.assertEqual(os.environ["E2E_USER"], "dedicated-user")
            self.assertEqual(os.environ["E2E_PASSWORD"], "dedicated-password")
            self.assertEqual(os.environ["TOTP_SECRET"], "dedicated-totp")
            self.assertEqual(os.environ["E2E_UNIX_IDS_USER"], "dedicated-user")

            credentials.restore_entra_account()
            self.assertEqual(os.environ["E2E_USER"], "shared-user")
            self.assertEqual(os.environ["E2E_PASSWORD"], "shared-password")
            self.assertEqual(os.environ["TOTP_SECRET"], "shared-totp")

    def test_restore_removes_variables_that_were_unset(self):
        environment = {
            "E2E_TEST_USER": "dedicated-user",
            "E2E_TEST_PASSWORD": "dedicated-password",
            "E2E_TEST_TOTP_SECRET": "dedicated-totp",
        }
        with patch.dict(os.environ, environment, clear=True):
            credentials = Credentials()
            credentials.use_entra_account("E2E_TEST")
            self.assertEqual(os.environ["E2E_USER"], "dedicated-user")
            credentials.restore_entra_account()
            self.assertNotIn("E2E_USER", os.environ)
            self.assertNotIn("E2E_PASSWORD", os.environ)
            self.assertNotIn("TOTP_SECRET", os.environ)

    def test_restore_is_idempotent(self):
        environment = {
            "E2E_USER": "shared-user",
            "E2E_PASSWORD": "shared-password",
            "TOTP_SECRET": "shared-totp",
            "E2E_TEST_USER": "dedicated-user",
            "E2E_TEST_PASSWORD": "dedicated-password",
            "E2E_TEST_TOTP_SECRET": "dedicated-totp",
        }
        with patch.dict(os.environ, environment, clear=True):
            credentials = Credentials()
            credentials.use_entra_account("E2E_TEST")
            credentials.restore_entra_account()
            credentials.restore_entra_account()
            self.assertEqual(os.environ["E2E_USER"], "shared-user")
            self.assertEqual(os.environ["E2E_PASSWORD"], "shared-password")
            self.assertEqual(os.environ["TOTP_SECRET"], "shared-totp")

    def test_missing_source_names_variable_without_secret_value(self):
        environment = {
            "E2E_TEST_USER": "dedicated-user",
            "E2E_TEST_PASSWORD": "secret-password-value",
        }
        with patch.dict(os.environ, environment, clear=True):
            credentials = Credentials()
            with self.assertRaises(ValueError) as failure:
                credentials.use_entra_account("E2E_TEST")
            message = str(failure.exception)
            self.assertIn("E2E_TEST_TOTP_SECRET", message)
            self.assertNotIn("dedicated-user", message)
            self.assertNotIn("secret-password-value", message)

    def test_empty_source_names_variable_without_secret_value(self):
        environment = {
            "E2E_TEST_USER": "dedicated-user",
            "E2E_TEST_PASSWORD": "",
            "E2E_TEST_TOTP_SECRET": "secret-totp-value",
        }
        with patch.dict(os.environ, environment, clear=True):
            credentials = Credentials()
            with self.assertRaises(ValueError) as failure:
                credentials.use_entra_account("E2E_TEST")
            message = str(failure.exception)
            self.assertIn("E2E_TEST_PASSWORD", message)
            self.assertNotIn("dedicated-user", message)
            self.assertNotIn("secret-totp-value", message)

    def test_restore_works_after_failed_use(self):
        environment = {
            "E2E_USER": "shared-user",
            "E2E_PASSWORD": "shared-password",
            "TOTP_SECRET": "shared-totp",
            "E2E_TEST_USER": "dedicated-user",
            "E2E_TEST_PASSWORD": "dedicated-password",
        }
        with patch.dict(os.environ, environment, clear=True):
            credentials = Credentials()
            with self.assertRaises(ValueError):
                credentials.use_entra_account("E2E_TEST")
            credentials.restore_entra_account()
            self.assertEqual(os.environ["E2E_USER"], "shared-user")
            self.assertEqual(os.environ["E2E_PASSWORD"], "shared-password")
            self.assertEqual(os.environ["TOTP_SECRET"], "shared-totp")

    def test_no_secret_value_is_logged(self):
        secret_values = ("shared-password", "shared-totp", "dedicated-password")
        environment = {
            "E2E_USER": "shared-user",
            "E2E_PASSWORD": "shared-password",
            "TOTP_SECRET": "shared-totp",
            "E2E_UNIX_IDS_USER": "dedicated-user",
            "E2E_UNIX_IDS_PASSWORD": "dedicated-password",
            "E2E_UNIX_IDS_TOTP_SECRET": "dedicated-totp",
        }
        stdout = io.StringIO()
        stderr = io.StringIO()
        log_stream = io.StringIO()
        handler = logging.StreamHandler(log_stream)
        root_logger = logging.getLogger()
        old_level = root_logger.level
        root_logger.addHandler(handler)
        root_logger.setLevel(logging.DEBUG)
        try:
            with (
                patch.dict(os.environ, environment, clear=True),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                credentials = Credentials()
                credentials.use_entra_account("E2E_UNIX_IDS")
                credentials.restore_entra_account()
        finally:
            root_logger.removeHandler(handler)
            root_logger.setLevel(old_level)
        output = stdout.getvalue() + stderr.getvalue() + log_stream.getvalue()
        for value in secret_values:
            self.assertNotIn(value, output)
        self.assertNotIn("dedicated-totp", output)


if __name__ == "__main__":
    unittest.main()
