"""Broker-specific variable definitions for the e2e tests.

Loaded as a Robot Framework variable file by broker.resource.
Reads the BROKER environment variable and returns the corresponding
variable values, so no broker-specific resource files are needed.
"""

import os

_BROKER_CONFIGS = {
    "authd-msentraid": {
        "BROKER_SNAP_NAME": "authd-msentraid",
        "AUTHD_BROKER_CFG": "/etc/authd/brokers.d/msentraid.conf",
        "BROKER_CFG": "/var/snap/authd-msentraid/current/broker.conf",
        "BROKER_CFG_DIR": "/var/snap/authd-msentraid/current/broker.conf.d",
        "PROVIDER_DISPLAY_NAME": "Microsoft Entra ID",
        "DEVICE_URL": "login.microsoft.com/device",
        # Three layouts are in use. GDM shows the URL without a label and the
        # code as "Login code:". The authd terminal UI shows "URL:" and
        # "Code:". The stable snapshot used by the migration tests shows both
        # unlabelled. Keep accepting all three.
        # The label can be rendered separately from the code, and OCR can drop
        # its colon, render it full-width, or change its case. OCR can also
        # append noise to the label line before the separate code line.
        # Require a full nine-character code on one line.
        "DEVICE_URL_REGEX": (
            r"(?:URL:\s*)?(https://)?login.microsoft.com/device\n"
            r"(?:(?i:Code|Login[ \t]*code)(?=[:\uFF1A][ \t]*|[ \t]+|\n)"
            r"[:\uFF1A]?[ \t]*(?:[A-Za-z0-9]{0,8}[ \t]*\n)?|"
            r"(?!(?i:CODE|LOGIN[ \t]*CODE)(?:[ \t]*[:\uFF1A]|[ \t]+|\n|$))\s*)"
            r"([A-Za-z0-9]{9})(?=[ \t]*(?:\n|$))"
        ),
        "remote_group": "e2e-test-group",
        # Entra Unix ID fixtures for entra_unix_uid_gid_provisioning.robot.
        "unix_ids_expected_uid": "100321",
        "unix_ids_expected_gid": "200321",
        "unix_ids_group": "e2e-test-group-ext",
        "unix_ids_expected_ugid": "f9bda1dc-db8e-4b66-8d05-080d6b0824bf",
        "unix_ids_uid_short_attribute": "Linux_UID",
        "unix_ids_gid_short_attribute": "Linux_GID",
    },
    "authd-google": {
        "BROKER_SNAP_NAME": "authd-google",
        "AUTHD_BROKER_CFG": "/etc/authd/brokers.d/google.conf",
        "BROKER_CFG": "/var/snap/authd-google/current/broker.conf",
        "BROKER_CFG_DIR": "/var/snap/authd-google/current/broker.conf.d",
        "PROVIDER_DISPLAY_NAME": "Google",
        "DEVICE_URL": "google.com/device",
        # GDM shows the URL without a label and the code as "Login code:".
        # The authd terminal UI shows "URL:" and "Code:". The stable snapshot
        # used by the migration tests shows both unlabelled.
        # The colon is optional and may be rendered as a full-width colon. The
        # code may appear on the next line because GDM renders the label and
        # value as separate widgets in its dialog.
        # The capture group permits OCR-inserted whitespace and accepts code
        # segments of three or four letters. Requiring at least one hyphen keeps
        # adjacent GDM UI text from being captured with the code.
        "DEVICE_URL_REGEX": r"(?:URL:\s*)?(https:\/\/)?google.com\/device\n(?:(?i:Code|Login[ \t]*code)[:\uFF1A]?[ \t]*\n?|\s*)([A-Za-z](?:\s*[A-Za-z]){2,3}(?:\s*-\s*[A-Za-z](?:\s*[A-Za-z]){2,3})+(?![A-Za-z]))",
        "remote_group": "",
    },
}


def get_variables():
    broker = os.environ.get("BROKER", "")
    config = _BROKER_CONFIGS.get(broker)
    if config is None:
        known = ", ".join(_BROKER_CONFIGS)
        raise ValueError(
            f"Unknown or missing BROKER environment variable: {broker!r}. "
            f"Known brokers: {known}"
        )
    return config
