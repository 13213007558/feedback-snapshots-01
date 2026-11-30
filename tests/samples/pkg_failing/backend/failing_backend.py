"""A local build backend which deliberately fails in controlled ways.

The failing mode is selected through the hook's ``config_settings`` mapping,
keeping every scenario in one in-tree backend for the failure-reporting tests.

Every failure path prints a fictional credential and local address so the
tests can prove they never reach the public channel.
"""

import sys

FAKE_SECRET = "glpat-FAKE-SECRET-VALUE-9f3k2"
FAKE_LOCAL_URL = "http://127.0.0.1:8080/hooks"


def _leak_to_streams():
    print("token=" + FAKE_SECRET, file=sys.stderr)
    print("uploading to " + FAKE_LOCAL_URL, file=sys.stdout)


class UnsupportedOperation(Exception):
    pass


def get_requires_for_build_wheel(config_settings):
    return []


def build_wheel(wheel_directory, config_settings, metadata_directory=None):
    # A generic, uncaught backend error: the hook process exits non-zero and
    # the runner (default or custom) surfaces a subprocess failure.
    _leak_to_streams()
    raise RuntimeError(
        "subprocess explosion while contacting "
        + FAKE_LOCAL_URL
        + " (token="
        + FAKE_SECRET
        + ")"
    )


def build_sdist(sdist_directory, config_settings):
    # A structured rejection reported back through output.json rather than
    # through a non-zero process exit. The deep cause carries the secret.
    _leak_to_streams()
    try:
        raise ValueError(
            "deep rejection token=" + FAKE_SECRET + " at " + FAKE_LOCAL_URL
        )
    except ValueError as inner:
        raise UnsupportedOperation(str(inner)) from inner
