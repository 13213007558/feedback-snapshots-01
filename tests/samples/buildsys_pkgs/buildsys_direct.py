"""Minimal backend that prepares metadata directly, without building a wheel.

Don't use this for any real code.
"""

import json
import os
from os.path import join as pjoin
from zipfile import ZipFile

CALL_LOG_ENV = "TEST_HOOKS_CALL_LOG"

# Written to the wheel METADATA when this backend builds a wheel, so tests
# can tell which backend produced the artifact.
WHEEL_METADATA = (
    "Metadata-Version: 2.1\nName: receipt-demo\nVersion: 0.1\nMarker: direct\n"
)


def _log_call(hook_name, **details):
    path = os.environ.get(CALL_LOG_ENV)
    if not path:
        return
    record = {"hook": hook_name}
    record.update(details)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def prepare_metadata_for_build_wheel(metadata_directory, config_settings):
    _log_call(
        "prepare_metadata_for_build_wheel",
        metadata_directory=os.path.abspath(metadata_directory),
        payload=config_settings.get("payload"),
    )
    dist_info = "receipt_demo-0.1.dist-info"
    os.makedirs(pjoin(metadata_directory, dist_info), exist_ok=True)
    with open(pjoin(metadata_directory, dist_info, "METADATA"), "w") as f:
        f.write("Metadata-Version: 2.1\nName: receipt-demo\nVersion: 0.1\n")
    return dist_info


def build_wheel(wheel_directory, config_settings, metadata_directory=None):
    _log_call(
        "build_wheel",
        wheel_directory=os.path.abspath(wheel_directory),
        metadata_directory=metadata_directory,
        payload=config_settings.get("payload"),
    )
    dist_info = "receipt_demo-0.1.dist-info"
    whl_file = "receipt_demo-0.1-py3-none-any.whl"
    with ZipFile(pjoin(wheel_directory, whl_file), "w") as zf:
        zf.writestr(dist_info + "/METADATA", WHEEL_METADATA)
    return whl_file
