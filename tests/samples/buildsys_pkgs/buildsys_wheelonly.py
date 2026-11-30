"""Minimal backend with only mandatory hooks; metadata needs the fallback.

Each build writes a wheel whose METADATA records the ``payload`` from the
config settings, so tests can distinguish artifacts built in the same
directory under the same wheel name.

Don't use this for any real code.
"""

import json
import os
from os.path import join as pjoin
from zipfile import ZipFile

CALL_LOG_ENV = "TEST_HOOKS_CALL_LOG"


def _log_call(hook_name, **details):
    path = os.environ.get(CALL_LOG_ENV)
    if not path:
        return
    record = {"hook": hook_name}
    record.update(details)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def build_wheel(wheel_directory, config_settings, metadata_directory=None):
    payload = config_settings.get("payload", "default")
    _log_call(
        "build_wheel",
        wheel_directory=os.path.abspath(wheel_directory),
        metadata_directory=metadata_directory,
        payload=payload,
    )
    dist_info = "receipt_demo-0.1.dist-info"
    whl_file = "receipt_demo-0.1-py3-none-any.whl"
    metadata = "Metadata-Version: 2.1\nName: receipt-demo\nVersion: 0.1\n"
    metadata += "Marker: " + payload + "\n"
    with ZipFile(pjoin(wheel_directory, whl_file), "w") as zf:
        zf.writestr(dist_info + "/METADATA", metadata)
    return whl_file
