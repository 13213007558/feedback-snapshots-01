"""
Thread-stack sampling for attributing the blocking work.

``faulthandler.dump_traceback`` walks every live thread, including the aiosqlite
worker thread, so it works on macOS and Linux without root. On macOS the native
``sample`` profiler is used as a second source when available.
"""

from __future__ import annotations

import faulthandler
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass


@dataclass
class Sample:
    source: str
    text: str

    def mentions(self, needle: str) -> bool:
        return needle in self.text


def faulthandler_sample() -> Sample:
    # faulthandler needs a real file descriptor, so write to a temp file.
    with tempfile.TemporaryFile(mode="w+") as handle:
        faulthandler.dump_traceback(file=handle, all_threads=True)
        handle.seek(0)
        return Sample("faulthandler", handle.read())


def _run(cmd: list[str], timeout: float) -> str:
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
    # Samplers can emit non-UTF8 bytes (e.g. mapped binary sections); never
    # let decoding turn a successful capture into a hard failure.
    return (proc.stdout + proc.stderr).decode("utf-8", errors="replace")


def native_sample(pid: int, duration: float = 0.6) -> Sample | None:
    """Run the platform native sampler; returns None where unsupported."""
    timeout = duration + 10
    try:
        if shutil.which("sample"):
            text = _run(
                ["sample", str(pid), str(duration), "-mayDie"], timeout=timeout
            )
            return Sample("sample", text)

        if shutil.which("perf"):
            # `perf record` writes a binary perf.data; capture it to a file and
            # render a text report instead of decoding raw bytes on stdout.
            with tempfile.TemporaryDirectory() as tmp:
                data = os.path.join(tmp, "perf.data")
                _run(
                    [
                        "perf", "record", "-g", "-o", data,
                        "-p", str(pid), "--", "sleep", str(duration),
                    ],
                    timeout=timeout,
                )
                text = _run(
                    ["perf", "report", "--stdio", "-i", data], timeout=timeout
                )
            return Sample("perf", text)
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def worker_thread_name() -> str:
    return "_connection_worker_thread"


def current_pid() -> int:
    return os.getpid()
