import math
import os
from typing import Optional, Union

INF = float("inf")
MINUS_INF = float("-inf")
NaN = float("NaN")


def _process_start_time(pid: Union[int, str]) -> Optional[int]:
    """Return the start time of ``pid`` in clock ticks since boot.

    This is field 22 of ``/proc/<pid>/stat`` and, together with the PID,
    identifies one process generation.  A later process that reuses the same
    PID number has a different start time.  Return ``None`` when the process
    is gone or its start time cannot be determined (for example on systems
    without procfs).
    """
    try:
        with open('/proc/{}/stat'.format(pid), 'rb') as stat:
            data = stat.read()
        # The comm field is parenthesised and may itself contain spaces or
        # parentheses; the remaining fields are read after the last ')'.
        fields = data.rsplit(b')', 1)[1].split()
        return int(fields[19])
    except (OSError, ValueError, IndexError):
        return None


def _process_state(pid: Union[int, str]) -> Optional[str]:
    """Return the state letter of ``pid`` from procfs, or ``None``.

    A zombie (``Z``) still owns the PID number but can no longer produce
    metrics, and the number cannot be reused until it is reaped.
    """
    try:
        with open('/proc/{}/stat'.format(pid), 'rb') as stat:
            data = stat.read()
        return data.rsplit(b')', 1)[1].split()[0].decode('ascii')
    except (OSError, ValueError, IndexError, UnicodeDecodeError):
        return None


def _process_is_retired(pid: Union[int, str]) -> bool:
    """Return whether ``pid`` only names an exited process.

    The process is retired when it no longer exists at all, or when it is
    only present as an unreaped zombie (state ``Z``); ``X``/``x`` denote a
    dead task on some kernels.
    """
    state = _process_state(pid)
    if state is not None:
        return state in ('Z', 'X', 'x')
    return not _process_exists(pid)


def _process_exists(pid: Union[int, str]) -> bool:
    """Return whether ``pid`` names a process visible in procfs."""
    return os.path.isdir('/proc/{}'.format(pid))


def _has_procfs() -> bool:
    """Return whether this host exposes process identity through procfs."""
    return os.path.isdir('/proc')


def floatToGoString(d):
    d = float(d)
    if d == INF:
        return '+Inf'
    elif d == MINUS_INF:
        return '-Inf'
    elif math.isnan(d):
        return 'NaN'
    else:
        s = repr(d)
        dot = s.find('.')
        # Go switches to exponents sooner than Python.
        # We only need to care about positive values for le/quantile.
        if d > 0 and dot > 6:
            mantissa = f'{s[0]}.{s[1:dot]}{s[dot + 1:]}'.rstrip('0.')
            return f'{mantissa}e+{dot - 1:02d}'
        return s


def parse_version(version_str: str) -> tuple[Union[int, str], ...]:
    version: list[Union[int, str]] = []
    for part in version_str.split('.'):
        try:
            version.append(int(part))
        except ValueError:
            version.append(part)

    return tuple(version)
