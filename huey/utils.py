from collections import namedtuple
import calendar
import contextlib
import datetime
import os
import sys
import threading
import time
import warnings
try:
    import fcntl
except ImportError:
    fcntl = None

from huey.signals import SIGNAL_STATUS


if sys.version_info < (3, 12):
    utcnow = datetime.datetime.utcnow
else:
    def utcnow():
        return (datetime.datetime
                .now(datetime.timezone.utc)
                .replace(tzinfo=None))


Error = namedtuple('Error', ('metadata',))


class TaskStatus(object):
    """
    Per-attempt status notification emitted by the worker when the Huey
    instance is configured with ``status_notifications=True``.

    The notification allows consumers to independently verify, for a single
    attempt at executing a task:

    * ``status`` - the execution conclusion (``success`` or ``error``).
    * ``result_state`` - whether the result is readable (``stored``), was
      intentionally not stored (``not-stored``), or could not be saved
      (``error``).
    * ``successor_state`` - whether the ``on_complete`` successor was actually
      enqueued (``enqueued``), does not exist or was never reached (``none``),
      or could not be enqueued (``error``).

    The notification is emitted in the worker process itself; the message
    body never passes through the queue or result-store.
    """
    SUCCESS = 'success'
    ERROR = 'error'

    RESULT_STORED = 'stored'
    RESULT_NOT_STORED = 'not-stored'
    RESULT_ERROR = 'error'

    SUCCESSOR_NONE = 'none'
    SUCCESSOR_ENQUEUED = 'enqueued'
    SUCCESSOR_ERROR = 'error'

    def __init__(self, task, timestamp):
        self.task_id = task.id
        self.attempt = task.attempts
        self.timestamp = timestamp
        self.status = None
        self.error = None
        self.result_state = self.RESULT_NOT_STORED
        self.successor_state = self.SUCCESSOR_NONE

    @property
    def ok(self):
        return (self.status == self.SUCCESS and
                self.result_state != self.RESULT_ERROR and
                self.successor_state != self.SUCCESSOR_ERROR)

    def __repr__(self):
        return ('<TaskStatus: %s attempt=%s status=%s result=%s '
                'successor=%s>' % (self.task_id, self.attempt, self.status,
                                   self.result_state, self.successor_state))


class StatusTracker(object):
    """
    Consumer-side helper that tracks the most recent :py:class:`TaskStatus`
    for each task id. Notifications belonging to older attempts that arrive
    late (e.g. emitted by another worker) will not overwrite the latest
    status recorded for the task.
    """
    def __init__(self, huey):
        self.huey = huey
        self._statuses = {}
        huey.signal(SIGNAL_STATUS)(self.handle_status)

    def handle_status(self, signal, task, status):
        current = self._statuses.get(status.task_id)
        if current is None or status.attempt > current.attempt:
            self._statuses[status.task_id] = status

    def get(self, task_id, default=None):
        return self._statuses.get(task_id, default)

    def __contains__(self, task_id):
        return task_id in self._statuses

    def close(self):
        self.huey.disconnect_signal(self.handle_status, SIGNAL_STATUS)


class _Skipped(object):
    def __repr__(self):
        return 'SKIPPED'
    def __reduce__(self):
        return 'SKIPPED'

SKIPPED = _Skipped()

ChordConfig = namedtuple('ChordConfig', ('cid', 'size', 'idx', 'callback'))


def load_class(s):
    path, klass = s.rsplit('.', 1)
    __import__(path)
    mod = sys.modules[path]
    return getattr(mod, klass)


def is_naive(dt):
    """
    Determines if a given datetime.datetime is naive.
    The concept is defined in Python's docs:
    http://docs.python.org/library/datetime.html#datetime.tzinfo
    Assuming value.tzinfo is either None or a proper datetime.tzinfo,
    value.utcoffset() implements the appropriate logic.
    """
    return dt.utcoffset() is None


def make_naive(dt):
    """
    Makes an aware datetime.datetime naive in local time zone.
    """
    tt = dt.utctimetuple()
    ts = calendar.timegm(tt)
    local_tt = time.localtime(ts)
    return datetime.datetime(*local_tt[:6])


def aware_to_utc(dt):
    """
    Converts an aware datetime.datetime in UTC time zone.
    """
    return dt.astimezone(datetime.timezone.utc).replace(tzinfo=None)


def local_to_utc(dt):
    """
    Converts a naive local datetime.datetime in UTC time zone.
    """
    return datetime.datetime(*time.gmtime(time.mktime(dt.timetuple()))[:6])


def normalize_expire_time(expires, utc=True):
    if isinstance(expires, datetime.datetime):
        return normalize_time(eta=expires, utc=utc)
    return normalize_time(delay=expires, utc=utc)


def normalize_time(eta=None, delay=None, utc=True):
    if (delay is None) == (eta is None):
        raise ValueError('Specify either an eta (datetime) or delay (seconds)')
    elif delay is not None:
        method = (utc and utcnow or
                  datetime.datetime.now)
        if not isinstance(delay, datetime.timedelta):
            delay = datetime.timedelta(seconds=delay)
        return method() + delay
    elif not isinstance(eta, datetime.datetime):
        raise ValueError('eta must be a datetime instance')
    else:
        has_tz = not is_naive(eta)
        if utc:
            if not has_tz:
                eta = local_to_utc(eta)
            else:
                eta = aware_to_utc(eta)
        elif has_tz:
            # Convert TZ-aware into naive localtime.
            eta = make_naive(eta)
        return eta


def encode(s):
    if isinstance(s, bytes):
        return s
    elif isinstance(s, str):
        return s.encode('utf8')
    elif s is not None:
        return str(s).encode('utf8')


class FileLock(object):
    def __init__(self, filename):
        if fcntl is None:
            warnings.warn('FileLock not supported on this platform. Please '
                          'use a different storage implementation.')
        self.filename = filename
        # Each thread flocks its own fd. A shared fd is clobbered under
        # thread contention, leaking the flock and deadlocking every process.
        self._local = threading.local()

        dirname = os.path.dirname(filename)
        if not os.path.exists(dirname):
            os.makedirs(dirname)

    def acquire(self):
        flags = os.O_CREAT | os.O_TRUNC | os.O_RDWR
        self._local.fd = fd = os.open(self.filename, flags)
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)

    def release(self):
        fd = getattr(self._local, 'fd', None)
        if fd is not None:
            self._local.fd = None
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.release()


@contextlib.contextmanager
def noop_context():
    yield
