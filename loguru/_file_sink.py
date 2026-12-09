import asyncio
import datetime
import decimal
import glob
import numbers
import os
import queue
import shutil
import string
import threading
from functools import partial
from stat import ST_DEV, ST_INO

from . import _string_parsers as string_parsers
from ._ctime_functions import get_ctime, set_ctime
from ._datetime import aware_now


def generate_rename_path(root, ext, creation_time):
    creation_datetime = datetime.datetime.fromtimestamp(creation_time)
    date = FileDateFormatter(creation_datetime)

    renamed_path = "{}.{}{}".format(root, date, ext)
    counter = 1

    while os.path.exists(renamed_path):
        counter += 1
        renamed_path = "{}.{}.{}{}".format(root, date, counter, ext)

    return renamed_path


def rename_file(path_in, path_out):
    try:
        os.rename(path_in, path_out)
    except OSError as error:
        raise OSError(
            "Could not rename log file {!r} to {!r}.\n"
            "Another handler or process may be using the same file and caused a "
            "conflict.\n"
            "Make sure no two active handlers were added with the same filename pattern (the "
            "'{{time}}' field is not an effective differentiator): rotation, retention and "
            "compression procedures may otherwise rename or delete each other's files.\n"
            "A common cause is logger configuration being inadvertently repeated in spawned child "
            "processes or Gunicorn workers.\n".format(path_in, path_out)
        ) from error


def remove_file(path):
    try:
        os.remove(path)
    except OSError as error:
        raise OSError(
            "Could not delete log file {!r}.\n"
            "Another handler or process may be using the same file and caused a "
            "conflict.\n"
            "Make sure no two active handlers were added with the same filename pattern (the "
            "'{{time}}' field is not an effective differentiator): rotation, retention and "
            "compression procedures may otherwise rename or delete each other's files.\n"
            "A common cause is logger configuration being inadvertently repeated in spawned child "
            "processes or Gunicorn workers.\n".format(path)
        ) from error


def remove_file_quietly(path):
    try:
        os.remove(path)
    except OSError:
        pass


class FileDateFormatter:
    def __init__(self, datetime=None):
        self.datetime = datetime or aware_now()

    def __format__(self, spec):
        if not spec:
            spec = "%Y-%m-%d_%H-%M-%S_%f"
        return self.datetime.__format__(spec)


class Compression:
    @staticmethod
    def add_compress(path_in, path_out, opener, **kwargs):
        with opener(path_out, **kwargs) as f_comp:
            f_comp.add(path_in, os.path.basename(path_in))

    @staticmethod
    def write_compress(path_in, path_out, opener, **kwargs):
        with opener(path_out, **kwargs) as f_comp:
            f_comp.write(path_in, os.path.basename(path_in))

    @staticmethod
    def copy_compress(path_in, path_out, opener, **kwargs):
        with open(path_in, "rb") as f_in:
            with opener(path_out, **kwargs) as f_out:
                shutil.copyfileobj(f_in, f_out)

    @staticmethod
    def compression(path_in, ext, compress_function):
        path_out = "{}{}".format(path_in, ext)

        if os.path.exists(path_out):
            creation_time = get_ctime(path_out)
            root, ext_before = os.path.splitext(path_in)
            renamed_path = generate_rename_path(root, ext_before + ext, creation_time)
            rename_file(path_out, renamed_path)

        # The archive is first written to a temporary file and then atomically moved to
        # its final name. A partially written archive is therefore never visible at the
        # destination, and the rotated file is left untouched if compression fails or is
        # interrupted, so already logged records remain available in the directory.
        dirname, basename = os.path.split(path_out)
        path_tmp = os.path.join(dirname, "." + basename + ".tmp")

        try:
            compress_function(path_in, path_tmp)
        except Exception:
            remove_file_quietly(path_tmp)
            raise

        try:
            creation_time = get_ctime(path_tmp)
        except OSError:
            creation_time = None
        os.replace(path_tmp, path_out)
        if creation_time is not None:
            set_ctime(path_out, creation_time)
        remove_file(path_in)


class Retention:
    @staticmethod
    def retention_count(logs, number):
        def key_log(log):
            return (-os.stat(log).st_mtime, log)

        for log in sorted(logs, key=key_log)[number:]:
            remove_file(log)

    @staticmethod
    def retention_age(logs, seconds):
        t = datetime.datetime.now().timestamp()
        for log in logs:
            if os.stat(log).st_mtime <= t - seconds:
                remove_file(log)


class Rotation:
    @staticmethod
    def forward_day(t):
        return t + datetime.timedelta(days=1)

    @staticmethod
    def forward_weekday(t, weekday):
        days = (weekday - t.weekday()) % 7 or 7
        return t + datetime.timedelta(days=days)

    @staticmethod
    def forward_interval(t, interval):
        return t + interval

    @staticmethod
    def rotation_size(message, file, size_limit):
        file.seek(0, 2)
        return file.tell() + len(message) > size_limit

    class RotationTime:
        def __init__(self, step_forward, time_target=None, day_target=None):
            self._step_forward = step_forward
            self._time_target = time_target
            self._day_target = day_target
            self._limit = None

        def __call__(self, message, file):
            record_time = message.record["time"]

            if self._limit is None:
                filepath = os.path.realpath(file.name)
                creation_time = get_ctime(filepath)
                set_ctime(filepath, creation_time)
                start_time = datetime.datetime.fromtimestamp(
                    creation_time, tz=datetime.timezone.utc
                )

                if self._time_target is None:
                    limit = start_time.astimezone(record_time.tzinfo).replace(tzinfo=None)
                    limit = self._step_forward(limit)
                else:
                    tzinfo = (
                        record_time.tzinfo
                        if self._time_target.tzinfo is None
                        else self._time_target.tzinfo
                    )
                    limit = start_time.astimezone(tzinfo).replace(
                        hour=self._time_target.hour,
                        minute=self._time_target.minute,
                        second=self._time_target.second,
                        microsecond=self._time_target.microsecond,
                    )

                    if self._day_target is not None and limit.weekday() != self._day_target:
                        limit = Rotation.forward_weekday(limit, self._day_target)

                    if limit <= start_time:
                        limit = self._step_forward(limit)

                    if self._time_target.tzinfo is None:
                        limit = limit.replace(tzinfo=None)

                self._limit = limit

            if self._limit.tzinfo is None:
                record_time = record_time.replace(tzinfo=None)

            if record_time >= self._limit:
                while self._limit <= record_time:
                    self._limit = self._step_forward(self._limit)
                return True
            return False

    class RotationGroup:
        def __init__(self, rotations) -> None:
            self._rotations = rotations

        def __call__(self, message, file) -> bool:
            # Don't early exit: all conditions must be evaluated as they have desired side-effects.
            should_rotate = False
            for rotation in self._rotations:
                if rotation(message, file):
                    should_rotate = True
            return should_rotate


class FileSink:
    def __init__(
        self,
        path,
        *,
        rotation=None,
        retention=None,
        compression=None,
        delay=False,
        watch=False,
        mode="a",
        buffering=1,
        encoding="utf8",
        **kwargs
    ):
        self.encoding = encoding

        self._kwargs = {**kwargs, "mode": mode, "buffering": buffering, "encoding": self.encoding}
        self._path = str(path)

        self._glob_patterns = self._make_glob_patterns(self._path)
        self._rotation_function = self._make_rotation_function(rotation)
        self._retention_function = self._make_retention_function(retention)
        self._compression_function = self._make_compression_function(compression)

        self._file = None
        self._file_path = None

        self._watch = watch
        self._file_dev = -1
        self._file_ino = -1

        self._init_worker()

        if not delay:
            path = self._create_path()
            self._create_dirs(path)
            self._create_file(path)

    def _init_worker(self):
        self._worker_lock = threading.Lock()
        self._worker_queue = queue.Queue()
        self._worker_thread = None
        self._worker_stopping = threading.Event()
        self._worker_pid = None
        self._pending_events = set()
        self._sticky_error = None

    def write(self, message):
        if self._file is None:
            path = self._create_path()
            self._create_dirs(path)
            self._create_file(path)

        if self._watch:
            self._reopen_if_needed()

        if self._rotation_function is not None and self._rotation_function(message, self._file):
            self._terminate_file(is_rotating=True)

        self._file.write(message)

        # Errors of background compression and retention tasks are propagated here, so
        # that they can be caught or logged as usual without delaying the write itself.
        self._propagate_background_error()

    def stop(self):
        if self._watch:
            self._reopen_if_needed()

        self._terminate_file(is_rotating=False)
        self._stop_worker()
        self._propagate_background_error()

    def tasks_to_complete(self):
        with self._worker_lock:
            events = [event for event in self._pending_events if not event.is_set()]
        return [self._wait_for_event(event) for event in events]

    @staticmethod
    async def _wait_for_event(event):
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, event.wait)

    def _create_path(self):
        path = self._path.format_map({"time": FileDateFormatter()})
        return os.path.abspath(path)

    def _create_dirs(self, path):
        dirname = os.path.dirname(path)
        os.makedirs(dirname, exist_ok=True)

    def _create_file(self, path):
        self._file = open(path, **self._kwargs)
        self._file_path = path

        if self._watch:
            fileno = self._file.fileno()
            result = os.fstat(fileno)
            self._file_dev = result[ST_DEV]
            self._file_ino = result[ST_INO]

    def _close_file(self):
        self._file.flush()
        self._file.close()

        self._file = None
        self._file_path = None
        self._file_dev = -1
        self._file_ino = -1

    def _reopen_if_needed(self):
        # Implemented based on standard library:
        # https://github.com/python/cpython/blob/cb589d1b/Lib/logging/handlers.py#L486
        if not self._file:
            return

        filepath = self._file_path

        try:
            result = os.stat(filepath)
        except FileNotFoundError:
            result = None

        if not result or result[ST_DEV] != self._file_dev or result[ST_INO] != self._file_ino:
            self._close_file()
            self._create_dirs(filepath)
            self._create_file(filepath)

    def _terminate_file(self, *, is_rotating=False):
        old_path = self._file_path

        if self._file is not None:
            self._close_file()

        if is_rotating:
            new_path = self._create_path()
            self._create_dirs(new_path)

            if new_path == old_path:
                creation_time = get_ctime(old_path)
                root, ext = os.path.splitext(old_path)
                renamed_path = generate_rename_path(root, ext, creation_time)
                rename_file(old_path, renamed_path)
                old_path = renamed_path

        if is_rotating or self._rotation_function is None:
            # Compression and retention are delegated to a background worker so that
            # logging is not delayed while the possibly slow procedures are executed.
            if self._compression_function is not None and old_path is not None:
                self._schedule_task(("compression", old_path))

            if self._retention_function is not None:
                # The file about to become active is excluded, as if retention was
                # applied before its creation.
                excluded_path = new_path if is_rotating else None
                self._schedule_task(("retention", excluded_path))

        if is_rotating:
            self._create_file(new_path)
            set_ctime(new_path, datetime.datetime.now().timestamp())

    def _schedule_task(self, task):
        event = threading.Event()
        with self._worker_lock:
            self._ensure_worker_locked()
            self._pending_events.add(event)
            self._worker_queue.put((task, event, 0.05))

    def _ensure_worker_locked(self):
        pid = os.getpid()
        if self._worker_pid is not None and self._worker_pid != pid:
            # The process was forked: the worker thread does not exist in the child
            # process, pending tasks are left to be processed by the parent.
            self._worker_queue = queue.Queue()
            self._worker_stopping = threading.Event()
            self._worker_thread = None
            self._pending_events = set()
        self._worker_pid = pid
        if self._worker_thread is None:
            self._worker_stopping.clear()
            self._worker_thread = threading.Thread(
                target=self._work, daemon=True, name="loguru-file-sink-%d" % id(self)
            )
            self._worker_thread.start()

    def _work(self):
        while True:
            item = self._worker_queue.get()
            if item is None:
                return
            task, event, delay = item
            self._run_task(task, event, delay)

    def _run_task(self, task, event, delay):
        kind, path = task
        try:
            if kind == "compression":
                self._compression_function(path)
            else:
                self._execute_retention(path)
        except Exception as error:
            self._record_error(error)
            if self._worker_stopping.is_set():
                self._finish_task(event)
            else:
                # The task is re-scheduled so that a transient failure (for example a
                # file temporarily locked by another process) does not permanently
                # prevent compression or retention from being applied.
                timer = threading.Timer(
                    delay, self._reschedule_task, args=(task, event, min(delay * 2, 1.0))
                )
                timer.daemon = True
                timer.start()
        else:
            self._finish_task(event)

    def _reschedule_task(self, task, event, delay):
        with self._worker_lock:
            stopping = self._worker_stopping.is_set()
            if not stopping:
                self._worker_queue.put((task, event, delay))
        if stopping:
            self._finish_task(event)

    def _finish_task(self, event):
        with self._worker_lock:
            self._pending_events.discard(event)
        event.set()

    def _stop_worker(self):
        with self._worker_lock:
            thread = self._worker_thread
            if thread is not None:
                self._worker_stopping.set()

        if thread is None:
            return

        self._worker_queue.put(None)
        thread.join()

        with self._worker_lock:
            self._worker_thread = None

        # Tasks whose retry was scheduled just before the stop are abandoned, but the
        # timers in charge of re-scheduling them might still be running.
        while True:
            with self._worker_lock:
                pending = [event for event in self._pending_events if not event.is_set()]
            if not pending:
                break
            for event in pending:
                event.wait()

    def _execute_retention(self, excluded_path):
        current_path = self._file_path
        logs = set()
        for pattern in self._glob_patterns:
            for file in glob.glob(pattern):
                if not os.path.isfile(file):
                    continue
                absolute = os.path.abspath(file)
                if absolute != excluded_path and absolute != current_path:
                    logs.add(file)
        self._retention_function(list(logs))

    def _record_error(self, error):
        with self._worker_lock:
            if self._sticky_error is None:
                self._sticky_error = error

    def _propagate_background_error(self):
        with self._worker_lock:
            error = self._sticky_error
            self._sticky_error = None
        if error is not None:
            raise error

    @staticmethod
    def _make_glob_patterns(path):
        formatter = string.Formatter()
        tokens = formatter.parse(path)
        escaped = "".join(glob.escape(text) + "*" * (name is not None) for text, name, *_ in tokens)

        root, ext = os.path.splitext(escaped)

        if not ext:
            return [escaped, escaped + ".*"]

        return [escaped, escaped + ".*", root + ".*" + ext, root + ".*" + ext + ".*"]

    @staticmethod
    def _make_rotation_function(rotation):
        if rotation is None:
            return None
        if isinstance(rotation, (list, tuple, set)):
            if len(rotation) == 0:
                raise ValueError("Must provide at least one rotation condition")
            return Rotation.RotationGroup(
                [FileSink._make_rotation_function(rot) for rot in rotation]
            )
        if isinstance(rotation, str):
            size = string_parsers.parse_size(rotation)
            if size is not None:
                return FileSink._make_rotation_function(size)
            interval = string_parsers.parse_duration(rotation)
            if interval is not None:
                return FileSink._make_rotation_function(interval)
            frequency = string_parsers.parse_frequency(rotation)
            if frequency is not None:
                return Rotation.RotationTime(frequency)
            daytime = string_parsers.parse_daytime(rotation)
            if daytime is not None:
                day, time = daytime
                if day is None:
                    return FileSink._make_rotation_function(time)
                if time is None:
                    time = datetime.time(0, 0, 0)
                step_forward = partial(Rotation.forward_weekday, weekday=day)
                return Rotation.RotationTime(step_forward, time, day)
            raise ValueError("Cannot parse rotation from: '%s'" % rotation)
        if isinstance(rotation, bool):
            raise TypeError(
                "Invalid rotation, it should be a size, a time, a timedelta, or a callable, "
                "not a bool (True would rotate at 1 byte)"
            )
        if isinstance(rotation, (numbers.Real, decimal.Decimal)):
            return partial(Rotation.rotation_size, size_limit=rotation)
        if isinstance(rotation, datetime.time):
            return Rotation.RotationTime(Rotation.forward_day, rotation)
        if isinstance(rotation, datetime.timedelta):
            step_forward = partial(Rotation.forward_interval, interval=rotation)
            return Rotation.RotationTime(step_forward)
        if callable(rotation):
            return rotation
        raise TypeError("Cannot infer rotation for objects of type: '%s'" % type(rotation).__name__)

    @staticmethod
    def _make_retention_function(retention):
        if retention is None:
            return None
        if isinstance(retention, str):
            interval = string_parsers.parse_duration(retention)
            if interval is None:
                raise ValueError("Cannot parse retention from: '%s'" % retention)
            return FileSink._make_retention_function(interval)
        if isinstance(retention, bool):
            raise TypeError(
                "Invalid retention, it should be a count, a timedelta, or a callable, "
                "not a bool (True would keep 1 file)"
            )
        if isinstance(retention, int):
            return partial(Retention.retention_count, number=retention)
        if isinstance(retention, datetime.timedelta):
            return partial(Retention.retention_age, seconds=retention.total_seconds())
        if callable(retention):
            return retention
        raise TypeError(
            "Cannot infer retention for objects of type: '%s'" % type(retention).__name__
        )

    @staticmethod
    def _make_compression_function(compression):
        if compression is None:
            return None
        if isinstance(compression, str):
            ext = compression.strip().lstrip(".")

            if ext == "gz":
                import gzip

                compress = partial(Compression.copy_compress, opener=gzip.open, mode="wb")
            elif ext == "bz2":
                import bz2

                compress = partial(Compression.copy_compress, opener=bz2.open, mode="wb")

            elif ext == "xz":
                import lzma

                compress = partial(
                    Compression.copy_compress, opener=lzma.open, mode="wb", format=lzma.FORMAT_XZ
                )

            elif ext == "lzma":
                import lzma

                compress = partial(
                    Compression.copy_compress, opener=lzma.open, mode="wb", format=lzma.FORMAT_ALONE
                )
            elif ext == "tar":
                import tarfile

                compress = partial(Compression.add_compress, opener=tarfile.open, mode="w:")
            elif ext == "tar.gz":
                import gzip
                import tarfile

                compress = partial(Compression.add_compress, opener=tarfile.open, mode="w:gz")
            elif ext == "tar.bz2":
                import bz2
                import tarfile

                compress = partial(Compression.add_compress, opener=tarfile.open, mode="w:bz2")

            elif ext == "tar.xz":
                import lzma
                import tarfile

                compress = partial(Compression.add_compress, opener=tarfile.open, mode="w:xz")
            elif ext == "zip":
                import zipfile

                compress = partial(
                    Compression.write_compress,
                    opener=zipfile.ZipFile,
                    mode="w",
                    compression=zipfile.ZIP_DEFLATED,
                )
            else:
                raise ValueError("Invalid compression format: '%s'" % ext)

            return partial(Compression.compression, ext="." + ext, compress_function=compress)
        if callable(compression):
            return compression
        raise TypeError(
            "Cannot infer compression for objects of type: '%s'" % type(compression).__name__
        )

    def __getstate__(self):
        state = self.__dict__.copy()
        state["_worker_lock"] = None
        state["_worker_queue"] = None
        state["_worker_thread"] = None
        state["_worker_stopping"] = None
        state["_pending_events"] = None
        return state

    def __setstate__(self, state):
        self.__dict__.update(state)
        self._init_worker()
