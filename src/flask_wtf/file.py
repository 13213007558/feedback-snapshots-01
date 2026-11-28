from collections import abc
from io import BytesIO
from io import SEEK_END

from werkzeug.datastructures import FileStorage
from wtforms import FileField as _FileField
from wtforms import MultipleFileField as _MultipleFileField
from wtforms.validators import DataRequired
from wtforms.validators import StopValidation
from wtforms.validators import ValidationError


class FileField(_FileField):
    """Werkzeug-aware subclass of :class:`wtforms.fields.FileField`."""

    def process_formdata(self, valuelist):
        valuelist = (x for x in valuelist if isinstance(x, FileStorage) and x)
        data = next(valuelist, None)

        if data is not None:
            self.data = data
        else:
            self.raw_data = ()


class MultipleFileField(_MultipleFileField):
    """Werkzeug-aware subclass of :class:`wtforms.fields.MultipleFileField`.

    .. versionadded:: 1.2.0
    """

    def process_formdata(self, valuelist):
        valuelist = (x for x in valuelist if isinstance(x, FileStorage) and x)
        data = list(valuelist) or None

        if data is not None:
            self.data = data
        else:
            self.raw_data = ()


class FileRequired(DataRequired):
    """Validates that the uploaded files(s) is a Werkzeug
    :class:`~werkzeug.datastructures.FileStorage` object.

    :param message: error message

    You can also use the synonym ``file_required``.
    """

    def __call__(self, form, field):
        field_data = [field.data] if not isinstance(field.data, list) else field.data
        if not (
            all(isinstance(x, FileStorage) and x for x in field_data) and field_data
        ):
            raise StopValidation(
                self.message or field.gettext("This field is required.")
            )


file_required = FileRequired


class FileAllowed:
    """Validates that the uploaded file(s) is allowed by a given list of
    extensions or a Flask-Uploads :class:`~flaskext.uploads.UploadSet`.

    :param upload_set: A list of extensions or an
        :class:`~flaskext.uploads.UploadSet`
    :param message: error message

    You can also use the synonym ``file_allowed``.
    """

    def __init__(self, upload_set, message=None):
        self.upload_set = upload_set
        self.message = message

    def __call__(self, form, field):
        field_data = [field.data] if not isinstance(field.data, list) else field.data
        if not (
            all(isinstance(x, FileStorage) and x for x in field_data) and field_data
        ):
            return

        filenames = [f.filename.lower() for f in field_data]

        for filename in filenames:
            if isinstance(self.upload_set, abc.Iterable):
                if any(filename.endswith("." + x) for x in self.upload_set):
                    continue

                raise StopValidation(
                    self.message
                    or field.gettext(
                        "File does not have an approved extension: {extensions}"
                    ).format(extensions=", ".join(self.upload_set))
                )

            if not self.upload_set.file_allowed(field_data, filename):
                raise StopValidation(
                    self.message
                    or field.gettext("File does not have an approved extension.")
                )


file_allowed = FileAllowed


class FileSize:
    """Validates that the uploaded file(s) is within a minimum and maximum
    file size (set in bytes).

    :param min_size: minimum allowed file size (in bytes). Defaults to 0 bytes.
    :param max_size: maximum allowed file size (in bytes).
    :param message: error message

    You can also use the synonym ``file_size``.
    """

    def __init__(self, max_size, min_size=0, message=None):
        self.min_size = min_size
        self.max_size = max_size
        self.message = message

    def __call__(self, form, field):
        field_data = [field.data] if not isinstance(field.data, list) else field.data
        if not (
            all(isinstance(x, FileStorage) and x for x in field_data) and field_data
        ):
            return

        for f in field_data:
            if isinstance(f.stream, BytesIO):
                file_size = f.getbuffer().nbytes
            elif f.seekable():
                file_size = f.seek(0, SEEK_END)
                f.seek(0)
            else:
                raise TypeError(
                    f"File stream {type(f.stream).__name__} is not seekable. "
                    "FileSize validator requires seekable streams."
                )

            if (file_size < self.min_size) or (file_size > self.max_size):
                # the file is too small or too big => validation failure
                raise ValidationError(
                    self.message
                    or field.gettext(
                        f"File must be between {self.min_size}"
                        f" and {self.max_size} bytes."
                    )
                )


file_size = FileSize


class UploadIssue:
    """A filename-free description of one rejected item in an upload batch.

    This is the shareable part of a batch validation outcome: the page only
    receives the submitted ``position``, a machine-readable ``category``,
    and whether the client may ``retry``. The uploaded filename is never
    stored in this object.

    ``position`` is the zero-based position of the attachment in the
    submitted field. Form-level limits use ``position=None``.

    .. versionadded:: 1.4.0
    """

    __slots__ = ("position", "category", "retryable")

    def __init__(self, position, category, retryable=True):
        self.position = position
        self.category = category
        self.retryable = retryable

    def as_dict(self):
        """Return the shareable view: position, category and retryable."""
        return {
            "position": self.position,
            "category": self.category,
            "retryable": self.retryable,
        }

    def __eq__(self, other):
        if not isinstance(other, UploadIssue):
            return NotImplemented

        return (
            self.position == other.position
            and self.category == other.category
            and self.retryable == other.retryable
        )

    def __repr__(self):
        return (
            f"UploadIssue(position={self.position!r},"
            f" category={self.category!r}, retryable={self.retryable!r})"
        )


class UploadBatchResult:
    """Outcome of a :class:`FileBatch` validation run.

    The result is attached to the field as ``field.batch_result`` whether
    validation passes or fails. It deliberately has two views:

    -   :meth:`public` is safe to render in a page, return in a response, or
        include in error debugging output. It contains only submission
        positions, categories and retryable flags, never filenames.
    -   :meth:`log_records` is the internal view for controlled,
        application-side logging or reconciliation. It maps every input
        position to its original filename, the number of bytes buffered for
        storage, and the source offset the bytes start at. Do not send it to
        the client.

    ``files`` holds the buffered :class:`~werkzeug.datastructures.FileStorage`
    objects ready for storage when validation passed, otherwise ``None``.
    ``committed`` is ``True`` only when a configured storage callable ran and
    returned, which happens at most once after every per-file and aggregate
    check has passed.

    .. versionadded:: 1.4.0
    """

    __slots__ = ("issues", "_records", "files", "committed")

    def __init__(self, issues, records, files, committed):
        self.issues = list(issues)
        self._records = list(records)
        self.files = files
        self.committed = committed

    @property
    def ok(self):
        """``True`` when no per-file or form-level issue was found."""
        return not self.issues

    def __bool__(self):
        return self.ok

    def public(self):
        """Return shareable issues: position, category and retryable only."""
        return [issue.as_dict() for issue in self.issues]

    def log_records(self):
        """Return internal records, keyed by input position.

        Form-level (aggregate) conclusions appear as entries whose
        ``position`` and ``filename`` are ``None``.
        """
        return [dict(record) for record in self._records]

    def __repr__(self):
        return (
            f"UploadBatchResult(ok={self.ok}, issues={len(self.issues)},"
            f" committed={self.committed})"
        )


def _buffer_stream(stream):
    """Read the bytes a batch validation run defines for later storage.

    Returns ``(data, offset)``. Seekable streams (including ones that were
    already partially read) are rewound first, so storage receives the
    complete file starting at offset ``0``. Forward-only streams cannot be
    rewound, so storage receives exactly the remaining segment starting at
    their current position.
    """
    if isinstance(stream, BytesIO):
        return stream.getvalue(), 0

    seekable = getattr(stream, "seekable", None)

    if seekable is not None and seekable():
        stream.seek(0)
        return stream.read(), 0

    offset = 0

    try:
        offset = stream.tell()
    except (AttributeError, OSError, ValueError):
        pass

    return stream.read(), offset


def _buffered_copy(source, data):
    headers = source.headers
    return FileStorage(
        stream=BytesIO(data),
        filename=source.filename,
        name=source.name,
        content_type=source.content_type,
        content_length=len(data),
        headers=headers,
    )


class FileBatch:
    """Validate a batch of uploads with per-file rules and form-level limits.

    Unlike :class:`FileAllowed` and :class:`FileSize`, which only check each
    file on its own, this validator separates per-file rules (``allowed``,
    ``min_size``, ``max_size``) from form-level aggregate limits
    (``max_count``, ``max_total_size``) and reports them with distinct
    categories. Per-file issues use ``extension``, ``size`` or ``read`` and
    the submitted position; aggregate issues use ``count`` or ``total_size``
    and ``position=None``.

    Every stream is buffered before any conclusion is reached, so the bytes
    later handed to storage are well defined. Seekable streams are rewound
    and stored in full, even if they were partially read before. Forward-only
    streams contribute exactly their remaining segment. The optional
    ``storage`` callable is invoked at most once, with the complete list of
    buffered files, only after every check has passed, so the batch is never
    partially committed before the aggregate conclusion is known.

    The raised :class:`~wtforms.validators.ValidationError` message, field
    errors, response view, and ``repr`` output refer to files by submission
    position only. Filenames are exposed solely through
    :meth:`UploadBatchResult.log_records` for controlled logging.

    Existing validators and forms that do not opt in are unaffected.

    :param allowed: iterable of allowed extensions (without dot), or ``None``
        to skip the per-file extension check.
    :param max_size: per-file maximum size in bytes, or ``None`` for no limit.
    :param min_size: per-file minimum size in bytes. Defaults to 0.
    :param max_count: maximum number of files in the batch, or ``None`` for
        no limit. Checked before any stream is read.
    :param max_total_size: maximum combined buffered size in bytes, or
        ``None`` for no limit.
    :param storage: callable receiving the list of buffered
        :class:`~werkzeug.datastructures.FileStorage` objects. It is invoked
        once only when the whole batch is accepted.
    :param message: error message overriding the default. It is shown to the
        client, so it must not contain filenames.

    .. versionadded:: 1.4.0
    """

    def __init__(
        self,
        allowed=None,
        max_size=None,
        min_size=0,
        max_count=None,
        max_total_size=None,
        storage=None,
        message=None,
    ):
        self.allowed = allowed
        self.max_size = max_size
        self.min_size = min_size
        self.max_count = max_count
        self.max_total_size = max_total_size
        self.storage = storage
        self.message = message

    def __call__(self, form, field):
        field_data = field.data if isinstance(field.data, list) else [field.data]
        field_data = [x for x in field_data if isinstance(x, FileStorage) and x]

        if not field_data:
            self._finish(field, [], [], [], committed=False)
            return

        issues = []
        records = []

        if self.max_count is not None and len(field_data) > self.max_count:
            issues.append(UploadIssue(None, "count"))

            for position, item in enumerate(field_data):
                records.append(self._record(position, item, None, None, None))

            records.append(self._form_record("count", total_size=None))
            self._finish(field, issues, records, [], committed=False, reject=True)

        buffered = []
        total_size = 0

        for position, item in enumerate(field_data):
            try:
                data, offset = _buffer_stream(item.stream)
            except Exception:
                issues.append(UploadIssue(position, "read", retryable=False))
                records.append(self._record(position, item, None, "read", None))
                continue

            size = len(data)
            total_size += size
            category = self._check_file(item, size)

            if category is not None:
                issues.append(UploadIssue(position, category))

            records.append(self._record(position, item, size, category, offset))
            buffered.append((item, data))

        if self.max_total_size is not None and total_size > self.max_total_size:
            issues.append(UploadIssue(None, "total_size"))
            records.append(self._form_record("total_size", total_size=total_size))

        if issues:
            self._finish(field, issues, records, None, committed=False, reject=True)

        files = [_buffered_copy(item, data) for item, data in buffered]
        committed = False

        if self.storage is not None and files:
            self.storage(files)
            committed = True

            for item in files:
                item.stream.seek(0)

        self._finish(field, [], records, files, committed=committed)

    def _finish(self, field, issues, records, files, committed, reject=False):
        if reject:
            field.data = None
            field.raw_data = ()
        elif files:
            field.data = files

        result = UploadBatchResult(issues, records, files, committed)
        field.batch_result = result

        if reject:
            raise ValidationError(self.message or self._default_message(field, issues))

    def _check_file(self, item, size):
        if self.allowed is not None:
            filename = (item.filename or "").lower()

            if not any(filename.endswith("." + ext) for ext in self.allowed):
                return "extension"

        if size < self.min_size or (self.max_size is not None and size > self.max_size):
            return "size"

        return None

    @staticmethod
    def _record(position, item, size, category, offset):
        return {
            "position": position,
            "filename": item.filename,
            "size": size,
            "offset": offset,
            "category": category,
            "retryable": None if category is None else category != "read",
        }

    @staticmethod
    def _form_record(category, total_size):
        return {
            "position": None,
            "filename": None,
            "size": total_size,
            "offset": None,
            "category": category,
            "retryable": True,
        }

    @staticmethod
    def _default_message(field, issues):
        parts = []

        for issue in issues:
            if issue.position is None:
                parts.append(f"the form ({issue.category})")
            else:
                parts.append(f"file at position {issue.position} ({issue.category})")

        rejected = field.gettext("Upload rejected for")
        return f"{rejected} {', '.join(parts)}."


file_batch = FileBatch
