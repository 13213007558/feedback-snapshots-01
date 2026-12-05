"""Core functionality shared by all JSON loggers"""

### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
from datetime import datetime, timezone
import logging
import re
import string
import sys
from typing import TypeAlias, Any, Literal
from collections.abc import Callable, Container, Mapping, Sequence

## Installed

## Application
from . import utils
from .exception import EncoderApprovalError


### CONSTANTS
### ============================================================================
RESERVED_ATTRS: list[str] = [
    "args",
    "asctime",
    "created",
    "exc_info",
    "exc_text",
    "filename",
    "funcName",
    "levelname",
    "levelno",
    "lineno",
    "module",
    "msecs",
    "message",
    "msg",
    "name",
    "pathname",
    "process",
    "processName",
    "relativeCreated",
    "stack_info",
    "thread",
    "threadName",
]
"""Default reserved attributes.

These come from the [default attributes of `LogRecord` objects](http://docs.python.org/library/logging.html#logrecord-attributes).

Note:
    Although considered a constant, this list is dependent on the Python version due to
    different `LogRecord` objects having different attributes in different Python versions.

*Changed in 3.0*: `RESERVED_ATTRS` is now `list[str]` instead of `tuple[str, ...]`.
"""

if sys.version_info >= (3, 12):
    # taskName added in python 3.12
    RESERVED_ATTRS.append("taskName")
    RESERVED_ATTRS.sort()


STYLE_STRING_TEMPLATE_REGEX = re.compile(
    r"\$(?:\$|\{(?P<braced>.+?)\}|(?P<named>[_a-z][_a-z0-9]*))", re.IGNORECASE
)  # $ style
STYLE_PERCENT_REGEX = re.compile(r"%(?:%|\((?P<named>.+?)\))", re.IGNORECASE)  # % style

APPROVED_ENCODER_REQUIREMENTS: dict[EncoderBackend | str, tuple[str, ...]] = {
    "json": (),
    "orjson": ("orjson",),
    "msgspec": ("msgspec",),
}
"""Optional packages each approved encoder backend needs at serialization time.

*New in 4.3.0*
"""

## Type Aliases
## -----------------------------------------------------------------------------
LogData: TypeAlias = dict[str, Any]
"""Type alias

*Changed in 4.0*: renamed from `LogRecord` to `LogData`
"""

EncoderBackend: TypeAlias = Literal["json", "orjson", "msgspec"]
"""The JSON encoder backend an approval refers to.

*New in 4.3.0*
"""


class _Unset:
    """Sentinel denoting an [`EncoderApproval`][pythonjsonlogger.core.EncoderApproval] argument
    that inherits the formatter's value."""

    def __bool__(self) -> bool:
        return False

    def __repr__(self) -> str:
        return "UNSET"


UNSET = _Unset()
"""Sentinel used by [`EncoderApproval`][pythonjsonlogger.core.EncoderApproval].

*New in 4.3.0*
"""


### FUNCTIONS
### ============================================================================
def merge_record_extra(
    record: logging.LogRecord,
    target: dict[Any, Any],
    reserved: Container[str],
    rename_fields: dict[str, str] | None = None,
) -> dict[Any, Any]:
    """
    Merges extra attributes from LogRecord object into target dictionary

    Args:
        record: logging.LogRecord
        target: dict to update
        reserved: dict or list with reserved keys to skip
        rename_fields: an optional dict, used to rename field names in the output.
            e.g. Rename `levelname` to `log.level`: `{'levelname': 'log.level'}`

    *Changed in 3.1*: `reserved` is now `Container[str]`.
    """
    if rename_fields is None:
        rename_fields = {}
    record_dict = record.__dict__
    for key in record_dict:
        if key in reserved:
            continue
        # this allows to have numeric keys
        # an exact str check is faster than hasattr() for the common case
        if type(key) is str:  # pylint: disable=unidiomatic-typecheck
            if key.startswith("_"):
                continue
        elif hasattr(key, "startswith") and key.startswith("_"):
            continue
        target[rename_fields.get(key, key)] = record_dict[key]
    return target


### CLASSES
### ============================================================================
class EncoderApproval:
    """An approved JSON encoder configuration for the final serialization step.

    An approval binds the encoder backend and its arguments to the formatter. The
    approval is checked on every serialization attempt: if the approved backend is
    not importable, serialization raises [`EncoderApprovalError`][pythonjsonlogger.exception.EncoderApprovalError]
    instead of falling back to another encoder.

    Leave an argument as [`UNSET`][pythonjsonlogger.core.UNSET] to inherit the
    formatter's corresponding argument; set it (including `None`) to prescribe it.

    Attributes:
        backend: the JSON encoder backend this approval refers to.
        label: a human-readable name for the approval.
        serializer: an optional final callable used for serialization.
        serializer_kwargs: keyword arguments passed to the serializer.
        encoder: an optional encoder class passed to the serializer.
        default: an optional `default` callable passed to the serializer.
        indent: the `indent` argument passed to the serializer.
        ensure_ascii: the `ensure_ascii` argument passed to the serializer.
        available: an optional predicate checked before every serialization.

    *New in 4.3.0*
    """

    __slots__ = (
        "backend",
        "label",
        "serializer",
        "serializer_kwargs",
        "encoder",
        "default",
        "indent",
        "ensure_ascii",
        "available",
    )

    def __init__(
        self,
        backend: EncoderBackend | str = "json",
        *,
        label: str | None = None,
        serializer: Callable | None = None,
        serializer_kwargs: Mapping[str, Any] | None = None,
        encoder: Callable | None | object = UNSET,
        default: Callable | None | object = UNSET,
        indent: int | str | None | object = UNSET,
        ensure_ascii: bool | object = UNSET,
        available: Callable[[], bool] | None = None,
    ) -> None:
        """
        Args:
            backend: the JSON encoder backend that is approved.
            label: a human-readable name for this approval.
            serializer: an optional callable used to serialize a `LogData` mapping.
            serializer_kwargs: extra keyword arguments for `serializer`.
            encoder: an optional encoder class handed to `serializer`.
            default: an optional `default` callable handed to `serializer`.
            indent: the `indent` argument handed to `serializer`.
            ensure_ascii: the `ensure_ascii` argument handed to `serializer`.
            available: an optional predicate checked before every serialization; when
                it returns `False` the approved encoder is treated as unavailable.

        *New in 4.3.0*
        """
        self.backend = backend
        self.label = label
        self.serializer = serializer
        self.serializer_kwargs = dict(serializer_kwargs or {})
        self.encoder = encoder
        self.default = default
        self.indent = indent
        self.ensure_ascii = ensure_ascii
        self.available = available
        return

    def __repr__(self) -> str:
        return f"<EncoderApproval {self.label or self.backend!r}>"

    def missing_packages(self) -> tuple[str, ...]:
        """Return the approved backend's required packages that are unavailable.

        Returns:
            The import names that are not available, or an empty tuple when usable.
        """
        requirements = APPROVED_ENCODER_REQUIREMENTS.get(str(self.backend))
        if requirements is None:
            return ()
        return tuple(name for name in requirements if not utils.package_is_available(name))

    def ensure_available(self) -> None:
        """Raise `EncoderApprovalError` when the approved encoder cannot be used.

        Raises:
            EncoderApprovalError: If a required package is unavailable, the
                `available` predicate refuses the approval, or another component of
                the approved configuration is not callable.
        """
        missing = self.missing_packages()
        if missing:
            raise EncoderApprovalError(self, missing=missing, label=self.label)
        if self.available is not None:
            if not callable(self.available):
                raise EncoderApprovalError(self, label=self.label or f"{self.backend} available")
            if not self.available():
                raise EncoderApprovalError(self, label=self.label)
        for name in ("serializer", "encoder", "default"):
            value = getattr(self, name)
            if value is not None and value is not UNSET and not callable(value):
                raise EncoderApprovalError(
                    self, missing=(), label=self.label or f"{self.backend} {name}"
                )
        return

    def serialization_arguments(self, inherited: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Build the keyword arguments used for the final serialization call.

        Explicit approval arguments take precedence over `inherited` formatter
        arguments, so the formatter cannot silently substitute its own encoder.
        Arguments left as [`UNSET`][pythonjsonlogger.core.UNSET] inherit from
        `inherited`.

        Args:
            inherited: formatter-level arguments used for fields the approval does
                not prescribe.

        Returns:
            Keyword arguments to pass to the approved serializer.
        """
        arguments = dict(inherited or {})
        if self.encoder is not UNSET:
            arguments["cls"] = self.encoder
        if self.default is not UNSET:
            arguments["default"] = self.default
        if self.indent is not UNSET:
            arguments["indent"] = self.indent
        if self.ensure_ascii is not UNSET:
            arguments["ensure_ascii"] = self.ensure_ascii
        arguments.update(self.serializer_kwargs)
        return arguments


class BaseJsonFormatter(logging.Formatter):
    """Base class for all formatters

    Must not be used directly.

    *New in 3.1*
    """

    _style: logging.PercentStyle | str  # type: ignore[assignment]

    ## Parent Methods
    ## -------------------------------------------------------------------------
    # pylint: disable=too-many-arguments,super-init-not-called
    def __init__(
        self,
        fmt: str | Sequence[str] | None = None,
        datefmt: str | None = None,
        style: str = "%",
        validate: bool = True,
        *,
        prefix: str = "",
        rename_fields: dict[str, str] | None = None,
        rename_fields_keep_missing: bool = False,
        static_fields: dict[str, Any] | None = None,
        reserved_attrs: Sequence[str] | None = None,
        timestamp: bool | str = False,
        defaults: dict[str, Any] | None = None,
        exc_info_as_array: bool = False,
        stack_info_as_array: bool = False,
    ) -> None:
        """
        Args:
            fmt: String format or `Sequence` of field names of fields to log.
            datefmt: format to use when formatting `asctime` field
            style: how to extract log fields from `fmt`. Ignored if `fmt` is a `Sequence[str]`.
            validate: validate `fmt` against style, if implementing a custom `style` you
                must set this to `False`. Ignored if `fmt` is a `Sequence[str]`.
            defaults: a dictionary containing default fields that are added before all other fields and
                may be overridden. The supplied fields are still subject to `rename_fields`.
            prefix: an optional string prefix added at the beginning of
                the formatted string
            rename_fields: an optional dict, used to rename field names in the output.
                Rename `message` to `@message`: `{'message': '@message'}`
            rename_fields_keep_missing: When renaming fields, include missing fields in the output.
            static_fields: an optional dict, used to add fields with static values to all logs
            reserved_attrs: an optional list of fields that will be skipped when
                outputting json log record. Pass a list or tuple, not a string.
                Defaults to [all log record attributes][pythonjsonlogger.core.RESERVED_ATTRS].
            timestamp: an optional string/boolean field to add a timestamp when
                outputting the json log record. If string is passed, timestamp will be added
                to log record using string as key. If True boolean is passed, timestamp key
                will be "timestamp". Defaults to False/off.
            exc_info_as_array: break the exc_info into a list of lines based on line breaks,
                including cached exception text in records received over a transport.
            stack_info_as_array: break the stack_info into a list of lines based on line breaks.

        *Changed in 3.1*:

        - you can now use custom values for style by setting validate to `False`.
          The value is stored in `self._style` as a string. The `parse` method will need to be
          overridden in order to support the new style.
        - Renaming fields now preserves the order that fields were added in and avoids adding
          missing fields. The original behaviour, missing fields have a value of `None`, is still
          available by setting `rename_fields_keep_missing` to `True`.

        *Changed in 3.2*: `defaults` argument is no longer ignored.

        *Added in 3.3*: `exc_info_as_array` and `stack_info_as_array` options are added.

        *Added in 4.0*:

        - `fmt` now supports comma separated lists (`style=","`). Note that this style is specific
          to `python-json-logger` and thus care should be taken to not to pass this format to other
          logging Formatter implementations.
        - `fmt` now supports sequences of strings (e.g. lists and tuples) of field names.
        """
        ## logging.Formatter compatibility
        ## ---------------------------------------------------------------------
        if fmt is None or isinstance(fmt, str):
            if style in logging._STYLES:
                _style = logging._STYLES[style][0](fmt)  # type: ignore[operator]
                if validate:
                    _style.validate()
                self._style = _style
                self._fmt = _style._fmt

            elif style == "," or not validate:
                self._style = style
                self._fmt = fmt
                # TODO: Validate comma format

            else:
                raise ValueError("Style must be one of: '%{$,'")

            self._required_fields = self.parse()

        # Note: we do this check second as string is still a Sequence[str]
        elif isinstance(fmt, Sequence):
            self._style = "__sequence__"
            self._fmt = str(fmt)
            self._required_fields = list(fmt)

        self.datefmt = datefmt

        ## JSON Logging specific
        ## ---------------------------------------------------------------------
        self.prefix = prefix

        # Recreate these dicts so DictConfigurator `ext://` / `cfg://` prefixes
        # are converted (ConvertingDict only converts on `__getitem__`) and so
        # later mutation of the caller's dict cannot change formatter state.
        # For more details see: https://github.com/nhairs/python-json-logger/pull/45
        self.rename_fields = (
            {key: rename_fields[key] for key in rename_fields} if rename_fields is not None else {}
        )
        self.static_fields = (
            {key: static_fields[key] for key in static_fields} if static_fields is not None else {}
        )
        self.defaults = {key: defaults[key] for key in defaults} if defaults is not None else {}

        self.rename_fields_keep_missing = rename_fields_keep_missing
        if reserved_attrs is None:
            reserved_attrs = RESERVED_ATTRS
        elif isinstance(reserved_attrs, str):
            raise TypeError("reserved_attrs must be a sequence of field names, not a string")
        self.reserved_attrs = set(reserved_attrs)
        self.timestamp = timestamp

        self._skip_fields = set(self._required_fields)
        self._skip_fields.update(self.reserved_attrs)
        self.exc_info_as_array = exc_info_as_array
        self.stack_info_as_array = stack_info_as_array
        self.encoder_approval: EncoderApproval | None = None
        return

    def usesTime(self) -> bool:
        """Return whether the parsed format fields include `asctime`."""
        return "asctime" in self._required_fields

    def format(self, record: logging.LogRecord) -> str:
        """Formats a log record and serializes to json

        When `record.msg` is a `dict`, adding `exc_info` and `stack_info` does not
        modify the caller's dict.

        Args:
            record: the record to format

        *Changed in 4.2.0*: a `dict` `record.msg` is copied instead of modified
        in place.
        """
        message_dict: dict[str, Any] = {}
        # TODO: logging.LogRecord.msg and logging.LogRecord.message in typeshed
        #        are always type of str. We shouldn't need to override that.
        if isinstance(record.msg, dict):
            message_dict = record.msg.copy()
            record.message = ""
        else:
            record.message = record.getMessage()

        # only format time if needed
        if "asctime" in self._required_fields:
            record.asctime = self.formatTime(record, self.datefmt)

        # Display formatted exception, but allow overriding it in the
        # user-supplied dict.
        if record.exc_info and not message_dict.get("exc_info"):
            message_dict["exc_info"] = self.formatException(record.exc_info)
        if not message_dict.get("exc_info") and record.exc_text:
            message_dict["exc_info"] = (
                record.exc_text.splitlines() if self.exc_info_as_array else record.exc_text
            )

        # Display formatted record of stack frames
        # default format is a string returned from :func:`traceback.print_stack`
        if record.stack_info and not message_dict.get("stack_info"):
            message_dict["stack_info"] = self.formatStack(record.stack_info)

        log_data: LogData = {}
        self.add_fields(log_data, record, message_dict)
        log_data = self.process_log_record(log_data)

        return self.serialize_log_record(log_data)

    ## Encoder Approval Methods
    ## -------------------------------------------------------------------------
    def set_encoder_approval(self, approval: EncoderApproval | None) -> None:
        """Bind an approved encoder configuration to this formatter.

        The approval is checked immediately and again before every serialization.
        Passing `None` removes the approval and restores the formatter's own encoder
        selection.

        Args:
            approval: the approval to enforce, or `None` to clear it.

        Raises:
            EncoderApprovalError: If the approval cannot currently be used.

        *New in 4.3.0*
        """
        if approval is not None:
            approval.ensure_available()
        self.encoder_approval = approval
        return

    def get_encoder_approval(self) -> EncoderApproval | None:
        """Return the encoder approval bound to this formatter, if any.

        *New in 4.3.0*
        """
        return self.encoder_approval

    def _format_approval_arguments(self, approval: EncoderApproval) -> dict[str, Any]:
        """Return formatter-supplied arguments that an approval may inherit."""
        return {}

    def jsonify_with_approval(self, log_data: LogData, approval: EncoderApproval) -> str:
        """Serialize `log_data` using the approved encoder or refuse explicitly.

        The approval is re-checked on every call, so a formatter that keeps working
        never silently falls back to another encoder when the approved one becomes
        unavailable.

        Args:
            log_data: the data to serialize.
            approval: the approval to enforce for this call.

        Raises:
            EncoderApprovalError: If the approved encoder is unavailable.

        *New in 4.3.0*
        """
        approval.ensure_available()
        if approval.serializer is None:
            raise EncoderApprovalError(approval, label=approval.label or "serializer")
        arguments = approval.serialization_arguments({})
        return approval.serializer(log_data, **arguments)

    ## JSON Formatter Specific Methods
    ## -------------------------------------------------------------------------
    def parse(self) -> list[str]:
        """Parses format string looking for substitutions

        This method is responsible for returning a list of fields (as strings)
        to include in all log messages.

        You can support custom styles by overriding this method.

        Returns:
            list of fields to be extracted and serialized
        """
        if self._fmt is None:
            return []

        if isinstance(self._style, str):
            if self._style == "__sequence__":
                raise RuntimeError("Must not call parse when fmt is a sequence of strings")

            if self._style == ",":
                return [field.strip() for field in self._fmt.split(",") if field.strip()]

            raise ValueError(f"Style {self._style!r} is not supported")

        if isinstance(self._style, logging.StringTemplateStyle):
            # String templates support both ${name} and $name, and $$ is an escaped literal
            return [
                match.group("braced") or match.group("named")
                for match in STYLE_STRING_TEMPLATE_REGEX.finditer(self._fmt)
                if match.group("braced") or match.group("named")
            ]

        if isinstance(self._style, logging.StrFormatStyle):
            return [
                field_name
                for _, field_name, _, _ in string.Formatter().parse(self._fmt)
                if field_name
            ]

        if isinstance(self._style, logging.PercentStyle):
            # PercentStyle is parent class of StringTemplateStyle and StrFormatStyle
            # so it must be checked last.
            return [
                match.group("named")
                for match in STYLE_PERCENT_REGEX.finditer(self._fmt)
                if match.group("named")
            ]

        raise ValueError(f"Style {self._style!r} is not supported")

    def serialize_log_record(self, log_data: LogData) -> str:
        """Returns the final representation of the data to be logged

        Args:
            log_data: the data

        *Changed in 4.0*: `log_record` renamed to `log_data`

        *Changed in 4.3.0*: when an encoder approval is bound, serialization goes
        through [`jsonify_with_approval`][pythonjsonlogger.core.BaseJsonFormatter.jsonify_with_approval]
        and refuses explicitly if the approved encoder is unavailable.
        """
        approval = self.encoder_approval
        if approval is None:
            return self.prefix + self.jsonify_log_record(log_data)
        return self.prefix + self.jsonify_with_approval(log_data, approval)

    def add_fields(
        self,
        log_data: dict[str, Any],
        record: logging.LogRecord,
        message_dict: dict[str, Any],
    ) -> None:
        """Extract fields from a LogRecord for logging

        This method can be overridden to implement custom logic for adding fields.

        Args:
            log_data: data that will be logged
            record: the record to extract data from
            message_dict: dictionary that was logged instead of a message. e.g
                `logger.info({"is_this_message_dict": True})`

        *Changed in 4.0*: `log_record` renamed to `log_data`
        """
        for field in self.defaults:
            log_data[self._get_rename(field)] = self.defaults[field]

        for field in self._required_fields:
            log_data[self._get_rename(field)] = record.__dict__.get(field)

        for data_dict in [self.static_fields, message_dict]:
            for key, value in data_dict.items():
                log_data[self._get_rename(key)] = value

        merge_record_extra(
            record,
            log_data,
            reserved=self._skip_fields,
            rename_fields=self.rename_fields,
        )

        if self.timestamp:
            key = self.timestamp if isinstance(self.timestamp, str) else "timestamp"
            log_data[self._get_rename(key)] = datetime.fromtimestamp(
                record.created, tz=timezone.utc
            )

        if self.rename_fields_keep_missing:
            for field in self.rename_fields.values():
                if field not in log_data:
                    log_data[field] = None
        return

    def _get_rename(self, key: str) -> str:
        return self.rename_fields.get(key, key)

    # Child Methods
    # ..........................................................................
    def jsonify_log_record(self, log_data: LogData) -> str:
        """Convert the log data into a JSON string.

        Child classes MUST override this method.

        Args:
            log_data: the data to serialize

        *Changed in 4.0*: `log_record` renamed to `log_data`
        """
        raise NotImplementedError()

    def process_log_record(self, log_data: LogData) -> LogData:
        """Custom processing of the data to be logged.

        Child classes can override this method to alter the log record before it
        is serialized.

        Args:
            log_data: incoming data

        *Changed in 4.0*: `log_record` renamed to `log_data`
        """
        return log_data

    def formatException(self, ei) -> str | list[str]:  # type: ignore[override]
        """Format and return the specified exception information.

        If exc_info_as_array is set to True, This method returns an array of strings.
        """
        exception_info_str = super().formatException(ei)
        return exception_info_str.splitlines() if self.exc_info_as_array else exception_info_str

    def formatStack(self, stack_info) -> str | list[str]:  # type: ignore[override]
        """Format and return the specified stack information.

        If stack_info_as_array is set to True, This method returns an array of strings.
        """
        stack_info_str = super().formatStack(stack_info)
        return stack_info_str.splitlines() if self.stack_info_as_array else stack_info_str
