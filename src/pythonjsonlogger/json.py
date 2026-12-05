"""JSON formatter using the standard library's `json` for encoding.

Module contains the `JsonFormatter` and a custom `JsonEncoder` which supports a greater
variety of types.
"""

### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
import datetime
import json
from typing import Any
from collections.abc import Callable
import warnings

## Application
from . import core
from . import defaults as d
from .exception import EncoderApprovalError


### CLASSES
### ============================================================================
class JsonEncoder(json.JSONEncoder):
    """A custom encoder extending [json.JSONEncoder](https://docs.python.org/3/library/json.html#json.JSONEncoder)"""

    def default(self, o: Any) -> Any:
        if d.use_datetime_any(o):
            return self.format_datetime_obj(o)

        if d.use_exception_default(o):
            return d.exception_default(o)

        if d.use_traceback_default(o):
            return d.traceback_default(o)

        if d.use_enum_default(o):
            return d.enum_default(o)

        if d.use_bytes_default(o):
            return d.bytes_default(o)

        if d.use_dataclass_default(o):
            return d.dataclass_default(o)

        if d.use_type_default(o):
            return d.type_default(o)

        try:
            return super().default(o)
        except TypeError:
            return d.unknown_default(o)

    def format_datetime_obj(self, o: datetime.time | datetime.date | datetime.datetime) -> str:
        """Format datetime objects found in `self.default`

        This allows subclasses to change the datetime format without understanding the
        internals of the default method.
        """
        return d.datetime_any(o)


class JsonFormatter(core.BaseJsonFormatter):
    """JSON formatter using the standard library's [`json`](https://docs.python.org/3/library/json.html) for encoding"""

    def __init__(
        self,
        *args,
        json_default: Callable | None = None,
        json_encoder: Callable | None = None,
        json_serializer: Callable = json.dumps,
        json_indent: int | str | None = None,
        json_ensure_ascii: bool = True,
        encoder_approval: core.EncoderApproval | None = None,
        **kwargs,
    ) -> None:
        """
        Args:
            args: see [BaseJsonFormatter][pythonjsonlogger.core.BaseJsonFormatter]
            json_default: a function for encoding non-standard objects
            json_encoder: custom JSON encoder
            json_serializer: a [`json.dumps`](https://docs.python.org/3/library/json.html#json.dumps)-compatible callable
                that will be used to serialize the log record.
            json_indent: indent parameter for the `json_serializer`
            json_ensure_ascii: `ensure_ascii` parameter for the `json_serializer`
            encoder_approval: an approved encoder configuration enforced for every
                serialization. When the approved encoder is unavailable serialization
                raises `EncoderApprovalError` instead of using another encoder.
            kwargs: see [BaseJsonFormatter][pythonjsonlogger.core.BaseJsonFormatter]

        *Changed in 4.3.0*: added `encoder_approval`.
        """
        super().__init__(*args, **kwargs)

        self.json_default = json_default
        self.json_encoder = json_encoder
        self.json_serializer = json_serializer
        self.json_indent = json_indent
        self.json_ensure_ascii = json_ensure_ascii
        if not self.json_encoder and not self.json_default:
            self.json_encoder = JsonEncoder

        if encoder_approval is not None:
            self.set_encoder_approval(encoder_approval)
        return

    def jsonify_log_record(self, log_data: core.LogData) -> str:
        """Returns a json string of the log data."""
        return self.json_serializer(
            log_data,
            default=self.json_default,
            cls=self.json_encoder,
            indent=self.json_indent,
            ensure_ascii=self.json_ensure_ascii,
        )

    ## Encoder Approval Methods
    ## -------------------------------------------------------------------------
    def _format_approval_arguments(self, approval: core.EncoderApproval) -> dict[str, Any]:
        """Return the formatter's own encoder arguments for an approval to inherit."""
        return {
            "default": self.json_default,
            "cls": self.json_encoder,
            "indent": self.json_indent,
            "ensure_ascii": self.json_ensure_ascii,
        }

    def _approved_serializer(
        self, approval: core.EncoderApproval
    ) -> tuple[Callable, dict[str, Any]]:
        """Resolve the approved backend to the callable used for serialization.

        The approved serializer for the standard library is the formatter's own
        `json_serializer`; backend packages are resolved here so the approval is
        checked against what will actually be called, without mutating the shared
        approval object.
        """
        backend = approval.backend
        if backend == "json":
            return (
                approval.serializer if approval.serializer is not None else self.json_serializer,
                {},
            )

        if approval.serializer is not None:
            return approval.serializer, {}

        default = approval.default if approval.default is not core.UNSET else self.json_default
        if backend == "orjson":
            from .orjson import serialize_log_data  # pylint: disable=import-outside-toplevel

            indent = approval.indent if approval.indent is not core.UNSET else self.json_indent
            return serialize_log_data, {"json_default": default, "json_indent": bool(indent)}
        if backend == "msgspec":
            from .msgspec import serialize_log_data  # pylint: disable=import-outside-toplevel

            return serialize_log_data, {"json_default": default}

        raise EncoderApprovalError(approval)

    def jsonify_with_approval(self, log_data: core.LogData, approval: core.EncoderApproval) -> str:
        """Serialize with the approved encoder, refusing when it is unavailable."""
        approval.ensure_available()
        serializer, backend_kwargs = self._approved_serializer(approval)

        arguments = dict(approval.serializer_kwargs)
        arguments.update(backend_kwargs)
        if approval.backend == "json":
            arguments = approval.serialization_arguments(
                {**arguments, **self._format_approval_arguments(approval)}
            )
        else:
            arguments = approval.serialization_arguments(arguments)
        return serializer(log_data, **arguments)


### DEPRECATED COMPATIBILITY
### ============================================================================
def __getattr__(name: str):
    if name == "RESERVED_ATTRS":
        warnings.warn(
            "RESERVED_ATTRS has been moved to pythonjsonlogger.core",
            DeprecationWarning,
        )
        return core.RESERVED_ATTRS
    raise AttributeError(f"module {__name__} has no attribute {name}")
