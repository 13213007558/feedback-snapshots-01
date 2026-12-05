"""JSON Formatter using [orjson](https://github.com/ijl/orjson)"""

### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
from typing import Any
from collections.abc import Callable

## Installed

## Application
from . import core
from . import defaults as d
from .exception import EncoderApprovalError
from .utils import package_is_available

# We import orjson after checking it is available
package_is_available("orjson", throw_error=True)
import orjson  # pylint: disable=wrong-import-position,wrong-import-order


### FUNCTIONS
### ============================================================================
def orjson_default(obj: Any) -> Any:
    """orjson default encoder function for non-standard types"""
    if d.use_exception_default(obj):
        return d.exception_default(obj)
    if d.use_traceback_default(obj):
        return d.traceback_default(obj)
    if d.use_bytes_default(obj):
        return d.bytes_default(obj)
    if d.use_enum_default(obj):
        return d.enum_default(obj)
    if d.use_type_default(obj):
        return d.type_default(obj)
    return d.unknown_default(obj)


def serialize_log_data(
    log_data: core.LogData,
    *,
    json_default: Callable | None = orjson_default,
    json_indent: bool = False,
) -> str:
    """Serialize `log_data` with orjson using the supplied encoder arguments.

    Args:
        log_data: the data to serialize.
        json_default: a function for encoding non-standard objects.
        json_indent: indent the output by two spaces.

    Returns:
        The serialized JSON string.

    *New in 4.3.0*
    """
    opt = orjson.OPT_NON_STR_KEYS
    if json_indent:
        opt |= orjson.OPT_INDENT_2
    return orjson.dumps(log_data, default=json_default, option=opt).decode("utf8")


### CLASSES
### ============================================================================
class OrjsonFormatter(core.BaseJsonFormatter):
    """JSON formatter using [orjson](https://github.com/ijl/orjson) for encoding."""

    def __init__(
        self,
        *args,
        json_default: Callable | None = orjson_default,
        json_indent: bool = False,
        **kwargs,
    ) -> None:
        """
        Args:
            args: see [BaseJsonFormatter][pythonjsonlogger.core.BaseJsonFormatter]
            json_default: a function for encoding non-standard objects
            json_indent: indent output with 2 spaces.
            kwargs: see [BaseJsonFormatter][pythonjsonlogger.core.BaseJsonFormatter]
        """
        super().__init__(*args, **kwargs)

        self.json_default = json_default
        self.json_indent = json_indent
        return

    def jsonify_log_record(self, log_data: core.LogData) -> str:
        """Returns a json string of the log data."""
        return serialize_log_data(
            log_data, json_default=self.json_default, json_indent=self.json_indent
        )

    ## Encoder Approval Methods
    ## -------------------------------------------------------------------------
    def jsonify_with_approval(self, log_data: core.LogData, approval: core.EncoderApproval) -> str:
        """Serialize with the approved encoder, refusing when it is unavailable."""
        approval.ensure_available()
        if approval.serializer is not None:
            serializer, inherited = approval.serializer, {}
        elif approval.backend == "orjson":
            default = approval.default if approval.default is not core.UNSET else self.json_default
            indent = approval.indent if approval.indent is not core.UNSET else self.json_indent
            serializer, inherited = serialize_log_data, {
                "json_default": default,
                "json_indent": bool(indent),
            }
        else:
            raise EncoderApprovalError(approval)
        arguments = approval.serialization_arguments(inherited)
        return serializer(log_data, **arguments)
