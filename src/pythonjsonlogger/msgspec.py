"""JSON Formatter using [`msgspec`](https://github.com/jcrist/msgspec)"""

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

# We import msgspec after checking it is available
package_is_available("msgspec", throw_error=True)
import msgspec.json  # pylint: disable=wrong-import-position,wrong-import-order


### FUNCTIONS
### ============================================================================
def msgspec_default(obj: Any) -> Any:
    """msgspec default encoder function for non-standard types"""
    if d.use_exception_default(obj):
        return d.exception_default(obj)
    if d.use_traceback_default(obj):
        return d.traceback_default(obj)
    if d.use_enum_default(obj):
        return d.enum_default(obj)
    if d.use_type_default(obj):
        return d.type_default(obj)
    return d.unknown_default(obj)


def serialize_log_data(
    log_data: core.LogData,
    *,
    json_default: Callable | None = msgspec_default,
) -> str:
    """Serialize `log_data` with msgspec using the supplied encoder arguments.

    Args:
        log_data: the data to serialize.
        json_default: a function for encoding non-standard objects.

    Returns:
        The serialized JSON string.

    *New in 4.3.0*
    """
    return msgspec.json.Encoder(enc_hook=json_default).encode(log_data).decode("utf8")


### CLASSES
### ============================================================================
class MsgspecFormatter(core.BaseJsonFormatter):
    """JSON formatter using [`msgspec.json.Encoder`](https://jcristharif.com/msgspec/api.html#msgspec.json.Encoder) for encoding."""

    def __init__(
        self,
        *args,
        json_default: Callable | None = msgspec_default,
        **kwargs,
    ) -> None:
        """
        Args:
            args: see [BaseJsonFormatter][pythonjsonlogger.core.BaseJsonFormatter]
            json_default: a function for encoding non-standard objects
            kwargs: see [BaseJsonFormatter][pythonjsonlogger.core.BaseJsonFormatter]
        """
        super().__init__(*args, **kwargs)

        self.json_default = json_default
        self._encoder = msgspec.json.Encoder(enc_hook=self.json_default)
        return

    def jsonify_log_record(self, log_data: core.LogData) -> str:
        """Returns a json string of the log data."""
        return self._encoder.encode(log_data).decode("utf8")

    ## Encoder Approval Methods
    ## -------------------------------------------------------------------------
    def jsonify_with_approval(self, log_data: core.LogData, approval: core.EncoderApproval) -> str:
        """Serialize with the approved encoder, refusing when it is unavailable."""
        approval.ensure_available()
        if approval.serializer is not None:
            serializer, inherited = approval.serializer, {}
        elif approval.backend == "msgspec":
            serializer, inherited = self._encoder.encode, {}
        else:
            raise EncoderApprovalError(approval)
        arguments = approval.serialization_arguments(inherited)
        return serializer(log_data, **arguments)
