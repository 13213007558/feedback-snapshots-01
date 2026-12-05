### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
from collections.abc import Sequence

## Installed

## Application


### CLASSES
### ============================================================================
class PythonJsonLoggerError(Exception):
    "Generic base clas for all Python JSON Logger exceptions"


class MissingPackageError(ImportError, PythonJsonLoggerError):
    "A required package is missing"

    def __init__(self, name: str, extras_name: str | None = None) -> None:
        msg = f"The {name!r} package is required but could not be found."
        if extras_name is not None:
            msg += f" It can be installed using 'python-json-logger[{extras_name}]'."
        super().__init__(msg)
        return


class EncoderApprovalError(PythonJsonLoggerError):
    "The approved JSON encoder is not available or cannot be used"

    def __init__(
        self, encoder: object, *, missing: Sequence[str] = (), label: str | None = None
    ) -> None:
        """Record which approval was refused and why.

        Args:
            encoder: The approved encoder or encoder configuration that is unusable.
            missing: The optional package names that were found to be unavailable.
            label: A human-readable name for the approved encoder configuration.
        """
        self.encoder = encoder
        self.missing = tuple(missing)
        name = (
            label
            or getattr(encoder, "label", None)
            or getattr(encoder, "backend", None)
            or getattr(encoder, "__name__", None)
            or repr(encoder)
        )
        msg = f"The approved JSON encoder {name!r} is not available."
        if self.missing:
            msg += f" Missing packages: {', '.join(self.missing)}."
        super().__init__(msg)
        return
