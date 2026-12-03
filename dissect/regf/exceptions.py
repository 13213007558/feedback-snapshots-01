from __future__ import annotations


class Error(Exception):
    pass


class RegistryKeyNotFoundError(Error):
    pass


class RegistryValueNotFoundError(Error):
    pass


class ValueInterpretationError(Error):
    """A registered registry value was read but could not be interpreted.

    The error carries the work-order correlation coordinates so a raised
    failure can be matched back to the same :class:`AccessRecord` and the
    original exception (for example a ``UnicodeDecodeError`` encountered
    after concatenating BigData segment cells).
    """

    def __init__(
        self,
        message: str,
        *,
        access_id: str | None = None,
        stage: str | None = None,
        type_id: int | None = None,
    ) -> None:
        super().__init__(message)
        self.access_id = access_id
        self.stage = stage
        self.type_id = type_id
