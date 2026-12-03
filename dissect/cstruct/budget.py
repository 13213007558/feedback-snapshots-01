from __future__ import annotations

from typing import TYPE_CHECKING, Any

from dissect.cstruct.exception import ReadError

if TYPE_CHECKING:
    from dissect.cstruct.types.structure import Structure

# Context key under which the active :class:`ReadBudget` travels through the (nested) ``_read`` calls.
# The angle brackets make it an invalid C identifier, so it can never collide with a structure field name.
BUDGET_CONTEXT_KEY = "<read-budget>"


class ReadBudget:
    """A reusable, explainable work budget for a single read.

    A unit of work is one attempt to read a field of a structure. The same budget is shared with nested
    structure reads through the read context, so a nested field counts against the budget of the call that
    started the read.

    Args:
        limit: The maximum number of field reads. ``None`` means unlimited, keeping the default behavior.
    """

    def __init__(self, limit: int | None):
        self.limit = limit
        self.used = 0

    def __repr__(self) -> str:
        return f"<ReadBudget used={self.used} limit={self.limit} remaining={self.remaining}>"

    @property
    def remaining(self) -> int | None:
        """The amount of work left, or ``None`` if the budget is unlimited."""
        if self.limit is None:
            return None
        return self.limit - self.used

    def charge(self, amount: int = 1) -> bool:
        """Reserve ``amount`` units of work, returning whether they fit in the budget.

        A charge that doesn't fit is not applied, so the same budget can be handed to another read, e.g.
        :meth:`StructureMetaType.resume_read`, after the stream was rewound to the stopped field.
        """
        if self.limit is None:
            return True

        if self.used + amount > self.limit:
            return False

        self.used += amount
        return True


class BudgetExceeded(ReadError):
    """Raised when a read can't fit the next field in the remaining budget.

    The stream is left positioned at the start of the field that wasn't read, so the read can be resumed
    from there with a fresh budget.

    Args:
        budget: The budget that was exhausted.
        field_name: The name of the field that couldn't be read.
        stream_offset: The stream offset at which that field starts.
        partial: The structure read so far, with unread fields set to their type's default value.
    """

    def __init__(self, budget: ReadBudget, field_name: str, stream_offset: int, partial: Structure):
        self.budget = budget
        self.field_name = field_name
        self.stream_offset = stream_offset
        self.partial = partial
        super().__init__(
            f"Read budget of {budget.limit} field(s) exhausted at field {field_name!r} "
            f"(stream offset {stream_offset}, used {budget.used})"
        )


def coerce_budget(budget: ReadBudget | int | None) -> ReadBudget | None:
    """Normalize a budget argument to a :class:`ReadBudget`, leaving unlimited reads as ``None``."""
    if budget is None or isinstance(budget, ReadBudget):
        return budget

    if isinstance(budget, bool) or not isinstance(budget, int):
        raise TypeError("budget must be a ReadBudget, an int or None")

    if budget < 0:
        raise ValueError("budget must not be negative")

    return ReadBudget(budget)


def budget_of(context: dict[str, Any] | None) -> ReadBudget | None:
    """Return the budget of a read context, if any."""
    return context.get(BUDGET_CONTEXT_KEY) if context else None
