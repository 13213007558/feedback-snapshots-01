"""Persistent model used by the undo-plan scenario matrix."""

from persistent import Persistent


class LabRecord(Persistent):
    """A tiny persistent object carrying a mutable value and a label."""

    def __init__(self, value: str, label: str = "") -> None:
        self.value = value
        self.label = label

    def __repr__(self) -> str:
        return f"LabRecord(value={self.value!r}, label={self.label!r})"
