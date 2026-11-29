"""Structured, locatable validation errors.

A :class:`ValidationReport` collects every problem found in a document instead
of raising on the first one. Each :class:`Problem` records a machine readable
code, a human readable message and, when PyYAML could attribute the issue to a
source location, the file name plus a 1-based line/column.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List, Optional


@dataclass
class Problem:
    """A single admission failure with an optional source location."""

    code: str
    message: str
    file: Optional[str] = None
    line: Optional[int] = None
    column: Optional[int] = None
    tag: Optional[str] = None

    @classmethod
    def from_mark(cls, code: str, message: str, mark: Any,
                  file: Optional[str] = None, tag: Optional[str] = None) -> "Problem":
        """Build a problem from a ``yaml.Mark`` (line/column are 0-based)."""
        location_file = file
        line = None
        column = None
        if mark is not None:
            location_file = location_file or getattr(mark, "name", None)
            line = getattr(mark, "line", None)
            column = getattr(mark, "column", None)
            if line is not None:
                line += 1
            if column is not None:
                column += 1
        return cls(code=code, message=message, file=location_file,
                   line=line, column=column, tag=tag)

    def location(self) -> str:
        parts = []
        if self.file:
            parts.append(self.file)
        if self.line is not None:
            parts.append(f"line {self.line}")
        if self.column is not None:
            parts.append(f"column {self.column}")
        return ", ".join(parts) if parts else "<unknown location>"

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "tag": self.tag,
        }

    def __str__(self) -> str:  # pragma: no cover - trivial formatting
        prefix = f"[{self.code}] {self.message}"
        location = self.location()
        if self.tag:
            return f"{prefix} (tag={self.tag}) at {location}"
        return f"{prefix} at {location}"


class ExportError(Exception):
    """Base class for pipeline failures unrelated to admission policy."""


class ValidationError(ExportError):
    """Raised when a caller asks for an artifact that did not pass admission.

    The full structured report is available on :attr:`report`.
    """

    def __init__(self, report: "ValidationReport"):
        self.report = report
        summary = "; ".join(str(p) for p in report.problems)
        super().__init__(f"admission failed with {len(report.problems)} problem(s): {summary}")


@dataclass
class ValidationReport:
    """All problems gathered while checking one document against a policy."""

    source: Optional[str] = None
    problems: List[Problem] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    def add(self, problem: Problem) -> None:
        self.problems.append(problem)

    def fail(self, code: str, message: str, mark: Any = None,
             file: Optional[str] = None, tag: Optional[str] = None,
             line: Optional[int] = None,
             column: Optional[int] = None) -> None:
        problem = Problem.from_mark(code, message, mark, file=file, tag=tag)
        if line is not None:
            problem.line = line
        if column is not None:
            problem.column = column
        self.add(problem)

    def raise_if_invalid(self) -> None:
        if not self.ok:
            raise ValidationError(self)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "ok": self.ok,
            "problem_count": len(self.problems),
            "problems": [p.to_dict() for p in self.problems],
        }

    def render_text(self) -> str:
        """Human readable rendering, one line per problem with its location."""
        if self.ok:
            return f"{self.source or '<document>'}: admitted, no problems"
        lines = [f"{self.source or '<document>'}: rejected with "
                 f"{len(self.problems)} problem(s)"]
        for problem in self.problems:
            lines.append(f"  - {problem}")
        return "\n".join(lines)
