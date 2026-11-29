###############################################################################
#
# FieldOutputPolicy - A class for selecting which worksheet fields are output.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2013-2026, John McNamara, jmcnamara@cpan.org
#

# Standard packages.
import re
from typing import Any, Iterable, Optional, Tuple, Union

# Excel worksheet row and column limits.
_ROW_MAX = 1048576
_COL_MAX = 16384

# Match a column range like "A:C" or a single column like "A".
_COLUMN_RANGE_RE = re.compile(r"^\$?([A-Za-z]{1,3})(?::\$?([A-Za-z]{1,3}))?$")

# Match a cell range like "B2:D4" or a single cell like "B2".
_CELL_RANGE_RE = re.compile(
    r"^\$?([A-Za-z]{1,3})\$?([1-9]\d*)(?::\$?([A-Za-z]{1,3})\$?([1-9]\d*))?$"
)

# Support alternative names for the policy options.
_OPTION_ALIASES = {
    "allowed_columns": "columns",
    "allowed_cells": "cells",
    "allowed_sheets": "sheets",
    "hidden_sheets": "include_hidden_sheets",
}


def _column_index(column: str) -> int:
    # Convert an Excel column letter to a zero indexed column number.
    index = 0

    for char in column.upper():
        index = index * 26 + (ord(char) - ord("A") + 1)

    return index - 1


def _parse_columns(columns: Union[int, str]) -> Iterable[int]:
    # Convert a column selector to zero indexed column numbers.
    if isinstance(columns, int) and not isinstance(columns, bool):
        if 0 <= columns < _COL_MAX:
            yield columns
        else:
            raise ValueError(f"Column index '{columns}' is outside Excel's limits.")
        return

    if not isinstance(columns, str):
        raise TypeError("Column selectors must be ints or strings like 'A' or 'A:C'.")

    match = _COLUMN_RANGE_RE.match(columns.strip())

    if match is None:
        raise ValueError(f"Invalid column selector '{columns}'.")

    first = _column_index(match.group(1))
    last = _column_index(match.group(2) or match.group(1))

    if first > last:
        first, last = last, first

    for column in range(first, last + 1):
        if column >= _COL_MAX:
            raise ValueError(f"Column selector '{columns}' is outside Excel's limits.")
        yield column


def _parse_cells(cells: str) -> Tuple[int, int, int, int]:
    # Convert a cell or cell range selector to row/column bounds.
    if not isinstance(cells, str):
        raise TypeError("Cell selectors must be strings like 'B2' or 'B2:D4'.")

    match = _CELL_RANGE_RE.match(cells.strip())

    if match is None:
        raise ValueError(f"Invalid cell selector '{cells}'.")

    first_row = int(match.group(2)) - 1
    first_col = _column_index(match.group(1))

    if match.group(3):
        last_row = int(match.group(4)) - 1
        last_col = _column_index(match.group(3))
    else:
        last_row = first_row
        last_col = first_col

    if first_row > last_row:
        first_row, last_row = last_row, first_row
    if first_col > last_col:
        first_col, last_col = last_col, first_col

    if not (
        0 <= first_row < _ROW_MAX
        and 0 <= last_row < _ROW_MAX
        and 0 <= first_col < _COL_MAX
        and 0 <= last_col < _COL_MAX
    ):
        raise ValueError(f"Cell selector '{cells}' is outside Excel's limits.")

    return first_row, first_col, last_row, last_col


def _normalize_sheets(sheets: Union[str, Iterable[str]]) -> Tuple[str, ...]:
    # Normalize a sheet selector to a tuple of names.
    if isinstance(sheets, str):
        return (sheets,)

    try:
        names = tuple(sheets)
    except TypeError:
        raise TypeError("Sheet selectors must be a string or an iterable of strings.")

    if not all(isinstance(name, str) for name in names):
        raise TypeError("Sheet selectors must only contain strings.")

    return names


def parse_cell_range(cell_range: str) -> Tuple[int, int, int, int]:
    """
    Convert a cell range such as ``"B2:D4"`` to zero indexed bounds.

    Returns:
        A ``(first_row, first_col, last_row, last_col)`` tuple.

    """
    return _parse_cells(cell_range)


class FieldOutputPolicy:
    """
    Select which worksheet fields are allowed to be written to the output file.

    The policy can be applied when the workbook is created, or later before it
    is closed. Cells outside of the selected fields are discarded from the
    worksheet and their strings are excluded from the shared string table. In
    ``constant_memory`` mode the excluded cells are never written to the
    temporary row data file, and any cells that were already written are
    removed before the workbook is packaged.

    Args:
        columns: Optional column selector, or list of selectors, such as
            ``["A"]``, ``["A:C"]`` or ``[0, 2]``.
        cells: Optional cell selector, or list of selectors, such as
            ``["B2"]`` or ``["B2:D4"]``.
        sheets: Optional worksheet name, or list of names, that the policy
            applies to.
        include_hidden_sheets: Write cells from hidden worksheets. Defaults to
            ``False`` so that hidden customer data isn't exported.
        predicate: Optional callable that is passed ``(row, col)`` and should
            return ``True`` for allowed cells. It is combined with any
            ``columns`` and ``cells`` selectors as an additional allowance.

    """

    def __init__(
        self,
        columns: Optional[Union[int, str, Iterable[Union[int, str]]]] = None,
        cells: Optional[Union[str, Iterable[str]]] = None,
        sheets: Optional[Union[str, Iterable[str]]] = None,
        include_hidden_sheets: bool = False,
        predicate=None,
    ) -> None:
        self.columns: Optional[Tuple[int, ...]] = None
        self.cells: Optional[Tuple[Tuple[int, int, int, int], ...]] = None
        self.sheets: Optional[Tuple[str, ...]] = None
        self.include_hidden_sheets = bool(include_hidden_sheets)
        self.predicate = None

        if columns is not None:
            if isinstance(columns, (int, str)):
                column_selectors: Iterable[Union[int, str]] = [columns]
            else:
                column_selectors = columns

            allowed_columns = set()

            for selector in column_selectors:
                allowed_columns.update(_parse_columns(selector))

            self.columns = tuple(sorted(allowed_columns))

        if cells is not None:
            if isinstance(cells, str):
                cell_selectors: Iterable[str] = [cells]
            else:
                cell_selectors = cells

            self.cells = tuple(_parse_cells(selector) for selector in cell_selectors)

        if sheets is not None:
            self.sheets = _normalize_sheets(sheets)

        if predicate is not None:
            if not callable(predicate):
                raise TypeError("The field output policy 'predicate' must be callable.")
            self.predicate = predicate

    @classmethod
    def coerce(cls, policy: Any) -> Optional["FieldOutputPolicy"]:
        """Return a FieldOutputPolicy from a policy object or a dictionary."""
        if policy is None or isinstance(policy, cls):
            return policy

        if isinstance(policy, str):
            return cls(columns=policy)

        if isinstance(policy, (list, tuple, set)):
            return cls(columns=policy)

        if isinstance(policy, dict):
            policy = dict(policy)

            for alias, option in _OPTION_ALIASES.items():
                if alias in policy:
                    if option in policy:
                        raise TypeError(
                            f"Field output policy option '{option}' and its alias "
                            f"'{alias}' can't both be used."
                        )
                    policy[option] = policy.pop(alias)

            unknown = set(policy) - {
                "columns",
                "cells",
                "sheets",
                "include_hidden_sheets",
                "predicate",
            }

            if unknown:
                raise TypeError(
                    f"Unknown field output policy option(s): "
                    f"{', '.join(sorted(unknown))}."
                )

            return cls(**policy)

        if callable(policy):
            return cls(predicate=policy)

        raise TypeError(
            "A field output policy must be a FieldOutputPolicy object, a dict, "
            "a list of columns, or a callable."
        )

    def applies_to_sheet(self, worksheet: Any) -> bool:
        """Return True if the policy applies to the named worksheet."""
        return self.sheets is None or worksheet.name in self.sheets

    def allows_sheet(self, worksheet: Any) -> bool:
        """Return True if the worksheet's cells may be output."""
        if not self.include_hidden_sheets and getattr(worksheet, "hidden", 0):
            return False

        return True

    def allows_cell(self, row: int, col: int) -> bool:
        """Return True if the cell may be output."""
        if self.predicate is not None and self.predicate(row, col):
            return True

        if self.columns is not None and col in self.columns:
            return True

        if self.cells is not None:
            for first_row, first_col, last_row, last_col in self.cells:
                if first_row <= row <= last_row and first_col <= col <= last_col:
                    return True

        return self.columns is None and self.cells is None and self.predicate is None

    def allows_filter_column(self, col: int) -> bool:
        """Return True if filter criteria for a column may be output."""
        if self.columns is not None:
            return col in self.columns

        # A predicate or cell allowlist can't be evaluated at column level, so
        # filter criteria are conservatively excluded.
        return self.cells is None and self.predicate is None

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(columns={self.columns!r}, "
            f"cells={self.cells!r}, sheets={self.sheets!r}, "
            f"include_hidden_sheets={self.include_hidden_sheets!r})"
        )
