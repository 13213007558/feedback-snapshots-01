"""Reproducible scenario matrix for approved ZODB undo plans (FB-57368).

Run from the repository root with the project virtualenv::

    .venv/bin/python -m undo_plan_lab.matrix

The matrix builds FileStorage worlds with two history-bearing persistent
objects and two connections, inserts unrelated/conflicting commits between
plan selection and background execution, and writes machine-readable
evidence under ``undo-plan-evidence/``.
"""
