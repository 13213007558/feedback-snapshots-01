"""Pytest acceptance entry point for the deferred-QuerySet field guard.

The full scenario is self-contained (in-memory SQLite, an isolated
``TortoiseContext`` and the ``report_guard`` package) and is also runnable as a
plain script: ``.venv/bin/python -m report_guard.scenario``.

It exercises, against real SQLite statements:

* preview of one shared QuerySet (SQL + final field set, zero statements);
* a clone carrying ``prefetch_related("books")`` + ``Sum("books__pages")``;
* revocation of ``report_author.sensitive_note`` between preview and submit;
* an already-started permitted read parked at the DB boundary that completes
  under a frozen permit (revoked column + post-revocation prefetch included);
* an ordinary read-only query and an allowed delayed-prefetch query after
  revocation;
* denial of the unauthorized derived clone at the execution point with zero
  statements reaching SQLite.
"""

from __future__ import annotations

import pytest

from report_guard.scenario import run_scenario

pytestmark = pytest.mark.asyncio


async def test_deferred_query_field_authorization_acceptance() -> None:
    report = await run_scenario(write_artifacts=False)
    if not report.passed:
        failures = [
            f"FAIL {check.name}: {check.detail}" for check in report.checks if not check.passed
        ]
        pytest.fail("Acceptance scenario failed:\n" + "\n".join(failures))
