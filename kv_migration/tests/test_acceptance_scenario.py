"""Pytest wrapper so the single-window acceptance scenario runs in CI/sandbox."""

from __future__ import annotations

import pytest

from kv_migration.acceptance.scenario import run_scenario


@pytest.mark.asyncio
async def test_single_window_acceptance_passes() -> None:
    result = await run_scenario()
    assert result.success, result.failures
    # All watchers converge on identical highest logical versions.
    assert result.watcher_versions
    assert all(v == result.watcher_versions[0] for v in result.watcher_versions)
    # Writers exercised both update/delete/recreate and the retry paths.
    assert sum(s.accepted for s in result.writer_stats) > 0
    assert sum(s.cutover_retries for s in result.writer_stats) >= 1
