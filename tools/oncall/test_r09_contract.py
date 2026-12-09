"""Fast wiring/contract tests for the R09 acceptance scenario.

The full measured scenario lives in ``acceptance_r09.py`` (run via
``run_acceptance.sh``).  These tests execute a scaled-down version in-process
so ``pytest tools/oncall`` stays fast and deterministic.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import acceptance_r09 as acceptance  # noqa: E402


def test_scaled_scenario_meets_all_functional_contracts():
    report = acceptance.run_acceptance(
        churn_waves=6,
        rss_waves=6,
        rss_deadline=0.6,
        enforce_rss=False,
        log=lambda *args, **kwargs: None,
    )
    assert report['passed'] is True, report['assertions']
    required = (
        'warm_counts_complete',
        'churn_storm_no_errors',
        'mid_cutover_no_old_labels',
        'slow_scrape_completed',
        'new_scrapes_only_current_devices',
        'retired_devices_never_revive_in_scrape',
        'current_device_counts_continuous',
        'same_name_revives_same_child_object',
        'slow_scrape_keeps_complete_old_generation',
        'slow_scrape_values_consistent',
        'concurrent_scrapes_no_generation_mix',
        'retired_entries_drained_by_reaper',
        'healthy_update_p99_below_5ms',
        'first_registration_p99_below_5ms',
    )
    for name in required:
        assert report['assertions'][name] is True, name
