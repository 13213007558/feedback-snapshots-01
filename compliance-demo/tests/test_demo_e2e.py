"""End-to-end assertions for the four-run compliance narrative."""

from __future__ import annotations

import pathlib
import tempfile

import pytest

from lib.report import build_run_report
from lib.runner import (
    RunResult,
    age_cache_to_served_dates,
    run_once,
    snapshot_cache,
)
from lib.transport import (
    LM_V1,
    LM_V2,
    MAIN_RULE_URL,
    SUB_RULE_URL,
    InMemoryTransport,
)

HERE = pathlib.Path(__file__).resolve().parent.parent
RULES = HERE / "rules"
INSTANCES = HERE / "instances"

V1 = "shared-name-rule-v1"
V2 = "shared-name-rule-v2"


@pytest.fixture()
def setup(tmp_path):
    main_bytes = (RULES / "main-rule.json").read_bytes()
    sub_versions = {
        V1: (RULES / "shared-name-rule-v1.json").read_bytes(),
        V2: (RULES / "shared-name-rule-v2.json").read_bytes(),
    }
    instances = [
        INSTANCES / "record-a.json",
        INSTANCES / "record-b.json",
    ]
    return main_bytes, sub_versions, instances


def _execute(plans, setup):
    main_bytes, sub_versions, instances = setup
    cache_root = pathlib.Path(tempfile.mkdtemp())
    content_dates = {MAIN_RULE_URL: LM_V1, SUB_RULE_URL: LM_V1}
    reports = []
    for index, script in enumerate(plans, start=1):
        transport = InMemoryTransport(main_bytes, sub_versions, script)
        before = snapshot_cache(cache_root, content_dates)
        calls = run_once(transport, cache_root, instances)
        latest_lm = {
            record.url: record.last_modified
            for record in transport.request_log
        }
        after = snapshot_cache(cache_root, content_dates)
        for url, entry in after.items():
            previous = before.get(url)
            if previous is None or previous.sha256 != entry.sha256:
                content_dates[url] = latest_lm[url]
        after = snapshot_cache(cache_root, content_dates)
        age_cache_to_served_dates(cache_root, latest_lm)
        result = RunResult(
            calls=calls,
            transport=transport,
            cache_before=before,
            cache_after=after,
        )
        reports.append(
            build_run_report(
                index, f"run{index}", result, instances, main_bytes
            )
        )
    return reports


PLANS = [
    [(V1, LM_V1), (V1, LM_V1)],
    [(V2, LM_V1), (V2, LM_V1)],
    [(V2, LM_V2), (V2, LM_V2)],
    [(V1, LM_V2), (V1, LM_V2)],
]


def test_four_run_narrative(setup):
    reports = _execute(PLANS, setup)

    sub_events = [
        next(event for event in report["cache_events"] if event["url"] == SUB_RULE_URL)
        for report in reports
    ]
    assert [event["event"] for event in sub_events] == [
        "miss:downloaded",
        "revalidate:unchanged",
        "revalidate:content-changed",
        "revalidate:unchanged",
    ]

    assert [report["effective_subrule"]["label"] for report in reports] == [
        V1,
        V1,
        V2,
        V2,
    ]
    assert [report["command_exit_code"] for report in reports] == [0, 0, 1, 1]


def test_run2_same_url_different_bytes_still_cache_hit(setup):
    reports = _execute(PLANS, setup)
    run2 = reports[1]
    event = next(
        event for event in run2["cache_events"] if event["url"] == SUB_RULE_URL
    )
    served_hash = event["requests"][0]["sha256"]
    effective_hash = run2["effective_subrule"]["sha256"]

    assert event["event"] == "revalidate:unchanged"
    assert served_hash != effective_hash
    assert run2["effective_subrule"]["label"] == V1


def test_run3_failure_is_attributed_to_subrule(setup):
    reports = _execute(PLANS, setup)
    run3 = reports[2]
    record_b = next(
        item
        for item in run3["instances"]
        if item["path"].endswith("record-b.json")
    )
    record_a = next(
        item
        for item in run3["instances"]
        if item["path"].endswith("record-a.json")
    )

    assert record_a["exit_outcome"] == "pass"
    assert record_b["exit_outcome"] == "fail"
    assert record_b["failing_subrule"] == SUB_RULE_URL
    assert {error["keyword"] for error in record_b["errors"]} == {
        "maxLength",
        "pattern",
    }
    assert all(error["rule_source"] == SUB_RULE_URL for error in record_b["errors"])
    # The report's independent re-check agrees with check-jsonschema's own verdict.
    assert record_b["check_jsonschema_reported"] == "fail"


def test_main_rule_hash_never_changes(setup):
    reports = _execute(PLANS, setup)
    main_hashes = {report["main_rule"]["sha256"] for report in reports}
    assert len(main_hashes) == 1
