### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
import datetime as dt
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any

## Installed
import pytest

## Application
from pythonjsonlogger.json import JsonFormatter

### CONSTANTS
### ============================================================================
UTC = dt.timezone.utc

REPORT_PATH = Path(__file__).resolve().parents[1] / "docs" / "forensic-time.md"

# Fixed creation clocks (all UTC). The fractional parts are chosen so the
# default millisecond suffix truncates them at known, nonzero offsets.
CLOCK_A = dt.datetime(2026, 12, 5, 10, 0, 0, 123_456, tzinfo=UTC)
CLOCK_B = dt.datetime(2026, 12, 5, 10, 0, 0, 900_100, tzinfo=UTC)
MSECS_A = CLOCK_A.microsecond // 1_000
MSECS_B = CLOCK_B.microsecond // 1_000

# Business-attached times stored under the SAME public name "asctime".
# Their cross-record order is deliberately reversed versus the creation clocks.
BUSINESS_A = dt.datetime(2026, 12, 5, 10, 0, 0, 987_654, tzinfo=UTC)
BUSINESS_B = dt.datetime(2026, 12, 5, 10, 0, 0, 50_000, tzinfo=UTC)

DEFAULT_FORMAT = "%(asctime)s %(message)s"
CUSTOM_DATEFMT = "%Y-%m-%dT%H:%M:%SZ"

# Exact artifacts captured from the formatting path under TZ=UTC.
DEFAULT_LINES: dict[str, str] = {
    "a": '{"asctime": "2026-12-05 10:00:00,123", "message": "incident-a"}',
    "b": '{"asctime": "2026-12-05 10:00:00,900", "message": "incident-b"}',
}
CUSTOM_LINES: dict[str, str] = {
    "a": '{"asctime": "2026-12-05T10:00:00Z", "message": "incident-a"}',
    "b": '{"asctime": "2026-12-05T10:00:00Z", "message": "incident-b"}',
}
MISSING_KEY_LINE = '{"message": "incident-a"}'
NULL_TIMESTAMP_LINE = '{"message": "incident-a", "timestamp": null}'

MS_ASCTIME = re.compile(r"^(?P<second>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(?P<milli>\d{3})$")
SECOND_ASCTIME = re.compile(r"^(?P<second>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})Z$")


### FIXTURES AND HELPERS
### ============================================================================
@pytest.fixture(autouse=True)
def pin_utc_timezone():
    """Pin the stdlib local-time converter to UTC for deterministic strings."""
    previous_tz = os.environ.get("TZ")
    os.environ["TZ"] = "UTC"
    time.tzset()
    try:
        yield
    finally:
        if previous_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = previous_tz
        time.tzset()


def make_pinned_record(
    *,
    label: str,
    clock: dt.datetime,
    msecs: int,
    business_time: dt.datetime | None = BUSINESS_A,
) -> logging.LogRecord:
    """Build a local record pinned to a fixed creation clock.

    ``business_time`` is injected into the record dictionary under the public
    time name ``asctime``, mimicking a same-named business field arriving via
    ``logging.makeLogRecord`` (a decoded transport event, an imported JSON log,
    or a record assembled outside the logger API). The ordinary
    ``logger.info(..., extra={"asctime": ...})`` path rejects that name; see
    ``test_logger_extra_rejects_the_public_time_name``.
    """
    record = logging.makeLogRecord(
        {
            "name": f"forensic.{label}",
            "msg": f"incident-{label}",
            "args": (),
            "created": clock.timestamp(),
            "msecs": float(msecs),
        }
    )
    if business_time is not None:
        record.__dict__["asctime"] = business_time
    return record


def default_time_formatter() -> JsonFormatter:
    """Default ``asctime`` path: stdlib date format plus automatic ms suffix."""
    return JsonFormatter(DEFAULT_FORMAT)


def custom_time_formatter() -> JsonFormatter:
    """Custom second-precision UTC format, matching docs/time.md."""
    formatter = JsonFormatter(DEFAULT_FORMAT, datefmt=CUSTOM_DATEFMT)
    formatter.converter = time.gmtime
    return formatter


def render(formatter: JsonFormatter, record: logging.LogRecord) -> tuple[str, dict[str, Any]]:
    line = formatter.format(record)
    return line, json.loads(line)


def asctime_order(rendered_values: list[str]) -> str:
    """Classify the ordering a column of rendered ``asctime`` values supports."""
    if len(set(rendered_values)) == 1:
        return "equal-display"
    if rendered_values == sorted(rendered_values):
        return "strict-order"
    return "not-comparable"


### SCENARIO FIXTURE CONTRACT
### ============================================================================
def test_fixture_clocks_and_business_times_have_reversed_order() -> None:
    assert CLOCK_A.timestamp() < CLOCK_B.timestamp()
    assert BUSINESS_B < BUSINESS_A
    assert MSECS_A == 123
    assert MSECS_B == 900
    assert (CLOCK_B - CLOCK_A).total_seconds() == pytest.approx(0.776644)
    assert (BUSINESS_A - BUSINESS_B).total_seconds() == pytest.approx(0.937654)

    record = make_pinned_record(label="a", clock=CLOCK_A, msecs=MSECS_A, business_time=BUSINESS_A)
    assert record.created == pytest.approx(CLOCK_A.timestamp())
    assert record.msecs == MSECS_A
    assert record.__dict__["asctime"] is BUSINESS_A


### DEFAULT FORMAT PATH
### ============================================================================
@pytest.mark.parametrize(
    ("label", "clock", "msecs", "business", "expected_line", "expected_asctime"),
    [
        ("a", CLOCK_A, MSECS_A, BUSINESS_A, DEFAULT_LINES["a"], "2026-12-05 10:00:00,123"),
        ("b", CLOCK_B, MSECS_B, BUSINESS_B, DEFAULT_LINES["b"], "2026-12-05 10:00:00,900"),
    ],
    ids=["record-a-default-milliseconds", "record-b-default-milliseconds"],
)
def test_default_format_retains_creation_clock_with_truncated_millis(
    label: str,
    clock: dt.datetime,
    msecs: int,
    business: dt.datetime,
    expected_line: str,
    expected_asctime: str,
) -> None:
    formatter = default_time_formatter()
    assert formatter.datefmt is None
    assert formatter.converter is time.localtime

    record = make_pinned_record(label=label, clock=clock, msecs=msecs, business_time=business)
    line, data = render(formatter, record)

    # Exact delivered JSON artifact.
    assert line == expected_line
    assert data == {"asctime": expected_asctime, "message": f"incident-{label}"}

    # Which time was retained: the creation clock through formatTime, never the
    # same-named business attachment.
    assert data["asctime"] == expected_asctime
    assert business.isoformat() not in line
    assert f"{business.microsecond:06d}" not in line

    # Precision transformation: microseconds are truncated to the millisecond
    # bucket appended by logging (floor, not rounding).
    match = MS_ASCTIME.fullmatch(data["asctime"])
    assert match is not None
    assert int(match.group("milli")) == clock.microsecond // 1_000
    assert clock.microsecond % 1_000 != 0

    # Root-cause point: formatting replaced the injected business attribute.
    assert record.__dict__["asctime"] == expected_asctime


### CUSTOM FORMAT PATH
### ============================================================================
@pytest.mark.parametrize(
    ("label", "clock", "msecs", "business", "expected_line"),
    [
        ("a", CLOCK_A, MSECS_A, BUSINESS_A, CUSTOM_LINES["a"]),
        ("b", CLOCK_B, MSECS_B, BUSINESS_B, CUSTOM_LINES["b"]),
    ],
    ids=["record-a-custom-seconds", "record-b-custom-seconds"],
)
def test_custom_format_truncates_fractional_seconds(
    label: str,
    clock: dt.datetime,
    msecs: int,
    business: dt.datetime,
    expected_line: str,
) -> None:
    formatter = custom_time_formatter()
    assert formatter.datefmt == CUSTOM_DATEFMT
    assert formatter.converter is time.gmtime

    record = make_pinned_record(label=label, clock=clock, msecs=msecs, business_time=business)
    line, data = render(formatter, record)

    assert line == expected_line
    match = SECOND_ASCTIME.fullmatch(data["asctime"])
    assert match is not None
    assert match.group("second") == "2026-12-05T10:00:00"
    # Fractional precision existed on the raw clock but is discarded by the
    # supplied datefmt (time.strftime has no %f and no ms suffix is appended).
    assert clock.microsecond > 0
    assert business.isoformat() not in line


def test_custom_second_precision_collapses_two_distinct_clocks() -> None:
    formatter = custom_time_formatter()
    record_a = make_pinned_record(label="a", clock=CLOCK_A, msecs=MSECS_A, business_time=BUSINESS_A)
    record_b = make_pinned_record(label="b", clock=CLOCK_B, msecs=MSECS_B, business_time=BUSINESS_B)
    _, data_a = render(formatter, record_a)
    _, data_b = render(formatter, record_b)

    # The counterexample: two different fixed instants display identically.
    assert data_a["asctime"] == data_b["asctime"] == "2026-12-05T10:00:00Z"
    assert CLOCK_A != CLOCK_B
    assert (CLOCK_B - CLOCK_A).total_seconds() == pytest.approx(0.776644)
    assert asctime_order([data_a["asctime"], data_b["asctime"]]) == "equal-display"


### END-TO-END FORENSIC LEDGER
### ============================================================================
def test_forensic_ledger_locks_attribution_precision_and_ordering() -> None:
    default_formatter = default_time_formatter()
    custom_formatter = custom_time_formatter()

    rows: list[dict[str, Any]] = []
    for label, clock, msecs, business in [
        ("a", CLOCK_A, MSECS_A, BUSINESS_A),
        ("b", CLOCK_B, MSECS_B, BUSINESS_B),
    ]:
        default_line, default_data = render(
            default_formatter,
            make_pinned_record(label=label, clock=clock, msecs=msecs, business_time=business),
        )
        custom_line, custom_data = render(
            custom_formatter,
            make_pinned_record(label=label, clock=clock, msecs=msecs, business_time=business),
        )
        rows.append(
            {
                "record": label,
                "creation_clock_utc": clock.isoformat(),
                "business_time_utc": business.isoformat(),
                "default_json": default_line,
                "default_asctime": default_data["asctime"],
                "custom_json": custom_line,
                "custom_asctime": custom_data["asctime"],
            }
        )

    assert [row["default_json"] for row in rows] == list(DEFAULT_LINES.values())
    assert [row["custom_json"] for row in rows] == list(CUSTOM_LINES.values())

    # Ordering provable from the finished product, per format column.
    assert asctime_order([row["default_asctime"] for row in rows]) == "strict-order"
    assert asctime_order([row["custom_asctime"] for row in rows]) == "equal-display"
    assert rows[0]["default_asctime"] < rows[1]["default_asctime"]
    assert rows[0]["custom_asctime"] == rows[1]["custom_asctime"]

    # The business source orders the records in the opposite direction and is
    # retained nowhere in the artifacts, so JSON-only forensics cannot recover
    # that ordering or attribute the displayed time to the business field.
    assert BUSINESS_B < BUSINESS_A
    assert not any(
        row["business_time_utc"] in row["default_json"] + row["custom_json"] for row in rows
    )


### SOURCE COLLISION CONTRACT AT THE LOGGING API
### ============================================================================
def test_logger_extra_rejects_the_public_time_name() -> None:
    """The stdlib forbids ``extra`` keys shadowing ``asctime``/``message``.

    A same-named business ``asctime`` therefore cannot be emitted through
    ``logger.info(..., extra=...)`` in Python 3.12. In JSON-log forensics the
    collision is produced by record dictionaries (``makeLogRecord``, transport
    decoding, direct mutation) or by non-Python producers, which is itself a
    source-provenance clue.
    """
    logger = logging.getLogger("pythonjsonlogger.tests.forensic-time")

    with pytest.raises(KeyError, match="asctime"):
        logger.makeRecord(
            logger.name,
            logging.INFO,
            __file__,
            1,
            "business-event",
            None,
            None,
            extra={"asctime": BUSINESS_A.isoformat()},
        )

    # Non-time business extras still merge through the normal path.
    record = logger.makeRecord(
        logger.name,
        logging.INFO,
        __file__,
        1,
        "business-event",
        None,
        None,
        extra={"business_event_time": BUSINESS_A.isoformat()},
    )
    assert record.__dict__["business_event_time"] == BUSINESS_A.isoformat()


### MISSING SOURCE EXPRESSIONS
### ============================================================================
def test_missing_time_field_is_absent_from_message_only_output() -> None:
    """Bare ``JsonFormatter()`` formats only ``%(message)s``.

    ``asctime`` is reserved and not a required field, so the injected
    same-named business value is skipped during extra merging: the finished
    JSON carries no time key at all.
    """
    formatter = JsonFormatter()
    record = make_pinned_record(label="a", clock=CLOCK_A, msecs=MSECS_A, business_time=BUSINESS_A)
    line, data = render(formatter, record)

    assert line == MISSING_KEY_LINE
    assert data == {"message": "incident-a"}
    assert "asctime" not in data
    assert "timestamp" not in data


def test_requested_but_unprovided_timestamp_is_explicit_null() -> None:
    """Referencing ``%(timestamp)s`` without ``timestamp=True`` yields null."""
    formatter = JsonFormatter("%(message)s %(timestamp)s")
    record = make_pinned_record(label="a", clock=CLOCK_A, msecs=MSECS_A, business_time=None)
    line, data = render(formatter, record)

    assert line == NULL_TIMESTAMP_LINE
    assert data["timestamp"] is None


### REPORT SYNCHRONISATION
### ============================================================================
def test_forensic_report_contains_verified_artifacts_and_guidance() -> None:
    report = REPORT_PATH.read_text(encoding="utf-8")

    verified_lines = [
        *DEFAULT_LINES.values(),
        *CUSTOM_LINES.values(),
        MISSING_KEY_LINE,
        NULL_TIMESTAMP_LINE,
    ]
    for line in verified_lines:
        assert line in report, f"forensic report is missing verified JSON artifact: {line}"

    # The report must explain how to express a missing or undeterminable source.
    required_phrases = ("缺少来源", "来源未知", "不可判定", "null", "精度", "先后")
    for required_phrase in required_phrases:
        assert required_phrase in report, f"forensic report missing guidance: {required_phrase}"
