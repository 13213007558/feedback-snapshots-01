"""Deterministic boundary matrix proving three-way correspondence:

* the overflow/outcome result (integer, clamped/wrapped value or ``None``);
* the receipt returned by the atomic applier (Redis BITFIELD reply rules);
* the actual bytes/fields afterwards read back from Redis.

The same matrix runs independently on the old and new ends on scratch keys,
which also exercises the two independent Redis instances' boundary write
modes (WRAP / SAT / FAIL with unsigned and signed encodings).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .protocol import BatchRequest, Op
from .schema import BitPacker, evaluate_ops, parse_fmt


@dataclass
class BoundaryCase:
    case_id: str
    title: str
    ops: tuple[Op, ...]
    expected_reply: tuple[int | None, ...]
    expected_fields: dict[str, int] = field(default_factory=dict)
    specs: tuple[tuple[str, int], ...] = ()

    def envelope(
        self, req_prefix: str, phase: str, device_prefix: str = "bnd"
    ) -> BatchRequest:
        return BatchRequest(
            req_id=f"{req_prefix}-{self.case_id}",
            device=f"{device_prefix}-{self.case_id}",
            ops=self.ops,
            overflow="WRAP",
            phase=phase,
            client="boundary",
        )


def _op(
    kind: str, fmt: str, offset: int, value: int, overflow: str | None = None
) -> Op:
    return Op(kind=kind, fmt=fmt, offset=offset, value=value, overflow=overflow)


def build_cases() -> list[BoundaryCase]:
    return [
        BoundaryCase(
            "wrap-u8-chain",
            "u8 WRAP chain: 250 then +10 shares the field and wraps to 4",
            (_op("INCRBY", "u8", 0, 250), _op("INCRBY", "u8", 0, 10)),
            (250, 4),
            {"u8@0": 4},
            (("u8", 0),),
        ),
        BoundaryCase(
            "sat-u8-chain",
            "u8 SAT chain clamps the second increment at 255",
            (_op("INCRBY", "u8", 0, 250), _op("INCRBY", "u8", 0, 10, "SAT")),
            (250, 255),
            {"u8@0": 255},
            (("u8", 0),),
        ),
        BoundaryCase(
            "fail-u8-continue",
            "u8 FAIL rejects the overflowing op (null, no write) but later ops run",
            (
                _op("INCRBY", "u8", 0, 250),
                _op("INCRBY", "u8", 0, 10, "FAIL"),
                _op("INCRBY", "u8", 16, 7, "FAIL"),
            ),
            (250, None, 7),
            {"u8@0": 250, "u8@16": 7},
            (("u8", 0), ("u8", 16)),
        ),
        BoundaryCase(
            "wrap-i8-up",
            "i8 WRAP at 127 + 1 decodes to -128",
            (_op("INCRBY", "i8", 0, 127), _op("INCRBY", "i8", 0, 1)),
            (127, -128),
            {"i8@0": -128},
            (("i8", 0),),
        ),
        BoundaryCase(
            "sat-i8-down",
            "i8 SAT negative overflow clamps at -128",
            (_op("INCRBY", "i8", 0, -120), _op("INCRBY", "i8", 0, -20, "SAT")),
            (-120, -128),
            {"i8@0": -128},
            (("i8", 0),),
        ),
        BoundaryCase(
            "fail-i8-under",
            "i8 FAIL underflow returns null and leaves -120",
            (_op("INCRBY", "i8", 0, -120), _op("INCRBY", "i8", 0, -20, "FAIL")),
            (-120, None),
            {"i8@0": -120},
            (("i8", 0),),
        ),
        BoundaryCase(
            "wrap-u16-boundary",
            "u16 WRAP at 65530 + 10 wraps to 4",
            (_op("INCRBY", "u16", 0, 65530), _op("INCRBY", "u16", 0, 10)),
            (65530, 4),
            {"u16@0": 4},
            (("u16", 0),),
        ),
        BoundaryCase(
            "set-old-reply-wrap",
            "SET replies with the old value; out-of-range WRAP encodes 300 as 44",
            (_op("SET", "u8", 0, 200), _op("SET", "u8", 0, 300)),
            (0, 200),
            {"u8@0": 44},
            (("u8", 0),),
        ),
        BoundaryCase(
            "set-sat-clamp",
            "SET SAT clamps 300 to 255 while replying the previous 200",
            (_op("SET", "u8", 0, 200), _op("SET", "u8", 0, 300, "SAT")),
            (0, 200),
            {"u8@0": 255},
            (("u8", 0),),
        ),
        BoundaryCase(
            "set-fail-keeps-old",
            "SET FAIL out-of-range replies null and keeps the previous 200",
            (_op("SET", "u8", 0, 200), _op("SET", "u8", 0, 300, "FAIL")),
            (0, None),
            {"u8@0": 200},
            (("u8", 0),),
        ),
        BoundaryCase(
            "mixed-device-counters",
            "one batch updates disjoint u8/u16/i8 counters and a trailing GET",
            (
                _op("INCRBY", "u8", 0, 1),
                _op("INCRBY", "u16", 16, 100),
                _op("INCRBY", "i8", 40, -5),
                Op(kind="GET", fmt="u8", offset=0),
            ),
            (1, 100, -5, 1),
            {"u8@0": 1, "u16@16": 100, "i8@40": -5},
            (("u8", 0), ("u16", 16), ("i8", 40)),
        ),
        BoundaryCase(
            "wrap-u8-negative-delta",
            "unsigned u8 increment -1 WRAPs zero to 255",
            (_op("INCRBY", "u8", 0, -1),),
            (255,),
            {"u8@0": 255},
            (("u8", 0),),
        ),
        BoundaryCase(
            "unaligned-shared-bits",
            "unaligned overlapping fields share bytes; oracle and Redis agree",
            (
                _op("SET", "u8", 0, 0b11110000),
                _op("INCRBY", "u4", 4, 0b00001111),
                Op(kind="GET", fmt="u8", offset=0),
            ),
            (0, 15, 255),
            {"u8@0": 255, "u4@4": 15},
            (("u8", 0), ("u4", 4)),
        ),
    ]


def run_boundary_suite(
    endpoint: Any,
    req_prefix: str,
    phase: str = "boundary",
    device_prefix: str = "bnd",
) -> dict[str, Any]:
    """Execute every case against ``endpoint`` and verify all correspondences."""
    rows: list[dict[str, Any]] = []
    passed = 0
    for case in build_cases():
        envelope = case.envelope(req_prefix, phase, device_prefix)
        key = envelope.device_key("bfc", endpoint.experiment)
        endpoint.client.delete(key)
        predicted_reply, predicted_bytes = evaluate_ops(case.ops, b"")
        outcome = endpoint.apply_envelope(envelope, via="native")
        actual_reply = outcome["receipt"]["reply"]
        raw = endpoint.raw_get(key)
        live_fields = {
            f"{fmt}@{offset}": value
            for (fmt, offset), value in zip(
                case.specs, endpoint.bitfield_read(key, case.specs)
            )
        }
        oracle_fields: dict[str, int] = {}
        packer = BitPacker(predicted_bytes)
        for fmt, offset in case.specs:
            oracle_fields[f"{fmt}@{offset}"] = packer.read_field(fmt, offset)

        reply_ok = (
            list(actual_reply) == list(predicted_reply) == list(case.expected_reply)
        )
        fields_ok = live_fields == case.expected_fields == oracle_fields
        bytes_ok = raw == predicted_bytes or _aligned_bytes_match(
            raw, predicted_bytes, case.specs
        )
        ok = reply_ok and fields_ok and bytes_ok
        passed += int(ok)
        rows.append(
            {
                "case_id": case.case_id,
                "title": case.title,
                "pass": ok,
                "expected_reply": list(case.expected_reply),
                "oracle_reply": list(predicted_reply),
                "redis_reply": list(actual_reply),
                "expected_fields": case.expected_fields,
                "oracle_fields": oracle_fields,
                "redis_fields": live_fields,
                "redis_raw_hex": raw.hex(),
                "oracle_raw_hex": predicted_bytes.hex(),
                "reply_match": reply_ok,
                "fields_match": fields_ok,
                "bytes_match": bytes_ok,
            }
        )
    return {
        "endpoint": endpoint.side,
        "req_prefix": req_prefix,
        "total": len(rows),
        "passed": passed,
        "all_pass": passed == len(rows),
        "rows": rows,
    }


def _aligned_bytes_match(
    raw: bytes, predicted: bytes, specs: tuple[tuple[str, int], ...]
) -> bool:
    """Compare only bytes touched by byte-aligned specs when lengths differ."""
    if not all(offset % 8 == 0 and parse_fmt(fmt)[1] % 8 == 0 for fmt, offset in specs):
        return raw == predicted
    needed = max(offset + parse_fmt(fmt)[1] for fmt, offset in specs) // 8
    return raw[:needed] == predicted[:needed]
