"""Fine-grained rate binning from client-side event timestamps.

The Management API cumulative queue counters are only refreshed by the broker's
stats events (about once every few seconds), so a short window around
Basic.CancelOk shows step jumps. Client-side delivery/ack timestamps have
sub-millisecond resolution and use the same monotonic clock as the cancel event.
"""
from __future__ import annotations

from typing import Sequence

BIN_WIDTH_S = 0.25
RANGE_LO_S = -2.0
RANGE_HI_S = 3.0


def bin_rates(timestamps: Sequence[float], origin_mono: float,
              width: float = BIN_WIDTH_S, lo: float = RANGE_LO_S,
              hi: float = RANGE_HI_S) -> list[dict[str, float | str]]:
    """Count events in fixed bins relative to ``origin_mono``; rate = count/width."""
    bins: list[dict[str, float | str]] = []
    start = lo
    index = 0
    while start < hi - 1e-9:
        end = min(start + width, hi)
        label = f'[{start:+.2f},{end:+.2f})'
        count = sum(1 for ts in timestamps
                    if start <= (ts - origin_mono) < end)
        bins.append({'bin': label, 'lo_s': round(start, 3), 'hi_s': round(end, 3),
                     'count': count, 'rate_per_s': round(count / width, 1)})
        start = end
        index += 1
    return bins


def phase_rate(timestamps: Sequence[float], origin_mono: float,
               lo: float, hi: float) -> float | None:
    values = [ts for ts in timestamps if lo <= (ts - origin_mono) < hi]
    if not values:
        return 0.0
    span = hi - lo
    return round(len(values) / span, 1)
