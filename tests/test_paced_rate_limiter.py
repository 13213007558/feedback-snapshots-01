# This file is a part of Dramatiq.
#
# Copyright (C) 2017,2018 CLEARTYPE SRL <bogdan@cleartype.io>
#
# Dramatiq is free software; you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Dramatiq is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

import threading

import pytest

from dramatiq.rate_limits import PacedRateLimiter


class FakeClock:
    def __init__(self) -> None:
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def drive(gate: PacedRateLimiter, clock: FakeClock, count: int) -> list[float]:
    times = []
    for _ in range(count):
        with gate._condition:  # noqa: SLF001 - white-box scheduling check
            delay = gate._admission_delay_locked(clock())  # noqa: SLF001
            clock.advance(delay)
            gate._commit_admission_locked(clock())  # noqa: SLF001
            times.append(clock())
    return times


def test_paced_limiter_requires_positive_integer_limit() -> None:
    with pytest.raises(ValueError):
        PacedRateLimiter(limit=0)
    with pytest.raises(ValueError):
        PacedRateLimiter(limit=3.5)  # type: ignore[arg-type]


def test_paced_limiter_spaces_slots_at_the_configured_interval() -> None:
    clock = FakeClock()
    gate = PacedRateLimiter(limit=10, clock=clock)
    times = drive(gate, clock, 25)

    gaps = [b - a for a, b in zip(times, times[1:])]
    assert min(gaps) >= 0.1 - 1e-9

    for right, value in enumerate(times):
        left = 0
        for index, timestamp in enumerate(times[: right + 1]):
            if value - timestamp >= 1.0:
                left = index + 1
        assert right - left + 1 <= 10


def test_paused_time_does_not_accumulate_credit_on_resume() -> None:
    clock = FakeClock()
    gate = PacedRateLimiter(limit=10, clock=clock)
    drive(gate, clock, 10)

    gate.pause()
    clock.advance(30.0)
    gate.resume()

    post = drive(gate, clock, 15)
    gaps = [b - a for a, b in zip(post, post[1:])]
    assert min(gaps) >= 0.1 - 1e-9
    first = post[0]
    assert sum(1 for timestamp in post if first <= timestamp < first + 1.0) <= 10


def test_wait_for_slot_times_out_while_paused() -> None:
    gate = PacedRateLimiter(limit=10)
    gate.pause()
    assert gate.wait_for_slot(timeout=0.05) is False
    gate.resume()
    assert gate.wait_for_slot(timeout=1.0) is True
    gate.close()
    assert gate.wait_for_slot(timeout=0.05) is False


def test_concurrent_callers_share_one_window_budget() -> None:
    limit = 16
    gate = PacedRateLimiter(limit=limit)
    committed: list[float] = []
    gate.add_admission_listener(lambda _seq, at: committed.append(at))

    barrier = threading.Barrier(16)

    def acquire() -> None:
        barrier.wait()
        assert gate.wait_for_slot(timeout=10)

    threads = [threading.Thread(target=acquire) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
        assert not thread.is_alive()

    assert len(committed) == 16
    ordered = sorted(committed)
    left = 0
    worst = 0
    for right, value in enumerate(ordered):
        while value - ordered[left] >= 1.0:
            left += 1
        worst = max(worst, right - left + 1)
    assert worst <= limit
    gate.close()


def test_resume_with_new_limit_reconfigures_interval() -> None:
    gate = PacedRateLimiter(limit=10)
    gate.pause()
    gate.resume(limit=4)
    assert gate.limit == 4
    assert gate.snapshot()["interval"] == pytest.approx(0.25)
    assert gate.wait_for_slot(timeout=1) is True
    gate.close()


def test_acquire_context_manager_still_works() -> None:
    backend = None
    gate = PacedRateLimiter(backend, "group", limit=10)
    with gate.acquire(raise_on_failure=False) as acquired:
        assert acquired is True
    gate.close()
