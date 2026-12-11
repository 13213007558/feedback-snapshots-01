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
import time

from dramatiq import Actor, Worker
from dramatiq.brokers.stub import StubBroker
from dramatiq.middleware import RateLimitMiddleware
from dramatiq.rate_limits import PacedRateLimiter


def test_rate_limit_middleware_gates_only_configured_queue() -> None:
    broker = StubBroker()
    gate = PacedRateLimiter(limit=100)
    admitted_business_ids: list[str] = []
    admitted_lock = threading.Lock()

    def limited_job(business_id: str) -> str:
        return business_id

    def neighbor_job(business_id: str) -> str:
        return business_id

    middleware = RateLimitMiddleware(
        gate=gate,
        queues={"limited"},
        on_admit=lambda business_id, at, message: admitted_business_ids.append(str(business_id)),
    )
    broker.add_middleware(middleware)

    limited_done = threading.Event()
    neighbor_done = threading.Event()

    def limited_wrap(business_id: str) -> str:
        result = limited_job(business_id)
        limited_done.set()
        return result

    def neighbor_wrap(business_id: str) -> str:
        result = neighbor_job(business_id)
        neighbor_done.set()
        return result

    limited_actor = Actor(
        limited_wrap,
        broker=broker,
        actor_name="limited_business",
        queue_name="limited",
        priority=0,
        options={"max_retries": 0},
    )
    neighbor_actor = Actor(
        neighbor_wrap,
        broker=broker,
        actor_name="neighbor_business",
        queue_name="neighbor",
        priority=0,
        options={"max_retries": 0},
    )

    worker = Worker(broker, queues={"limited", "neighbor"}, worker_threads=4, worker_timeout=20)
    worker.start()
    try:
        neighbor_actor.send("N-1")
        assert neighbor_done.wait(5)
        limited_actor.send("L-1")
        assert limited_done.wait(5)
        with admitted_lock:
            assert admitted_business_ids == ["L-1"]
        worker.stop()
        broker.close()
    finally:
        gate.close()


def test_rate_limit_middleware_blocks_instead_of_rejecting_under_pause() -> None:
    broker = StubBroker()
    gate = PacedRateLimiter(limit=10)
    gate.pause()
    started = threading.Event()

    def job(business_id: str) -> None:
        started.set()

    broker.add_middleware(RateLimitMiddleware(gate=gate, queues={"q"}))
    actor = Actor(job, broker=broker, actor_name="paused_job", queue_name="q", priority=0, options={"max_retries": 0})
    worker = Worker(broker, queues={"q"}, worker_threads=2, worker_timeout=20)
    worker.start()
    try:
        actor.send("B-1")
        time.sleep(0.3)
        assert not started.is_set(), "paused gate must hold the message before the actor starts"
        gate.resume()
        assert started.wait(5), "job should start once the gate is released"
        worker.stop()
        broker.close()
    finally:
        gate.close()
