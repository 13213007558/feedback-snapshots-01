"""Dramatiq actor factories for the rate-controlled group and its neighbor.

Actors are bound directly to the service's StubBroker (or an injected
broker) so the package does not rely on the process-global broker.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from dramatiq import Actor

if TYPE_CHECKING:
    from .service import RateControlService


def build_controlled_actor(service: "RateControlService") -> Actor:
    """The rate-limited execution group's business job."""

    def controlled_job(business_id: str, mode: str = "normal", duration: float = 0.08, hold: bool = False):
        return service.run_controlled(
            business_id,
            mode=mode,
            duration=duration,
            hold=hold,
        )

    return Actor(
        controlled_job,
        broker=service.broker,
        actor_name="rc_controlled_job",
        queue_name=service.controlled_queue,
        priority=0,
        options={"max_retries": 0},
    )


def build_neighbor_actor(service: "RateControlService") -> Actor:
    """A healthy neighbor queue that must keep processing throughout."""

    def neighbor_job(business_id: str, duration: float = 0.02):
        return service.run_neighbor(business_id, duration=duration)

    return Actor(
        neighbor_job,
        broker=service.broker,
        actor_name="rc_neighbor_job",
        queue_name=service.neighbor_queue,
        priority=0,
        options={"max_retries": 0},
    )
