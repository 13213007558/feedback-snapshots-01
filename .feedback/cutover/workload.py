"""Deterministic workload for the two-broker cutover drill.

Both sides publish the same batch numbers and sequence numbers; the only
behavioural difference is the injected failure segment on the old side.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

from model import NEW, OLD, JobSpec


@dataclass(frozen=True)
class WorkloadPlan:
    experiment: str
    batches: int
    per_batch: int
    fail_batch: int
    fail_delay_s: float
    long_healthy_batches: tuple[int, ...]
    long_delay_s: float
    cutover_delay_s: float
    fast_delay_range: tuple[float, float]
    seed: int

    @property
    def total_per_side(self) -> int:
        return self.batches * self.per_batch

    def jobs_for(self, side: str) -> list[JobSpec]:
        rng = random.Random(f'{self.experiment}:{side}:{self.seed}')
        jobs: list[JobSpec] = []
        for batch_no in range(1, self.batches + 1):
            for seq in range(1, self.per_batch + 1):
                fast = rng.uniform(*self.fast_delay_range)
                if side == OLD and batch_no == self.fail_batch:
                    delay = self.fail_delay_s
                    fail_first = True
                elif batch_no in self.long_healthy_batches:
                    delay = self.long_delay_s + rng.uniform(0, 0.05)
                    fail_first = False
                else:
                    delay = fast
                    fail_first = False
                jobs.append(JobSpec(side=side, batch_no=batch_no, seq=seq,
                                    delay_s=delay, fail_first_attempt=fail_first))
        return jobs

    def injected_fail_keys(self, side: str = OLD) -> set[tuple[int, int]]:
        if side != OLD:
            return set()
        return {(self.fail_batch, seq) for seq in range(1, self.per_batch + 1)}


def default_plan(experiment: str, *, fast: bool = False) -> WorkloadPlan:
    if fast:
        return WorkloadPlan(
            experiment=experiment, batches=4, per_batch=6, fail_batch=3,
            fail_delay_s=0.18, long_healthy_batches=(2,), long_delay_s=0.05,
            cutover_delay_s=0.04, fast_delay_range=(0.001, 0.006), seed=20261210)
    return WorkloadPlan(
        experiment=experiment, batches=6, per_batch=8, fail_batch=4,
        fail_delay_s=0.9, long_healthy_batches=(3,), long_delay_s=0.35,
        cutover_delay_s=0.6, fast_delay_range=(0.004, 0.02), seed=20261210)
