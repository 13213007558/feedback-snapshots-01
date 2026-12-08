"""Reliable event publisher and the three independent writer workers.

Each writer owns its own NATS connections to both real brokers and its own
JSONL acknowledgement journal.  A publish whose receipt is missing (timeout,
connection error, or an injected receipt loss) is retried with the SAME
business event id and ``Nats-Msg-Id``; the router re-resolves the current
authority on every attempt, so a retry crossing a cutover lands on the
current authoritative domain.  The writer only counts an event as delivered
when a real PubAck is observed; exhaustion is a hard failure.
"""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Optional

from .broker import Broker
from .chaos import ReceiptDropInjector
from .config import RunConfig, RunPaths
from .model import (
    OUTCOME_ACKED,
    OUTCOME_FAILED,
    OUTCOME_UNKNOWN,
    AttemptRecord,
    BusinessEvent,
    append_jsonl,
    atomic_write_json,
    now_ms,
)
from .router import AuthorityRouter
from .util import get_logger, wait_for_file

log = get_logger("publisher")


@dataclass(slots=True)
class PublishOutcome:
    event_id: str
    acked: bool
    attempts: int
    seq: Optional[int] = None
    stream: Optional[str] = None
    domain: Optional[str] = None
    duplicate: Optional[bool] = None
    error: Optional[str] = None


@dataclass(slots=True)
class WriterStats:
    writer_id: str
    planned: int = 0
    acked: int = 0
    failed: int = 0
    attempts: int = 0
    retries: int = 0
    receipt_drops: int = 0
    cross_side_retries: int = 0
    started_ms: int = field(default_factory=now_ms)
    ended_ms: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


class ReliablePublisher:
    def __init__(
        self,
        cfg: RunConfig,
        paths: RunPaths,
        router: AuthorityRouter,
        brokers: Dict[str, Broker],
        writer_id: str,
        injector: Optional[ReceiptDropInjector] = None,
        journal: Optional[Path] = None,
    ):
        self.cfg = cfg
        self.paths = paths
        self.router = router
        self.brokers = brokers
        self.writer_id = writer_id
        self.injector = injector
        self.journal = journal or paths.ack_journal(writer_id)
        self._rng = random.Random(f"{cfg.experiment}:{writer_id}")

    def _backoff(self, attempt: int) -> float:
        return min(0.05 * attempt, 0.5) + self._rng.random() * 0.02

    async def publish_reliable(self, event: BusinessEvent) -> PublishOutcome:
        last_error: Optional[str] = None
        sides_seen: set[str] = set()
        for attempt in range(1, self.cfg.max_attempts + 1):
            state = self.router.read()
            authority = state.authority
            sides_seen.add(authority)
            broker = self.brokers.get(authority)
            stream = self.cfg.stream_for(authority)
            subject = self.cfg.subject_for(authority)
            if broker is None or broker.nc is None:
                last_error = f"no connection for authority {authority}"
                append_jsonl(
                    self.journal,
                    AttemptRecord(
                        event_id=event.event_id,
                        writer_id=self.writer_id,
                        attempt=attempt,
                        target_side=authority,
                        stream=stream,
                        subject=subject,
                        outcome=OUTCOME_UNKNOWN,
                        error=last_error,
                    ),
                )
                await asyncio.sleep(self._backoff(attempt))
                continue

            try:
                ack = await broker.js().publish(
                    subject,
                    event.body(),
                    timeout=self.cfg.publish_timeout_s,
                    headers=event.headers(msg_id_dedup=True),
                )
            except Exception as exc:  # timeout / transport / API error -> unknown outcome
                last_error = f"{type(exc).__name__}: {exc}"[:300]
                append_jsonl(
                    self.journal,
                    AttemptRecord(
                        event_id=event.event_id,
                        writer_id=self.writer_id,
                        attempt=attempt,
                        target_side=authority,
                        stream=stream,
                        subject=subject,
                        outcome=OUTCOME_UNKNOWN,
                        error=last_error,
                    ),
                )
                await asyncio.sleep(self._backoff(attempt))
                continue

            drop_window = None
            if self.injector is not None:
                drop_window = self.injector.should_drop(event.created_ms, authority)
            if drop_window is not None:
                # The broker persisted the message and sent an ack; the
                # application never observes the receipt (lost reply).
                append_jsonl(
                    self.journal,
                    AttemptRecord(
                        event_id=event.event_id,
                        writer_id=self.writer_id,
                        attempt=attempt,
                        target_side=authority,
                        stream=stream,
                        subject=subject,
                        outcome=OUTCOME_UNKNOWN,
                        seq=ack.seq,
                        ack_domain=getattr(ack, "domain", None),
                        duplicate=ack.duplicate,
                        receipt_dropped=True,
                        error=f"injected receipt loss ({drop_window.name})",
                    ),
                )
                # Emulate waiting out an unknown-outcome timeout before retry;
                # with the window anchored at the switch the retry is routed to
                # the post-cutover authority.
                await asyncio.sleep(self.cfg.chaos_drop_retry_delay_s + self._rng.random() * 0.1)
                continue

            append_jsonl(
                self.journal,
                AttemptRecord(
                    event_id=event.event_id,
                    writer_id=self.writer_id,
                    attempt=attempt,
                    target_side=authority,
                    stream=stream,
                    subject=subject,
                    outcome=OUTCOME_ACKED,
                    seq=ack.seq,
                    ack_domain=getattr(ack, "domain", None),
                    duplicate=ack.duplicate,
                ),
            )
            return PublishOutcome(
                event_id=event.event_id,
                acked=True,
                attempts=attempt,
                seq=ack.seq,
                stream=ack.stream,
                domain=getattr(ack, "domain", None),
                duplicate=ack.duplicate,
            )

        append_jsonl(
            self.journal,
            AttemptRecord(
                event_id=event.event_id,
                writer_id=self.writer_id,
                attempt=self.cfg.max_attempts,
                target_side=self.router.authority(),
                stream=self.cfg.stream_for(self.router.authority()),
                subject=self.cfg.subject_for(self.router.authority()),
                outcome=OUTCOME_FAILED,
                error=last_error or "exhausted retries without receipt",
            ),
        )
        return PublishOutcome(
            event_id=event.event_id,
            acked=False,
            attempts=self.cfg.max_attempts,
            error=last_error or "exhausted retries",
        )


class WriterWorker:
    """One independent writer container/coroutine with its own identity."""

    def __init__(
        self,
        cfg: RunConfig,
        paths: RunPaths,
        peer: int,
        injector: Optional[ReceiptDropInjector] = None,
        max_lifetime_s: float = 150.0,
    ):
        self.cfg = cfg
        self.paths = paths
        self.peer = peer
        self.writer_id = f"w{peer}"
        self.injector = injector
        self.max_lifetime_s = max_lifetime_s
        self.router = AuthorityRouter(paths.authority_state)
        self.stats = WriterStats(writer_id=self.writer_id)
        self._brokers: Dict[str, Broker] = {}
        self._publisher: Optional[ReliablePublisher] = None
        self._sides_per_event: Dict[str, set[str]] = {}

    async def _connect_brokers(self) -> None:
        old = Broker(self.cfg.old, role=f"writer-{self.writer_id}")
        new = Broker(self.cfg.new, role=f"writer-{self.writer_id}")
        await old.connect()
        await new.connect()
        self._brokers = {self.cfg.old.side: old, self.cfg.new.side: new}

    async def run(self) -> WriterStats:
        if not await wait_for_file(self.paths.topology_ready, timeout_s=self.cfg.barrier_timeout_s):
            raise RuntimeError(f"writer {self.writer_id}: topology ready barrier timed out")
        await self._connect_brokers()
        plan = None
        if self.injector is None and self.cfg.chaos_enabled:
            from .chaos import ChaosPlan

            plan = ChaosPlan.load(self.paths.chaos_plan, enabled=True)
            injector = ReceiptDropInjector(plan, self.writer_id)
        else:
            injector = self.injector
        publisher = ReliablePublisher(
            cfg=self.cfg,
            paths=self.paths,
            router=self.router,
            brokers=self._brokers,
            writer_id=self.writer_id,
            injector=injector,
        )
        self._publisher = publisher
        log.info("writer %s started (interval=%.3fs)", self.writer_id, self.cfg.publish_interval_s)

        started = time.monotonic()
        seq = 0
        try:
            while time.monotonic() - started < self.max_lifetime_s:
                if self.paths.stop_flag.exists():
                    break
                seq += 1
                event = BusinessEvent.new(self.cfg.experiment, self.writer_id, seq)
                outcome = await publisher.publish_reliable(event)
                self.stats.planned += 1
                self.stats.attempts += outcome.attempts
                if outcome.acked:
                    self.stats.acked += 1
                else:
                    self.stats.failed += 1
                if outcome.attempts > 1:
                    self.stats.retries += 1
                await asyncio.sleep(self.cfg.publish_interval_s * (0.6 + self._rng_factor()))
        finally:
            self.stats.ended_ms = now_ms()
            self.stats.receipt_drops = self._count_dropped_receipts()
            self.stats.cross_side_retries = self._count_cross_side_retries()
            atomic_write_json(self.paths.done_file(self.writer_id), self.stats.to_dict())
            for broker in self._brokers.values():
                await broker.close()
            log.info(
                "writer %s finished: planned=%s acked=%s failed=%s retries=%s drops=%s cross-side=%s",
                self.writer_id,
                self.stats.planned,
                self.stats.acked,
                self.stats.failed,
                self.stats.retries,
                self.stats.receipt_drops,
                self.stats.cross_side_retries,
            )
        return self.stats

    def _rng_factor(self) -> float:
        return random.Random(f"{self.cfg.experiment}:{self.writer_id}:pace").random() * 0.8

    def _count_dropped_receipts(self) -> int:
        from .model import read_jsonl

        return sum(1 for row in read_jsonl(self.paths.ack_journal(self.writer_id)) if row.get("receipt_dropped"))

    def _count_cross_side_retries(self) -> int:
        """Count event ids whose attempts touched both authority sides."""
        from collections import defaultdict

        from .model import read_jsonl

        sides: Dict[str, set[str]] = defaultdict(set)
        for row in read_jsonl(self.paths.ack_journal(self.writer_id)):
            sides[row.get("event_id", "")].add(row.get("target_side", ""))
        return sum(1 for event_sides in sides.values() if len(event_sides - {""}) > 1)
