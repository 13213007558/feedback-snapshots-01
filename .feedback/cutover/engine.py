"""Timeline engine for the T21 two-broker cutover exercise.

The engine is transport-agnostic: :class:`~cutover.sim.SimTransport` runs the
same timeline against an in-process broker for fast deterministic checks, and
:class:`~cutover.live.LiveTransport` drives real RabbitMQ brokers through
pika's asyncio adapter.
"""
from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from typing import Any, Optional

import topology
from model import ACK, NACK, NEW, OLD, BatchRef, JobSpec
from settlement import ConsumerSession
from verify import evaluate_report
from workload import WorkloadPlan, default_plan


class TaskProcessingError(RuntimeError):
    """The injected business failure for an old-side segment."""


@dataclass
class DrillConfig:
    experiment: str = 't21'
    transport: str = 'sim'
    workdir: str = '.feedback/cutover/run'
    baseline_count: int = 8
    fast: bool = False
    idle_gate_seconds: float = 1.0
    sample_interval: float = 0.05
    drain_timeout: float = 45.0
    prefetch: int = 128


@dataclass
class FailGroup:
    session_id: str
    batch_no: int
    expected: int
    records: list[Any] = field(default_factory=list)
    settled: bool = False
    frame: Optional[dict[str, Any]] = None


class CutoverEngine:
    def __init__(self, config: DrillConfig, transport: Any, ledger: Any):
        self.cfg = config
        self.transport = transport
        self.ledger = ledger
        self.plan: WorkloadPlan = default_plan(config.experiment, fast=config.fast)
        self.jobs: dict[tuple[str, int, int], JobSpec] = {
            job.key: job for side in (OLD, NEW) for job in self.plan.jobs_for(side)}
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.t0 = 0.0
        self.timeline: dict[str, float] = {}
        self.sessions: dict[str, ConsumerSession] = {}
        self.session_by_id: dict[str, ConsumerSession] = {}
        self.process_tasks: set[asyncio.Task] = set()
        self.fail_groups: dict[tuple[str, int], FailGroup] = {}
        self.batch_last_ack: dict[tuple[str, int], float] = {}
        self.frame_events: list[dict[str, Any]] = []
        self.samples: list[dict[str, Any]] = []
        self.sampler_task: Optional[asyncio.Task] = None
        self.sampler_stop: Optional[asyncio.Event] = None
        self.old_session: Optional[ConsumerSession] = None
        self.new_session: Optional[ConsumerSession] = None
        self.baseline_idle: Optional[int] = None
        self.baseline_census: Optional[dict[str, Any]] = None
        self.final_census: dict[str, Any] = {}
        self.recovery_seconds: Optional[float] = None

    def _now(self) -> float:
        return round(self.loop.time() - self.t0, 4) if self.loop else 0.0

    def _sink(self, event: dict[str, Any]) -> None:
        event['t_rel'] = round(event.pop('at') - self.t0, 4)
        self.frame_events.append(event)

    async def run(self) -> dict[str, Any]:
        self.loop = asyncio.get_running_loop()
        self.t0 = self.loop.time()
        self.timeline['start'] = 0.0
        if hasattr(self.transport, 'connect'):
            await self.transport.connect()
        try:
            await self._run_baseline()
            await self._run_cutover()
            report = self._build_report()
            report['verification'] = evaluate_report(report)
            return report
        finally:
            await self.transport.aclose()

    async def _run_baseline(self) -> None:
        names = topology.names(self.cfg.experiment, 'baseline')
        await self.transport.declare(OLD, names)
        session = await self.transport.start_session(
            side=OLD, session_id=f'{self.cfg.experiment}-baseline', generation=0,
            queue=names['queue'], prefetch=16, sink=self._sink,
            on_delivery=self._on_delivery)
        self.sessions[session.session_id] = session
        self.session_by_id[session.session_id] = session
        for seq in range(1, self.cfg.baseline_count + 1):
            ref = BatchRef(self.cfg.experiment, 0, seq)
            payload = {'experiment': self.cfg.experiment, 'batch_no': 0, 'seq': seq,
                       'business_id': ref.business_id(OLD), 'kind': 'baseline'}
            await self.transport.publish(OLD, names, payload,
                                         headers={'x-batch-no': '0', 'x-seq': str(seq)})
        await self._wait_completions(OLD, self.cfg.baseline_count, timeout=15.0,
                                     batch_min=0)
        await self._wait_session_idle(session, timeout=5.0)
        self.baseline_idle = int(session.idle)
        self.baseline_census = await self.transport.census(OLD)
        self.timeline['baseline_drained_at'] = self._now()
        await self.transport.close_session(session)
        self.sessions.pop(session.session_id, None)
        self.session_by_id.pop(session.session_id, None)
        self.timeline['baseline_closed_at'] = self._now()

    async def _run_cutover(self) -> None:
        names = topology.names(self.cfg.experiment, 'tasks')
        await self.transport.declare(OLD, names)
        await self.transport.declare(NEW, names)

        self.sampler_stop = asyncio.Event()
        self.sampler_task = asyncio.create_task(self._sample_loop())

        self.old_session = await self.transport.start_session(
            side=OLD, session_id=f'{self.cfg.experiment}-old-1', generation=1,
            queue=names['queue'], prefetch=self.cfg.prefetch, sink=self._sink,
            on_delivery=self._on_delivery)
        self._register_session(self.old_session)
        for job in self.plan.jobs_for(OLD):
            await self._publish_job(OLD, names, job)
            if job.seq == self.plan.per_batch:
                await asyncio.sleep(0.005)
        self.timeline['old_published_at'] = self._now()

        await asyncio.sleep(self.plan.cutover_delay_s)
        self.timeline['cutover_started_at'] = self._now()

        self.new_session = await self.transport.start_session(
            side=NEW, session_id=f'{self.cfg.experiment}-new-1', generation=1,
            queue=names['queue'], prefetch=self.cfg.prefetch, sink=self._sink,
            on_delivery=self._on_delivery)
        self._register_session(self.new_session)
        for job in self.plan.jobs_for(NEW):
            await self._publish_job(NEW, names, job)
        self.timeline['new_published_at'] = self._now()

        await self._wait_completions(OLD, self.plan.total_per_side,
                                     timeout=self.cfg.drain_timeout, batch_min=1)
        await self._wait_completions(NEW, self.plan.total_per_side,
                                     timeout=self.cfg.drain_timeout, batch_min=1)
        await self._wait_sessions_idle(timeout=5.0)
        self.timeline['drained_at'] = self._now()

        handover_t0 = self.loop.time()
        close_task = asyncio.create_task(self.transport.close_session(self.old_session))
        deadline = handover_t0 + self.cfg.idle_gate_seconds
        while self.loop.time() < deadline:
            if self.old_session.closed and self.new_session.idle:
                self.recovery_seconds = round(self.loop.time() - handover_t0, 4)
                break
            await asyncio.sleep(0.005)
        await close_task
        self.timeline['handover_started_at'] = round(handover_t0 - self.t0, 4)
        self.timeline['old_closed_at'] = self._now()
        self.timeline['recovery_confirmed_at'] = self._now()

        self.sampler_stop.set()
        if self.sampler_task is not None:
            await asyncio.wait_for(self.sampler_task, timeout=2.0)
        self.final_census = {OLD: await self.transport.census(OLD),
                             NEW: await self.transport.census(NEW)}

    def _register_session(self, session: ConsumerSession) -> None:
        self.sessions[session.session_id] = session
        self.session_by_id[session.session_id] = session

    async def _publish_job(self, side: str, names: dict[str, str], job: JobSpec) -> None:
        ref = BatchRef(self.cfg.experiment, job.batch_no, job.seq)
        payload = {'experiment': self.cfg.experiment, 'batch_no': job.batch_no,
                   'seq': job.seq, 'business_id': ref.business_id(side)}
        await self.transport.publish(
            side, names, payload,
            headers={'x-experiment': self.cfg.experiment,
                     'x-batch-no': str(job.batch_no), 'x-seq': str(job.seq),
                     'x-side': side})

    async def _sample_loop(self) -> None:
        assert self.sampler_stop is not None
        while not self.sampler_stop.is_set():
            registry = [{
                'session_id': s.session_id, 'side': s.side, 'closed': s.closed,
                'inflight': s.inflight, 'idle': s.idle,
                'channel_number': s.channel_number,
            } for s in self.sessions.values()]
            sample = {'t': self._now(), 'registry': registry}
            try:
                sample[OLD] = await self.transport.census(OLD)
                sample[NEW] = await self.transport.census(NEW)
            except Exception as exc:  # census must not break the timeline
                sample['census_error'] = f'{type(exc).__name__}: {exc}'
            self.samples.append(sample)
            try:
                await asyncio.wait_for(self.sampler_stop.wait(),
                                       timeout=self.cfg.sample_interval)
            except asyncio.TimeoutError:
                pass

    def _on_delivery(self, session: ConsumerSession, delivery_tag: int,
                     redelivered: bool, body: bytes, headers: dict[str, Any]) -> None:
        try:
            payload = json.loads(body.decode('utf-8'))
        except Exception:
            payload = {}
        experiment = str(payload.get('experiment') or self.cfg.experiment)
        batch_no = int(payload.get('batch_no', 0))
        seq = int(payload.get('seq', 0))
        ref = BatchRef(experiment, batch_no, seq)
        business_id = ref.business_id(session.side)
        attempt = self.ledger.delivery_attempts(business_id) + 1
        row_id = self.ledger.record_delivery(
            business_id=business_id, side=session.side, batch_no=batch_no, seq=seq,
            session_id=session.session_id, channel_number=session.channel_number or 0,
            delivery_tag=delivery_tag, attempt=attempt, redelivered=redelivered)
        record = session.register(
            delivery_tag=delivery_tag, batch_no=batch_no, seq=seq,
            batch_id=ref.batch_id, business_id=business_id, payload=payload,
            redelivered=redelivered, attempt=attempt)
        record.ledger_row_id = row_id
        task = asyncio.create_task(self._process(record, session))
        self.process_tasks.add(task)
        task.add_done_callback(self.process_tasks.discard)

    async def _process(self, record: Any, session: ConsumerSession) -> None:
        spec = self.jobs.get((record.side, record.batch_no, record.seq))
        try:
            if spec is not None:
                delay = spec.delay_s if record.attempt == 1 else spec.retry_delay_s
                await asyncio.sleep(delay)
                if spec.fail_first_attempt and record.attempt == 1:
                    raise TaskProcessingError(record.business_id)
            else:
                await asyncio.sleep(0.002)
            self.ledger.record_completion(
                business_id=record.business_id, side=record.side,
                batch_no=record.batch_no, seq=record.seq)
            frame = session.ack(record)
            self.ledger.mark_settled(record.ledger_row_id, ACK, frame)
            self.batch_last_ack[(record.side, record.batch_no)] = self._now()
            if (record.side == NEW and record.batch_no == self.plan.fail_batch
                    and self.new_session is session):
                self.timeline['new_fail_batch_last_ack_at'] = self._now()
        except TaskProcessingError:
            self.ledger.event('business_failure', business_id=record.business_id,
                              side=record.side, batch_no=record.batch_no, seq=record.seq,
                              attempt=record.attempt, session_id=session.session_id)
            await self._report_segment_failure(record, session)
        except Exception as exc:  # keep the drill moving; surface as a failure
            self.ledger.event('unexpected_process_error', business_id=record.business_id,
                              error=f'{type(exc).__name__}: {exc}')
            await self._report_segment_failure(record, session)

    async def _report_segment_failure(self, record: Any,
                                      session: ConsumerSession) -> None:
        key = (session.session_id, record.batch_no)
        group = self.fail_groups.get(key)
        if group is None:
            expected = self.plan.per_batch if record.batch_no >= 1 else 1
            group = FailGroup(session.session_id, record.batch_no, expected)
            self.fail_groups[key] = group
        group.records.append(record)
        if len(group.records) < group.expected or group.settled:
            return
        group.settled = True
        frame = session.reject_segment(group.records, requeue=True)
        group.frame = frame
        for member in group.records:
            self.ledger.mark_settled(member.ledger_row_id, NACK, frame)
        self.timeline['old_segment_nack_at'] = self._now()
        self.ledger.event(
            'segment_rejected', session_id=session.session_id, side=session.side,
            batch_no=record.batch_no, strategy=frame.get('strategy'),
            boundary=frame.get('delivery_tag'),
            tags=[r.delivery_tag for r in group.records],
            channel_number=session.channel_number)

    async def _wait_completions(self, side: str, expected: int, *, timeout: float,
                                batch_min: int) -> None:
        deadline = self.loop.time() + timeout
        while self.loop.time() < deadline:
            keys = [pair for pair in self.ledger.completion_keys(side)
                    if pair[0] >= batch_min]
            pending = [task for task in self.process_tasks if not task.done()]
            if len(keys) >= expected and not pending:
                return
            await asyncio.sleep(0.02)
        keys = [pair for pair in self.ledger.completion_keys(side) if pair[0] >= batch_min]
        raise TimeoutError(
            f'{side} did not reach {expected} completions (have {len(keys)}); '
            f'pending tasks={sum(not t.done() for t in self.process_tasks)}')

    async def _wait_session_idle(self, session: ConsumerSession, *,
                                  timeout: float) -> None:
        deadline = self.loop.time() + timeout
        while self.loop.time() < deadline:
            if session.idle and not [t for t in self.process_tasks if not t.done()]:
                return
            await asyncio.sleep(0.01)

    async def _wait_sessions_idle(self, *, timeout: float) -> None:
        deadline = self.loop.time() + timeout
        while self.loop.time() < deadline:
            if all(s.idle for s in self.sessions.values()):
                return
            await asyncio.sleep(0.02)

    def _build_report(self) -> dict[str, Any]:
        rows = [row for row in self.ledger.delivery_rows() if row['batch_no'] >= 1]
        old_rows = [r for r in rows if r['side'] == OLD]
        new_rows = [r for r in rows if r['side'] == NEW]

        def keys(records: list[Any], predicate: Any) -> list[list[int]]:
            return sorted([[int(r['batch_no']), int(r['seq'])] for r in records
                           if predicate(r)])

        old_retry = keys(old_rows, lambda r: bool(r['redelivered']) or r['attempt'] > 1)
        old_nacked_first = keys(old_rows, lambda r: r['settlement'] == NACK
                                and r['attempt'] == 1)
        new_nacked = keys(new_rows, lambda r: r['settlement'] == NACK)
        new_retry = keys(new_rows, lambda r: bool(r['redelivered']) or r['attempt'] > 1)
        failure_events = sorted({
            (int(json.loads(e['detail'])['batch_no']),
             int(json.loads(e['detail'])['seq']))
            for e in self.ledger.event_rows() if e['kind'] == 'business_failure'})

        routing_violations: list[dict[str, Any]] = []
        for row in rows:
            if row['settlement'] and row['frame_json']:
                frame = json.loads(row['frame_json'])
                if frame.get('channel_number') not in (None, row['channel_number']):
                    routing_violations.append({
                        'business_id': row['business_id'],
                        'row_channel': row['channel_number'],
                        'frame_channel': frame.get('channel_number')})

        old_audit = self._session_audit(self.old_session)
        new_audit = self._session_audit(self.new_session)
        old_multiple = list(self.old_session.multiple_nacks) if self.old_session else []

        old_close_seconds = None
        if self.old_session and self.old_session.closed_at is not None \
                and self.old_session.close_started_at is not None:
            old_close_seconds = round(
                self.old_session.closed_at - self.old_session.close_started_at, 4)

        post_idle = sum(1 for s in self.sessions.values() if not s.closed and s.idle)
        report = {
            'question_id': 'FB-20261209-SS-T21',
            'experiment': self.cfg.experiment,
            'transport': self.cfg.transport,
            'generated_at_unix': time.time(),
            'plan': {
                'batches': self.plan.batches,
                'per_batch': self.plan.per_batch,
                'fail_batch': self.plan.fail_batch,
                'total_per_side': self.plan.total_per_side,
                'injected_fail_keys': [[b, s] for b, s in sorted(
                    self.plan.injected_fail_keys(OLD))],
                'cutover_delay_s': self.plan.cutover_delay_s,
                'fail_delay_s': self.plan.fail_delay_s,
            },
            'timeline': self.timeline,
            'facts': {
                'old_retry_keys': old_retry,
                'old_nacked_first_keys': old_nacked_first,
                'new_nacked_keys': new_nacked,
                'new_retry_keys': new_retry,
                'business_failure_keys': failure_events,
                'old_completion_keys': [list(pair) for pair in
                                        self.ledger.completion_keys(OLD) if pair[0] >= 1],
                'new_completion_keys': [list(pair) for pair in
                                        self.ledger.completion_keys(NEW) if pair[0] >= 1],
                'old_completion_count': len([p for p in self.ledger.completion_keys(OLD)
                                             if p[0] >= 1]),
                'new_completion_count': len([p for p in self.ledger.completion_keys(NEW)
                                             if p[0] >= 1]),
                'routing_violations': routing_violations,
                'old_session_nack_count': old_audit['nack_count'],
                'new_session_nack_count': new_audit['nack_count'],
                'old_channel_number': old_audit['channel_number'],
                'old_multiple_frames': old_multiple,
                'session_audit': {'old': old_audit, 'new': new_audit},
                'ledger_stats': self.ledger.stats(),
            },
            'idle': {
                'gate_seconds': self.cfg.idle_gate_seconds,
                'recovery_seconds': self.recovery_seconds,
                'old_close_seconds': old_close_seconds,
                'baseline_idle_consumer': self.baseline_idle,
                'post_recovery_idle_consumer': post_idle,
                'baseline_census_available': bool(
                    self.baseline_census and self.baseline_census.get('available')),
            },
            'census': {'baseline_old': self.baseline_census,
                      'final': self.final_census},
            'samples': self.samples,
            'frame_events': self.frame_events,
        }
        return report

    @staticmethod
    def _session_audit(session: Optional[ConsumerSession]) -> dict[str, Any]:
        if session is None:
            return {}
        return {
            'session_id': session.session_id, 'side': session.side,
            'generation': session.generation,
            'channel_number': session.channel_number,
            'ack_count': session.ack_count, 'nack_count': session.nack_count,
            'per_tag_nacks': session.per_tag_nacks,
            'multiple_nack_count': len(session.multiple_nacks),
            'multiple_frames': session.multiple_nacks,
            'closed': session.closed,
        }
