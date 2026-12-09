#!/usr/bin/env python3
"""FB-20261209-SS-T37 acceptance scenario.

Three independent producer entries (lab peers ``LAB_PEER=0..2``) continuously
add members to the same RQ group while a cutover between two independent Redis
instances (``LAB_OLD_*`` / ``LAB_NEW_*``) and a rollback take place. The
scenario also drives withdrawals, result cleanup/expiry and one out-of-band
dangling reference, then verifies from producer receipts that:

* every accepted member is enumerated exactly once per actual group on both
  sides after reconciliation;
* the same group-local number in different groups maps to distinct jobs and
  appears once per group;
* cleaned results are distinguishable from never-existed locals and from
  dangling member references;
* withdrawn members stay auditable as tombstones;
* healthy writes have zero failures;
* by-group audit P99 is below 100 ms.

Backends:
  --backend lab   (default when LAB_OLD_HOST is set; one process per peer)
  --backend fake  (local in-process FakeRedis + three threads; logic check only)

Exit code is non-zero when any acceptance assertion fails.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[0]
for path in (str(REPO_ROOT), str(SCRIPT_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)

from redis import Redis  # noqa: E402

from rq import Queue  # noqa: E402
from rq.group import Group, GroupCutover, GroupMemberState  # noqa: E402
from rq.job import Job, JobStatus  # noqa: E402
from rq.results import Result  # noqa: E402
from rq.utils import as_text  # noqa: E402

# The scenario never runs workers, so a dotted string reference is enough and
# keeps the peer containers free of any test-fixture import dependency.
JOB_FUNC = 'builtins.sum'

G_MAIN = 't37-main-group'
G_OTHER = 't37-other-group'
PER = 40  # jobs per entry per full phase
OVERLAP_PER = 10  # extra old-side writes per entry during the overlap window
P99_SAMPLES = 120
P99_LIMIT_MS = 100.0
BARRIER_TIMEOUT_S = 240


def b2s(value: Any) -> str:
    return as_text(value) if isinstance(value, bytes | str) else str(value)


def band(peer: int, phase: str, index: int) -> str:
    """Disjoint group-local number bands for the three entries/phases."""
    if phase == 'A':  # peer 0 owns locals 1..40 (shared with G_OTHER)
        return str(index) if peer == 0 else str(1000 * (peer + 1) + index)
    if phase == 'B':  # writes to NEW during cutover
        return str(300 * peer + 200 + index)
    if phase == 'O':  # overlap writes still landing on OLD
        return str(600 * (peer + 1) + index)
    if phase == 'C':  # rollback writes back to OLD
        return str(800 * (peer + 1) + 100 + index)
    raise ValueError(phase)


class Barriers:
    """Redis-backed barriers shared by lab peer processes (and fake threads)."""

    def __init__(self, coord: Redis, experiment: str, parties: int):
        self.coord = coord
        self.prefix = f'{experiment}:t37'
        self.parties = parties

    def wait(self, name: str) -> None:
        arrival = f'{self.prefix}:bar:{name}'
        gate = f'{self.prefix}:gate:{name}'
        count = int(self.coord.incr(arrival))
        if count >= self.parties:
            self.coord.set(gate, '1', ex=900)
        deadline = time.monotonic() + BARRIER_TIMEOUT_S
        while time.monotonic() < deadline:
            if self.coord.exists(gate):
                return
            time.sleep(0.02)
        raise TimeoutError(f'barrier {name} timed out')


class Scenario:
    def __init__(
        self,
        old: Redis,
        new: Redis,
        coord: Redis,
        experiment: str,
        peers: int,
        backend: str,
        evidence_dir: Path | None = None,
    ):
        self.old = old
        self.new = new
        self.coord = coord
        self.experiment = experiment
        self.peers = peers
        self.backend = backend
        self.barriers = Barriers(coord, experiment, peers)
        self.receipts_key = f'{experiment}:t37:receipts'
        self.evidence_dir = evidence_dir
        self.failures: list[str] = []
        self.fleet_stats: dict[str, dict[str, int]] = {}
        self.timing: dict[str, float] = {}

    # ------------------------------------------------------------------ utils
    def group(self, side: str, name: str) -> Group:
        return Group(name=name, connection=self.old if side == 'old' else self.new)

    def queue(self, side: str) -> Queue:
        return Queue('t37', connection=self.old if side == 'old' else self.new)

    def record_receipts(self, peer: int, receipts: list[dict[str, Any]], attempted: int, accepted: int) -> None:
        payload = json.dumps(
            {'receipts': receipts, 'attempted': attempted, 'accepted': accepted},
            ensure_ascii=False,
        )
        self.coord.hset(self.receipts_key, f'peer-{peer}', payload)

    def load_receipts(self) -> list[dict[str, Any]]:
        receipts: list[dict[str, Any]] = []
        for envelope in self._load_envelopes().values():
            receipts.extend(envelope['receipts'])
        return receipts

    def _load_envelopes(self) -> dict[str, dict[str, Any]]:
        raw = self.coord.hgetall(self.receipts_key)
        envelopes: dict[str, dict[str, Any]] = {}
        for field, value in raw.items():
            data = json.loads(b2s(value))
            if isinstance(data, dict) and 'receipts' in data:
                envelopes[b2s(field)] = data
        return envelopes

    def enqueue_batch(
        self, side: str, group_name: str, locals_: list[str], entry: str, *, result_ttl: int | None = None
    ) -> list[dict[str, Any]]:
        group = self.group(side, group_name)
        datas = [Queue.prepare_data(JOB_FUNC, args=([1, 2],), result_ttl=result_ttl) for local in locals_]
        jobs = group.enqueue_many(self.queue(side), datas, local_numbers=locals_, entry=entry)
        return [
            {'group': group_name, 'local': local, 'job_id': job.id, 'entry': entry} for local, job in zip(locals_, jobs)
        ]

    def withdraw(self, side: str, receipt: dict[str, Any]) -> None:
        job = Job.fetch(receipt['job_id'], connection=self.old if side == 'old' else self.new)
        job.delete()
        receipt['withdrawn'] = True

    # ------------------------------------------------------------- peer phases
    def peer_main(self, peer: int) -> list[dict[str, Any]]:
        receipts: list[dict[str, Any]] = []
        attempted = 0
        accepted = 0
        entry = f'entry-{peer}'

        self.barriers.wait('start')

        # Phase A: all three entries keep adding to the shared MAIN group on OLD.
        a_locals = [band(peer, 'A', i) for i in range(1, PER + 1)]
        batch_a = self.enqueue_batch('old', G_MAIN, a_locals, entry)
        receipts.extend(batch_a)
        attempted += len(a_locals)
        accepted += len(batch_a)
        if peer == 0:
            # The "other batch": a different group reusing the exact same local
            # numbers 1..40 as entry-0's phase-A members of G_MAIN.
            other_locals = [str(i) for i in range(1, PER + 1)]
            batch_other = self.enqueue_batch('old', G_OTHER, other_locals, 'entry-other')
            receipts.extend(batch_other)
            attempted += len(other_locals)
            accepted += len(batch_other)

        # Each entry withdraws two of its own accepted phase-A members.
        own_a = [r for r in receipts if r['group'] == G_MAIN and r['entry'] == entry]
        withdraw_indices = {0: (3, 4), 1: (3, 4), 2: (1, 2)}[peer]
        for index in withdraw_indices:
            self.withdraw('old', own_a[index - 1])

        self.record_receipts(peer, receipts, attempted, accepted)
        self.barriers.wait('a_written')

        if peer == 0:
            self.coordinator_after_phase_a()
        self.barriers.wait('after_migrate')

        # Phase B: cutover authoritative side is NEW; all entries write there,
        # while the overlap window still carries writes to OLD as well.
        b_locals = [band(peer, 'B', i) for i in range(1, PER + 1)]
        receipts_b = self.enqueue_batch('new', G_MAIN, b_locals, entry)
        receipts.extend(receipts_b)
        attempted += len(b_locals)
        accepted += len(receipts_b)
        o_locals = [band(peer, 'O', i) for i in range(1, OVERLAP_PER + 1)]
        receipts_o = self.enqueue_batch('old', G_MAIN, o_locals, entry)
        receipts.extend(receipts_o)
        attempted += len(o_locals)
        accepted += len(receipts_o)
        self.record_receipts(peer, receipts, attempted, accepted)
        self.barriers.wait('b_written')

        if peer == 0:
            GroupCutover(G_MAIN, self.old, self.new).sync(
                self.group('old', G_MAIN),
                self.group('new', G_MAIN),
                source_label='old',
                target_label='new',
            )
            # Phase B lives on NEW; push it back to OLD before the rollback.
            cutover = GroupCutover(G_MAIN, self.old, self.new)
            cutover.sync(cutover.new, cutover.old, source_label='new', target_label='old')
        self.barriers.wait('after_b_sync')

        # Phase C: rollback to OLD; entries keep adding on the restored side.
        c_locals = [band(peer, 'C', i) for i in range(1, PER + 1)]
        receipts_c = self.enqueue_batch('old', G_MAIN, c_locals, entry)
        receipts.extend(receipts_c)
        attempted += len(c_locals)
        accepted += len(receipts_c)
        self.record_receipts(peer, receipts, attempted, accepted)
        self.barriers.wait('c_written')

        if peer == 0:
            self.coordinator_finalize()
        self.barriers.wait('done')

        # Per-entry self check against both sides.
        self.peer_self_check(peer, receipts)
        return receipts

    # ------------------------------------------------------- coordinator steps
    def coordinator_after_phase_a(self) -> None:
        receipts = self.load_receipts()
        main_by_local = {r['local']: r for r in receipts if r['group'] == G_MAIN}
        other_by_local = {r['local']: r for r in receipts if r['group'] == G_OTHER}

        # Explicitly cleaned result for G_MAIN local '1' and G_OTHER local '1'.
        for group_name, local in ((G_MAIN, '1'), (G_OTHER, '1')):
            receipt = (main_by_local if group_name == G_MAIN else other_by_local)[local]
            job = Job.fetch(receipt['job_id'], connection=self.old)
            job.set_status(JobStatus.FINISHED)
            Result.create(job, Result.Type.SUCCESSFUL, ttl=300, return_value=f'clean-{group_name}-{local}')
            Result.delete_all(job)

        # Real TTL expiry of a result stream for G_MAIN local '2'.
        ttl_receipt = main_by_local['2']
        ttl_job = Job.fetch(ttl_receipt['job_id'], connection=self.old)
        ttl_job.set_status(JobStatus.FINISHED)
        Result.create(ttl_job, Result.Type.SUCCESSFUL, ttl=1, return_value='ttl-clean')
        time.sleep(1.6)

        # Inject an out-of-band dangling reference: the job hash is gone while
        # the group registry/ledger still points at it (the incident's missing
        # members), local 2002 is entry-1's phase-A second member and is not
        # withdrawn (its withdrawal targets are 2003/2004).
        dangling = main_by_local['2002']
        self.old.delete(Job.key_for(dangling['job_id']))

        # First cutover migration OLD -> NEW for both groups.
        for group_name in (G_MAIN, G_OTHER):
            cutover = GroupCutover(group_name, self.old, self.new)
            report = cutover.sync(cutover.old, cutover.new)
            print(f'[coordinator] first sync {group_name}: {report.to_dict()}', flush=True)

    def coordinator_finalize(self) -> None:
        # Converge both directions after rollback writes.
        for group_name in (G_MAIN, G_OTHER):
            cutover = GroupCutover(group_name, self.old, self.new)
            report_on = cutover.sync(cutover.old, cutover.new, source_label='old', target_label='new')
            report_no = cutover.sync(cutover.new, cutover.old, source_label='new', target_label='old')
            comparison = cutover.compare()
            print(
                f'[coordinator] final sync {group_name}: old->new={report_on.to_dict()} '
                f'new->old={report_no.to_dict()} compare={comparison}',
                flush=True,
            )
            if comparison['old_only'] or comparison['new_only'] or comparison['mismatched']:
                self.failures.append(f'{group_name} ledgers did not converge: {comparison}')

        self.verify_receipts()
        self.measure_p99()
        self.write_summary()

    # ------------------------------------------------------------- assertions
    def _audit_index(self, side: str, group_name: str) -> dict[str, Any]:
        audit = self.group(side, group_name).audit()
        return {member.local_no: member for member in audit.members}, audit

    def verify_receipts(self) -> None:
        envelopes = self._load_envelopes()
        self.fleet_stats = {
            field: {'attempted': int(data.get('attempted', 0)), 'accepted': int(data.get('accepted', 0))}
            for field, data in envelopes.items()
        }
        receipts = self.load_receipts()
        main_receipts = [r for r in receipts if r['group'] == G_MAIN]
        other_receipts = [r for r in receipts if r['group'] == G_OTHER]
        attempted_total = sum(stats['attempted'] for stats in self.fleet_stats.values())
        accepted_total = sum(stats['accepted'] for stats in self.fleet_stats.values())
        print(
            f'[verify] peers={sorted(self.fleet_stats)} receipts main={len(main_receipts)} '
            f'other={len(other_receipts)} writes attempted={attempted_total} accepted={accepted_total}',
            flush=True,
        )

        expected_total = self.peers * (PER * 3 + OVERLAP_PER) + PER  # peer 0 also feeds G_OTHER
        if attempted_total != accepted_total or accepted_total != len(receipts) or attempted_total != expected_total:
            self.failures.append(
                f'healthy writes not zero-failure: attempted={attempted_total} accepted={accepted_total} '
                f'receipts={len(receipts)} expected={expected_total} stats={self.fleet_stats}'
            )
        for field, stats in self.fleet_stats.items():
            if stats['attempted'] != stats['accepted']:
                self.failures.append(f'peer {field}: {stats}')

        for group_name, expected in ((G_MAIN, main_receipts), (G_OTHER, other_receipts)):
            locals_seen = [r['local'] for r in expected]
            if len(locals_seen) != len(set(locals_seen)):
                self.failures.append(f'{group_name}: duplicate local numbers in receipts')
            by_local_expected = {r['local']: r for r in expected}

            for side in ('old', 'new'):
                index, audit = self._audit_index(side, group_name)
                if audit.total != len(expected):
                    self.failures.append(
                        f'{group_name} on {side}: enumerated {audit.total} members, '
                        f'expected {len(expected)} (problems={audit.problems()})'
                    )
                if len(index) != len(expected):
                    self.failures.append(f'{group_name} on {side}: duplicate enumerated locals')
                for local, receipt in by_local_expected.items():
                    member = index.get(local)
                    if member is None:
                        self.failures.append(f'{group_name}/{local} missing from {side} enumeration')
                        continue
                    if member.job_id != receipt['job_id']:
                        self.failures.append(
                            f'{group_name}/{local} on {side}: job {member.job_id} != receipt {receipt["job_id"]}'
                        )
                    if receipt.get('withdrawn') and member.state != GroupMemberState.WITHDRAWN.value:
                        self.failures.append(f'{group_name}/{local} on {side}: withdrawn receipt state={member.state}')

        # Cross-group same local number must resolve to distinct jobs, once each.
        main_index_old, _ = self._audit_index('old', G_MAIN)
        other_index_old, _ = self._audit_index('old', G_OTHER)
        for local in ('1', '2', '3', '40'):
            main_member = main_index_old.get(local)
            other_member = other_index_old.get(local)
            if main_member is None or other_member is None:
                self.failures.append(f'cross-group local {local}: missing member')
            elif main_member.job_id == other_member.job_id:
                self.failures.append(f'cross-group same local {local} collapsed to one job')

        # Lifecycle distinctions on both sides.
        for side in ('old', 'new'):
            main_index, _ = self._audit_index(side, G_MAIN)
            other_index, _ = self._audit_index(side, G_OTHER)
            for group_name, index in ((G_MAIN, main_index), (G_OTHER, other_index)):
                cleaned = index.get('1')
                if cleaned is None or cleaned.state != JobStatus.FINISHED.value or cleaned.result_state != 'cleaned':
                    self.failures.append(
                        f'{group_name}/1 on {side}: expected finished+cleaned, got '
                        f'{None if cleaned is None else (cleaned.state, cleaned.result_state)}'
                    )
            ttl_member = main_index.get('2')
            if ttl_member is None or ttl_member.result_state != 'cleaned':
                self.failures.append(
                    f'G_MAIN/2 on {side}: expected TTL-cleaned result, got '
                    f'{None if ttl_member is None else ttl_member.result_state}'
                )
            dangling = main_index.get('2002')
            if dangling is None or dangling.state != GroupMemberState.DANGLING.value:
                self.failures.append(
                    f'G_MAIN/2002 on {side}: expected dangling reference, got '
                    f'{None if dangling is None else dangling.state}'
                )
            never_main = self.group(side, G_MAIN).inspect_local('999999')
            never_other = self.group(side, G_OTHER).inspect_local('999999')
            if never_main.state != GroupMemberState.NEVER_EXISTED.value:
                self.failures.append(f'G_MAIN/999999 on {side}: expected never_existed, got {never_main.state}')
            if never_other.state != GroupMemberState.NEVER_EXISTED.value:
                self.failures.append(f'G_OTHER/999999 on {side}: expected never_existed, got {never_other.state}')

        # The only audit problem after convergence should be the injected dangling.
        _, main_audit = self._audit_index('new', G_MAIN)
        problem_text = ' | '.join(main_audit.problems())
        if 'dangling members: 2002' not in problem_text:
            self.failures.append(f'unexpected audit problems on new G_MAIN: {problem_text}')

    def measure_p99(self) -> None:
        group = self.group('new', G_MAIN)
        for _ in range(10):
            group.audit()
        samples_ms: list[float] = []
        for _ in range(P99_SAMPLES):
            start = time.perf_counter()
            group.audit()
            samples_ms.append((time.perf_counter() - start) * 1000)
        samples_ms.sort()
        p50 = statistics.median(samples_ms)
        p99 = samples_ms[min(len(samples_ms) - 1, int(round(0.99 * (len(samples_ms) - 1))))]
        p95 = samples_ms[int(round(0.95 * (len(samples_ms) - 1)))]
        worst = max(samples_ms)
        self.timing = {
            'samples': len(samples_ms),
            'p50_ms': round(p50, 3),
            'p95_ms': round(p95, 3),
            'p99_ms': round(p99, 3),
            'max_ms': round(worst, 3),
            'members': group.audit().total,
        }
        print(f'[p99] by-group audit timing: {self.timing}', flush=True)
        if p99 >= P99_LIMIT_MS:
            self.failures.append(f'by-group query P99 {p99:.3f} ms >= {P99_LIMIT_MS} ms')

    def peer_self_check(self, peer: int, receipts: list[dict[str, Any]]) -> None:
        for receipt in receipts[:5]:
            for side in ('old', 'new'):
                member = self.group(side, receipt['group']).inspect_local(receipt['local'])
                if member.job_id != receipt['job_id']:
                    raise AssertionError(
                        f'peer {peer} self-check failed {receipt["group"]}/{receipt["local"]} on {side}'
                    )
        print(f'[peer {peer}] self-check OK receipts={len(receipts)} backend={self.backend}', flush=True)

    def write_summary(self) -> dict[str, Any]:
        ok = not self.failures
        summary = {
            'marker': 'LAB_T37_OK' if ok else 'LAB_T37_FAIL',
            'question': 'FB-20261209-SS-T37',
            'backend': self.backend,
            'experiment': self.experiment,
            'peers': self.peers,
            'groups': {'main': G_MAIN, 'other': G_OTHER},
            'peer_write_stats': self.fleet_stats,
            'timing': self.timing,
            'failures': self.failures,
        }
        print('T37_SUMMARY ' + json.dumps(summary, ensure_ascii=False), flush=True)
        print(summary['marker'], flush=True)
        if self.evidence_dir is not None:
            try:
                self.evidence_dir.mkdir(parents=True, exist_ok=True)
                path = self.evidence_dir / f't37-{self.experiment}-summary.json'
                path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
                print(f'[evidence] wrote {path}', flush=True)
            except OSError as error:
                print(f'[evidence] could not write evidence file: {error}', flush=True)
        return summary


def run_lab(peer: int) -> int:
    old_host = os.environ['LAB_OLD_HOST']
    old_port = int(os.environ.get('LAB_OLD_PORT', '6379'))
    new_host = os.environ['LAB_NEW_HOST']
    new_port = int(os.environ.get('LAB_NEW_PORT', '6379'))
    experiment = os.environ.get('LAB_EXPERIMENT', 'lab')
    peers = int(os.environ.get('LAB_PEERS', '3'))
    old = Redis(host=old_host, port=old_port, socket_timeout=15, socket_connect_timeout=10)
    new = Redis(host=new_host, port=new_port, socket_timeout=15, socket_connect_timeout=10)
    old.ping()
    new.ping()
    scenario = Scenario(old, new, old, experiment, peers, 'lab', evidence_dir=REPO_ROOT / 'cutover_verify' / 'evidence')
    try:
        scenario.peer_main(peer)
    except Exception:
        traceback.print_exc()
        return 1
    if peer == 0 and scenario.failures:
        return 1
    return 0


def run_fake() -> int:
    from fake_redis import FakeRedis

    old, new = FakeRedis(), FakeRedis()
    old.flushdb()
    new.flushdb()
    experiment = 'fake-t37'
    scenario = Scenario(old, new, old, experiment, 3, 'fake', evidence_dir=SCRIPT_DIR / 'evidence')
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(scenario.peer_main, peer) for peer in range(3)]
        for future in futures:
            future.result()
    summary = scenario.write_summary()
    return 0 if summary['marker'] == 'LAB_T37_OK' else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--peer', type=int, default=None)
    parser.add_argument('--backend', choices=('auto', 'lab', 'fake'), default='auto')
    args = parser.parse_args()
    backend = args.backend
    if backend == 'auto':
        backend = 'lab' if os.environ.get('LAB_OLD_HOST') else 'fake'
    if backend == 'fake':
        return run_fake()
    peer = args.peer if args.peer is not None else int(os.environ.get('LAB_PEER', '0'))
    return run_lab(peer)


if __name__ == '__main__':
    raise SystemExit(main())
