#!/usr/bin/env python
"""Acceptance scenario: scoped capabilities along a task chain.

Feedback task FB-20261202-WORK-57028 (``huey``):

    A background task schedules another task after completing normally. Some
    steps may only run inside an approved work chain. At submission time the
    caller registers a capability for an explicit successor step; the grant is
    serialized with the task and, after the task is re-read (deserialized) and
    the queue is drained, the same boundary still holds.

This script runs exactly the acceptance layout from the prompt:

  * two ordinary work chains (root -> the same protected successor function);
    chain A has an approval registered for that explicit successor at submit
    time, chain B has none;
  * one independently enqueued task wrapping the very same function (same
    registry identifier, but no chain message and therefore no grant).

It reads the actual execution records and the remaining queue, prints the
denial reasons, and performs an explicit serialize -> deserialize replay of a
granted successor. It exits 0 only when the approval reached exactly the
correct successor step.

Run from the repository root with the project virtualenv::

    .venv/bin/python examples/capability_chain.py
"""

import logging
import os
import sys

# Allow running straight from a checkout without installing huey.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from huey import Capability  # noqa: E402
from huey import MemoryHuey  # noqa: E402
from huey import signals  # noqa: E402
from huey.exceptions import CapabilityDenied  # noqa: E402
from huey.utils import Error  # noqa: E402

# The scenario collects evidence itself; keep huey's own traceback logging quiet.
logging.getLogger('huey').setLevel(logging.CRITICAL)

huey = MemoryHuey(name='capability-chain-acceptance', utc=False)

EXECUTION_RECORDS = []
EXECUTION_TRACE = []
DENIALS = []


@huey.task(required_capability='chain.approve')
def protected_step(chain_id):
    """Privileged successor: only callable with a matching chain capability."""
    EXECUTION_RECORDS.append(('protected_step', chain_id))
    return 'approved-result:%s' % chain_id


@huey.task()
def chain_root(chain_id):
    """Ordinary chain head; schedules the successor the normal way."""
    EXECUTION_RECORDS.append(('chain_root', chain_id))
    protected_step(chain_id)


@huey.signal(signals.SIGNAL_EXECUTING)
def _trace_executing(signal_name, task):
    EXECUTION_TRACE.append((
        type(task).__name__, task.args,
        [('%s->%s/%s' % (cap.action or '*', cap.target or '*',
                         cap.chain or '*')) for cap in task.capabilities]))


@huey.signal(signals.SIGNAL_CAPABILITY_DENIED)
def _record_denial(signal_name, task, exc):
    DENIALS.append({
        'task': type(task).__name__,
        'identifier': huey.task_identifier(task),
        'id': task.id,
        'args': task.args,
        'exc': exc,
        'reason': str(exc),
    })


def _stored_error(task_id):
    raw = huey.storage.peek_data(task_id)
    if raw is None:
        return None
    stored = huey.serializer.deserialize(raw)
    return stored.metadata.get('error') if isinstance(stored, Error) else None


def drain_queue():
    processed = 0
    while True:
        task = huey.dequeue()
        if task is None:
            break
        processed += 1
        huey.execute(task)
    return processed


def main():
    protected_id = huey.task_identifier(protected_step)
    print('=' * 72)
    print('Capability chain acceptance — FB-20261202-WORK-57028')
    print('queue backend: MemoryStorage (serialized messages, manual drain)')
    print('protected step registry id: %s' % protected_id)
    print('=' * 72)

    # --- Submit the two ordinary chains and the independent same-name task.
    print('\n[submit] chain A head: register grant for explicit successor')
    head_a = chain_root.s('A')
    huey.enqueue(head_a, capabilities=[
        Capability(action='chain.approve', target=protected_id, chain='A',
                   granted_by='approval-service', token='approval-A-0001')])

    print('[submit] chain B head: ordinary chain, no capability registered')
    huey.enqueue(chain_root.s('B'))

    print('[submit] independent enqueue of the same function: protected_step(IND)')
    protected_step('IND')

    queued_heads = huey.pending()
    print('\n[queue] %d head message(s) readable before draining:' %
          len(queued_heads))
    for task in queued_heads:
        grants = ['%s(target=%s,chain=%s)' % (c.action, c.target, c.chain)
                  for c in task.capabilities]
        print('  - %s args=%s grants=%s' %
              (huey.task_identifier(task), task.args, grants or '[]'))

    # --- Drain: every hop is dequeued (deserialized) then executed.
    processed = drain_queue()
    core_records = list(EXECUTION_RECORDS)
    core_denials = list(DENIALS)
    print('\n[run] drained %d message(s) through dequeue()/execute()' % processed)

    print('\n[records] actual task execution trace (signal: executing):')
    for name, args, grants in EXECUTION_TRACE:
        print('  execute %-16s args=%-8s carried=%s' %
              (name, args, grants or '[]'))

    print('\n[records] side-effect execution records:')
    for step, chain_id in core_records:
        print('  %-16s chain=%s' % (step, chain_id))

    print('\n[denials] %d capability rejection(s) with reasons:' %
          len(core_denials))
    for denial in core_denials:
        print('  - task=%s args=%s' % (denial['task'], denial['args']))
        print('    identifier: %s' % denial['identifier'])
        print('    reason: %s' % denial['reason'])
        stored_error = _stored_error(denial['id'])
        if stored_error:
            print('    stored result error: %s' % stored_error.splitlines()[0])

    remaining = huey.pending()
    print('\n[queue] remaining queue after drain: count=%d items=%s' %
          (huey.pending_count(),
           [(huey.task_identifier(t), t.args) for t in remaining]))

    # --- Explicit serialization / re-read proof for a granted successor.
    print('\n[reread] explicit serialize_task -> deserialize_task replay')
    replay = protected_step.s('REPLAY').grant(
        action='chain.approve', chain='REPLAY', token='approval-R')
    raw_message = huey.serialize_task(replay)
    reread = huey.deserialize_task(raw_message)
    roundtrip_ok = reread.capabilities == replay.capabilities
    print('  serialized %d bytes; restored capabilities: %s' %
          (len(raw_message), reread.capabilities))
    print('  requirement on restored step: %s' % reread.required_capability)
    huey.execute(reread)
    replay_ran = ('protected_step', 'REPLAY') in EXECUTION_RECORDS

    bare_raw = huey.serialize_task(protected_step.s('NO-GRANT'))
    bare_reread = huey.deserialize_task(bare_raw)
    huey.execute(bare_reread)
    replay_denied = any(d['args'] == ('NO-GRANT',) for d in DENIALS)

    # --- Verdict against the acceptance statement.
    expected_records = [
        ('chain_root', 'A'),
        ('chain_root', 'B'),
        ('protected_step', 'A'),
    ]
    denial_by_arg = {d['args'][0]: d for d in core_denials}
    checks = {
        'approved successor A executed exactly once':
            core_records == expected_records,
        'ordinary chain B successor rejected with a reason':
            ('B' in denial_by_arg and
             'chain.approve' in denial_by_arg['B']['reason']),
        'independent same-name task IND rejected with a reason':
            ('IND' in denial_by_arg and
             'chain.approve' in denial_by_arg['IND']['reason']),
        'exactly the two expected rejections':
            len(core_denials) == 2 and
            sorted(denial_by_arg) == ['B', 'IND'] and
            all(isinstance(d['exc'], CapabilityDenied)
                for d in core_denials),
        'remaining queue empty after draining':
            huey.pending_count() == 0 and remaining == [],
        'grant survives serialize/deserialize':
            roundtrip_ok,
        're-read granted successor still executes':
            replay_ran,
        're-read ungranted successor still denied':
            replay_denied,
    }

    print('\n[verdict]')
    all_ok = True
    for label, ok in checks.items():
        print('  [%s] %s' % ('PASS' if ok else 'FAIL', label))
        all_ok = all_ok and ok

    print('\n' + '=' * 72)
    if all_ok:
        print('ACCEPTANCE PASS: approval carried to the correct successor '
              '(chain A); chain B and the independent same-name task were '
              'denied at the same boundary.')
        print('=' * 72)
        return 0
    print('ACCEPTANCE FAIL: see failed checks above.')
    print('=' * 72)
    return 1


if __name__ == '__main__':
    sys.exit(main())
