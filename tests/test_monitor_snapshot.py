# tests/test_monitor_snapshot.py
#
# Acceptance check for the Curio monitor's consistent job snapshot
# (curio.monitor.snapshot / Monitor.jobs).
#
# The scenario is driven entirely against a real Kernel with an
# Activation recording kernel lifecycle events:
#
#   * group "group-alpha" owns a long-lived job whose coroutine is
#     named duty_job (instance J1)
#   * group "group-probe" owns failing_job (instance B1), which raises
#     a distinctive RuntimeError while the check is in progress
#   * snapshot/display #1 is taken while J1 and B1 are alive and
#     attributed to their groups
#   * J1 exits; an identically named duty_job (instance J2) is rebuilt
#     inside a different group "group-bravo"
#   * B1 crashes with RuntimeError(FAIL_TOKEN)
#   * snapshot/display #2 is taken and reconciled with the kernel events
#
# The checks prove:
#   1. each snapshot is a frozen copy of actual task instances with the
#      owning group identity and the observation time;
#   2. display #1 keeps J1 -> group-alpha attribution after J1 exits
#      and J2 appears in group-bravo (no name-keyed mixing);
#   3. the abnormal exit of B1 stays tied to B1/group-probe and is not
#      backfilled by J2's same-name running record;
#   4. snapshot collection never calls send()/throw() on the observed
#      coroutines and leaves their frame/cycles untouched;
#   5. the existing internal live-stack query (monitor.where) still
#      works unchanged.
#
# Run the printed evidence directly:
#     .venv/bin/python tests/test_monitor_snapshot.py
# Or with pytest:
#     .venv/bin/python -m pytest tests/test_monitor_snapshot.py -q

import io
import json
import logging
import sys

from curio import Kernel, TaskGroup, Event, Task, spawn, sleep
from curio.errors import TaskError
from curio.kernel import Activation
from curio.monitor import Monitor, snapshot, format_snapshot, where as monitor_where

FAIL_TOKEN = 'check-window-57375'
SAME_JOB_NAME = 'duty_job'


# ----------------------------------------------------------------------
# Controlled workload coroutines.  duty_job is one function object
# spawned twice, so both instances expose the identical public name.
# ----------------------------------------------------------------------

async def duty_job(gate):
    await gate.wait()
    return 'job-ok'


async def failing_job(gate, token):
    await gate.wait()
    raise RuntimeError(f'probe failure {token}')


async def parked_job(gate):
    await gate.wait()


async def wait_state(task, state, tries=500):
    '''Poll a task's scheduler state, yielding the kernel while waiting.'''
    for _ in range(tries):
        if task.state == state:
            return True
        await sleep(0)
    return task.state == state


# ----------------------------------------------------------------------
# Kernel event log (the "kernel events" used to cross-check the displays)
# ----------------------------------------------------------------------

class KernelEventLog(Activation):
    def __init__(self):
        self.events = []

    def _record(self, kind, task):
        group = task.taskgroup
        exc = task._final_exc
        self.events.append({
            'seq': len(self.events) + 1,
            'kind': kind,
            'task_id': task.id,
            'name': task.name,
            'group_id': group.gid if group is not None else None,
            'group_name': group.name if group is not None else None,
            'state': task.state,
            'exc': type(exc).__name__ if exc is not None else None,
        })

    def created(self, task):
        self._record('created', task)

    def terminated(self, task):
        self._record('terminated', task)


# ----------------------------------------------------------------------
# The two-read scenario.  Everything here runs inside one kernel run;
# snapshot() is a synchronous, attribute-only read, so the read points
# are exact and no coroutine is advanced by collection.
# ----------------------------------------------------------------------

async def run_scenario(kernel, log):
    alpha = TaskGroup(name='group-alpha')
    bravo = TaskGroup(name='group-bravo')
    probe = TaskGroup(name='group-probe')

    gate_old = Event()
    gate_new = Event()
    gate_bad = Event()

    old_job = await alpha.spawn(duty_job, gate_old)
    bad_job = await probe.spawn(failing_job, gate_bad, FAIL_TOKEN)
    if not await wait_state(old_job, 'EVENT_WAIT'):
        raise RuntimeError('old same-named job did not reach EVENT_WAIT')
    if not await wait_state(bad_job, 'EVENT_WAIT'):
        raise RuntimeError('probe job did not reach EVENT_WAIT')

    # ---- Read #1: old duty_job in alpha + failing job in probe --------
    snap1 = snapshot(kernel)
    display1 = format_snapshot(snap1, io.StringIO())
    seq_at_snap1 = len(log.events)

    # ---- Controlled event A: the alpha same-named instance exits -------
    await gate_old.set()
    await old_job.join()

    # ---- Controlled event B: same name rebuilt in another group -------
    new_job = await bravo.spawn(duty_job, gate_new)
    if not await wait_state(new_job, 'EVENT_WAIT'):
        raise RuntimeError('rebuilt same-named job did not reach EVENT_WAIT')

    # ---- Controlled event C: the probe task errors during the check --
    await gate_bad.set()
    bad_cause = None
    try:
        await bad_job.join()
    except TaskError as exc:
        bad_cause = exc.__cause__

    # ---- Read #2: replacement duty_job in bravo; probe crashed --------
    snap2 = snapshot(kernel)
    display2 = format_snapshot(snap2, io.StringIO())
    seq_at_snap2 = len(log.events)

    # Exercise the actual monitor command dispatch (no socket/thread).
    monitor = Monitor(kernel)
    loop_buf = io.StringIO()
    monitor.interactive_loop(loop_buf, iter(['jobs\n', 'quit\n']))
    loop_text = loop_buf.getvalue()

    # The internal live-stack query keeps its existing implementation.
    where_buf = io.StringIO()
    monitor_where(new_job.id, kernel, where_buf)
    where_text = where_buf.getvalue()

    # Direct before/after evidence that a snapshot does not advance the
    # blocked replacement coroutine.
    frame = new_job.coro.cr_frame
    frame_line_before = frame.f_lineno if frame is not None else None
    cycles_before = new_job.cycles
    extra_snapshot = snapshot(kernel)
    frame = new_job.coro.cr_frame
    frame_line_after = frame.f_lineno if frame is not None else None
    cycles_after = new_job.cycles

    # Clean shutdown of the remaining controlled job.
    await gate_new.set()
    await new_job.join()

    return {
        'log': log,
        'alpha_gid': alpha.gid,
        'bravo_gid': bravo.gid,
        'probe_gid': probe.gid,
        'alpha_name': alpha.name,
        'bravo_name': bravo.name,
        'probe_name': probe.name,
        'old_id': old_job.id,
        'new_id': new_job.id,
        'bad_id': bad_job.id,
        'snap1': snap1,
        'snap2': snap2,
        'extra_snapshot': extra_snapshot,
        'display1': display1,
        'display2': display2,
        'loop_text': loop_text,
        'where_text': where_text,
        'bad_cause': bad_cause,
        'seq_at_snap1': seq_at_snap1,
        'seq_at_snap2': seq_at_snap2,
        'seq_at_cleanup': len(log.events),
        'frame_before': frame_line_before,
        'frame_after': frame_line_after,
        'cycles_before': cycles_before,
        'cycles_after': cycles_after,
        'json_payload': json.dumps(snap2.as_dict(), sort_keys=True),
    }


def run_check(verbose=False):
    log = KernelEventLog()
    kernel = Kernel(activations=[log])
    try:
        report = kernel.run(run_scenario, kernel, log)
    finally:
        kernel.run(shutdown=True)
    verify_report(report)
    if verbose:
        print_reconciliation(report)
    return report


# ----------------------------------------------------------------------
# Assertions tying kernel events to the two frozen displays
# ----------------------------------------------------------------------

def _events_for(report, task_id):
    return [event for event in report['log'].events if event['task_id'] == task_id]


def verify_report(report):
    snap1 = report['snap1']
    snap2 = report['snap2']
    old_id = report['old_id']
    new_id = report['new_id']
    bad_id = report['bad_id']

    old_view_1 = snap1.get(old_id)
    new_view_2 = snap2.get(new_id)
    bad_view_1 = snap1.get(bad_id)

    # --- Same public name, but distinct actual instances ----------------
    assert old_view_1 is not None, 'display #1 must contain the old duty_job instance'
    assert bad_view_1 is not None, 'display #1 must contain the probe job'
    assert new_view_2 is not None, 'display #2 must contain the rebuilt duty_job'
    assert old_view_1.name == new_view_2.name == SAME_JOB_NAME
    assert len({old_id, new_id, bad_id}) == 3

    # --- Display #1 freezes the read-time attribution (alpha) -----------
    assert old_view_1.task_id == old_id
    assert old_view_1.group_id == report['alpha_gid']
    assert old_view_1.group_name == report['alpha_name']
    assert old_view_1.status == 'running'
    assert old_view_1.state != 'TERMINATED'
    assert old_view_1.observed_at == snap1.taken_at
    assert bad_view_1.group_id == report['probe_gid']
    assert bad_view_1.group_name == report['probe_name']
    assert bad_view_1.status == 'running'

    # The frozen snapshot object is unchanged after the world moves on:
    # the old instance still reports the attribution it had at read time.
    assert snap1.get(old_id).group_id == report['alpha_gid']
    assert snap1.get(old_id).group_name == report['alpha_name']
    assert old_id in snap1 and old_id not in snap2
    assert bad_id in snap1 and bad_id not in snap2

    # Rendered display #1 shows alpha + probe rows and no bravo group.
    assert str(old_id) in report['display1']
    assert str(bad_id) in report['display1']
    assert report['alpha_name'] in report['display1']
    assert report['probe_name'] in report['display1']
    assert report['bravo_name'] not in report['display1']

    # --- Display #2 correlates the replacement with the OTHER group -----
    assert new_view_2.group_id == report['bravo_gid']
    assert new_view_2.group_name == report['bravo_name']
    assert new_view_2.status == 'running'
    assert new_view_2.observed_at == snap2.taken_at
    assert snap2.for_name(SAME_JOB_NAME) == (new_view_2,)
    assert new_id in snap2
    assert report['bravo_name'] in report['display2']
    assert report['alpha_name'] not in report['display2']
    assert report['probe_name'] not in report['display2']
    assert str(new_id) in report['display2']
    assert SAME_JOB_NAME in report['loop_text']
    assert 'Task' in report['loop_text']
    assert report['bravo_name'] in report['loop_text']
    assert 'Leaving monitor.' in report['loop_text']

    # --- Kernel events reconcile with the ordering of the two reads -----
    events = report['log'].events

    # The activation also sees the kernel's internal loopback task and
    # the top-level scenario task; only compare the controlled instances.
    old_events = _events_for(report, old_id)
    assert [event['kind'] for event in old_events] == ['created', 'terminated']
    old_created, old_term = old_events
    new_events = _events_for(report, new_id)
    assert [event['kind'] for event in new_events] == ['created', 'terminated']
    new_created, new_term = new_events
    bad_events = _events_for(report, bad_id)
    assert [event['kind'] for event in bad_events] == ['created', 'terminated']
    bad_created, bad_term = bad_events

    # No termination event exists before display #1 is read.
    assert all(event['kind'] == 'created' for event in events[:report['seq_at_snap1']])
    assert old_created['seq'] <= report['seq_at_snap1']
    assert bad_created['seq'] <= report['seq_at_snap1']

    # Between the reads: old exits (with alpha attribution), the
    # same-named replacement is created in bravo, then probe crashes.
    assert old_term['seq'] > report['seq_at_snap1']
    assert old_term['group_id'] == report['alpha_gid']
    assert old_term['group_name'] == report['alpha_name']
    assert old_term['exc'] is None

    assert new_created['seq'] > old_term['seq'], 'rebuild must follow the old exit'
    assert new_created['name'] == SAME_JOB_NAME
    assert new_term['group_id'] == report['bravo_gid']
    assert new_term['exc'] is None
    assert new_term['seq'] == report['seq_at_cleanup']

    assert bad_term['seq'] > report['seq_at_snap1']
    assert bad_term['seq'] == report['seq_at_snap2'], 'read #2 follows the probe crash'
    assert bad_term['group_id'] == report['probe_gid']
    assert bad_term['group_name'] == report['probe_name']
    assert bad_term['exc'] == 'RuntimeError'
    assert isinstance(report['bad_cause'], RuntimeError)
    assert FAIL_TOKEN in str(report['bad_cause'])

    # Total order of the controlled lifecycle events.
    assert (old_created['seq'] < bad_created['seq'] < old_term['seq']
            < new_created['seq'] < bad_term['seq'] < new_term['seq'])

    # --- Abnormal exit is not backfilled by the new same-name instance -
    # The only live duty_job record at read #2 is J2 in bravo/running;
    # the RuntimeError is attached solely to B1 in probe via events.
    duty_rows_at_snap2 = snap2.for_name(SAME_JOB_NAME)
    assert len(duty_rows_at_snap2) == 1
    assert duty_rows_at_snap2[0].task_id == new_id
    assert duty_rows_at_snap2[0].group_id == report['bravo_gid']
    assert not any(record.status == 'failed' for record in snap2.records)
    assert bad_term['task_id'] != new_id
    assert bad_term['group_id'] != report['bravo_gid']

    # --- Snapshot collection must not advance observed coroutines ------
    assert report['frame_before'] == report['frame_after']
    assert report['cycles_before'] == report['cycles_after']

    # --- Existing live-stack query still works through the old path ----
    assert 'Stack for' in report['where_text']
    assert SAME_JOB_NAME in report['where_text']
    assert 'test_monitor_snapshot' in report['where_text']

    # --- Ticket payload is plain JSON data -----------------------------
    payload = json.loads(report['json_payload'])
    assert 'taken_at' in payload and payload['tasks']


def run_no_advance_check():
    send_calls = 0
    original_send = Task.send

    async def scenario(kernel):
        gate = Event()
        task = await spawn(parked_job, gate)
        if not await wait_state(task, 'EVENT_WAIT'):
            raise RuntimeError('parked job did not reach EVENT_WAIT')

        frame = task.coro.cr_frame
        lineno_before = frame.f_lineno if frame is not None else None
        cycles_before = task.cycles

        def counting_send(self, value):
            nonlocal send_calls
            send_calls += 1
            return original_send(self, value)

        Task.send = counting_send
        try:
            first = snapshot(kernel)
            second = snapshot(kernel)
        finally:
            Task.send = original_send

        frame = task.coro.cr_frame
        lineno_after = frame.f_lineno if frame is not None else None
        cycles_after = task.cycles

        view = first.get(task.id)
        assert view is not None and view.name == 'parked_job'
        await gate.set()
        await task.join()
        return {
            'send_calls': send_calls,
            'lineno_before': lineno_before,
            'lineno_after': lineno_after,
            'cycles_before': cycles_before,
            'cycles_after': cycles_after,
            'snapshot_rows': len(second),
        }

    kernel = Kernel()
    try:
        result = kernel.run(scenario, kernel)
    finally:
        kernel.run(shutdown=True)

    assert result['send_calls'] == 0, f'snapshot drove {result["send_calls"]} send() calls'
    assert result['lineno_before'] == result['lineno_after'], result
    assert result['cycles_before'] == result['cycles_after'], result
    return result


# ----------------------------------------------------------------------
# Human-readable evidence for the on-call / review record
# ----------------------------------------------------------------------

def print_reconciliation(report):
    print('=' * 78)
    print('Curio monitor snapshot acceptance check (question FB-20261207-WORK-57375)')
    print('=' * 78)
    print('\n--- Display read #1 (before exit/rebuild/crash) ---')
    print(report['display1'], end='')
    print('\n--- Kernel events (Activation created/terminated) ---')
    for event in report['log'].events:
        group = f'{event["group_id"]}:{event["group_name"]}' if event['group_id'] is not None else '-'
        exc = f' exc={event["exc"]}' if event['exc'] else ''
        print(f'  #{event["seq"]:<2} {event["kind"]:<10} task={event["task_id"]:<2} '
              f'name={event["name"]:<12} group={group:<28} state={event["state"]}{exc}')
    print('\n--- Display read #2 (after exit + same-name rebuild + probe crash) ---')
    print(report['display2'], end='')
    print('\n--- Monitor interactive command `jobs` (dispatch path) ---')
    print(report['loop_text'], end='')
    print('\n--- Existing internal live-stack query `where` (unchanged) ---')
    print(report['where_text'], end='')
    print('\n--- Reconciliation ---')
    checks = [
        f'display #1 keeps task {report["old_id"]} ({SAME_JOB_NAME}) -> '
        f'group {report["alpha_gid"]}:{report["alpha_name"]}',
        f'display #2 maps the rebuilt {SAME_JOB_NAME} task {report["new_id"]} -> '
        f'group {report["bravo_gid"]}:{report["bravo_name"]} (distinct instance id)',
        f'probe task {report["bad_id"]} exited with {type(report["bad_cause"]).__name__}: '
        f'{report["bad_cause"]}; attribution stays group {report["probe_gid"]}:'
        f'{report["probe_name"]}',
        'frozen snapshot #1 records are unchanged after the world transitions',
        'snapshot collection performed zero coroutine send() calls',
        'where/traceback live-stack path still returns the blocked frame',
    ]
    for line in checks:
        print(f'  PASS  {line}')
    print('=' * 78)
    print('ALL SNAPSHOT ACCEPTANCE CHECKS PASSED')
    print('=' * 78)


# ----------------------------------------------------------------------
# pytest entry points
# ----------------------------------------------------------------------

def test_two_reads_reconcile_with_kernel_events():
    run_check(verbose=False)


def test_snapshot_does_not_advance_observed_coroutines():
    result = run_no_advance_check()
    assert result['snapshot_rows'] >= 2


def main():
    logging.basicConfig(
        level=logging.INFO,
        format='%(levelname)s %(name)s: %(message)s',
    )
    # The probe crash is captured as a kernel event and asserted below;
    # quiet the kernel's own crash traceback so the transcript focuses
    # on the two displays and the reconciliation.
    logging.getLogger('curio.kernel').setLevel(logging.CRITICAL)
    run_check(verbose=True)
    advance = run_no_advance_check()
    print(f'\nNo-advance guard: send_calls={advance["send_calls"]}, '
          f'frame line {advance["lineno_before"]}->{advance["lineno_after"]}, '
          f'cycles {advance["cycles_before"]}->{advance["cycles_after"]}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
