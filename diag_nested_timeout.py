#!/usr/bin/env python3
'''
diag_nested_timeout.py -- Offline diagnostic for nested Curio timeout windows.

Support only sees "Curio batch job timed out".  This diagnostic reproduces a
nested timeout scenario entirely offline (no arguments, no network) and
correlates three evidence layers onto the same job (task id):

  1. Kernel wakeups     -- actual timer maturities processed by the kernel
                           time queue (push / cancel / expired).
  2. Scope exceptions   -- the exact exception each timeout_after() context
                           manager receives at __aexit__ and what it decides
                           (swallow / convert / re-raise).
  3. Final exit states  -- how each job (task) actually terminates.

Scenario:
  * job "nested":  outer window expires AFTER an inner window.  The inner
    window expires first and is handled by the application; the job keeps
    running; then the outer window expires and terminates the job.
  * job "control": finishes its work well inside its window and exits
    normally.

Run:  python3 diag_nested_timeout.py
Output: ordered event timeline + verdicts on stdout, and a machine-readable
copy in diag_nested_timeout_report.json (written next to this script).
'''

import json
import os
import time

import curio
from curio import timeout_after, sleep, spawn, current_task
from curio.errors import TaskTimeout, TimeoutCancellationError, TaskError
import curio.time
import curio.kernel
from curio.timequeue import TimeQueue

# --- Tunables (fixed so the run is reproducible; no user parameters) ----
INNER_WINDOW = 0.20      # inner timeout_after() window
INNER_WORK = 0.45        # inner work overruns the inner window
OUTER_WINDOW = 0.60      # outer timeout_after() window
OUTER_WORK = 0.60        # post-inner work overruns the outer window
CONTROL_WINDOW = 2.0
CONTROL_WORK = 0.10

REPORT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           'diag_nested_timeout_report.json')

# --- Evidence recorder ----------------------------------------------------
_events = []
_seq = 0
_jobs = {}          # task id -> job label


def record(kind, task_id=None, **detail):
    global _seq
    _seq += 1
    _events.append({
        'seq': _seq,
        'clock': time.monotonic(),
        'job': _jobs.get(task_id, f'task-{task_id}' if task_id else 'kernel'),
        'task_id': task_id,
        'kind': kind,
        'detail': detail,
    })


def label_task(task, label):
    _jobs[task.id] = label


# --- Layer 1: kernel wakeups (instrument the kernel's own time queue) -----
class InstrumentedTimeQueue(TimeQueue):
    def push(self, item, expires):
        task_id, sleep_type = item
        record('timer-armed', task_id, sleep_type=sleep_type, deadline=expires)
        super().push(item, expires)

    def cancel(self, item, expires):
        task_id, sleep_type = item
        record('timer-disarmed', task_id, sleep_type=sleep_type, deadline=expires)
        super().cancel(item, expires)

    def expired(self, deadline):
        for tm, (task_id, sleep_type) in super().expired(deadline):
            record('kernel-wakeup', task_id, sleep_type=sleep_type,
                   deadline=tm, lateness=deadline - tm)
            yield tm, (task_id, sleep_type)


curio.kernel.TimeQueue = InstrumentedTimeQueue

# --- Layer 2: exceptions seen by each timeout scope -----------------------
_orig_aenter = curio.time._TimeoutAfter.__aenter__
_orig_aexit = curio.time._TimeoutAfter.__aexit__


async def _traced_aenter(self):
    task = await current_task()
    result = await _orig_aenter(self)
    record('scope-enter', task.id,
           deadline=self._clock, ignore=self._ignore,
           depth=len(self._deadlines))
    return result


async def _traced_aexit(self, ty, val, tb):
    task = await current_task()
    incoming = None if ty is None else f'{ty.__name__}{tuple(val.args)}'
    try:
        outcome = await _orig_aexit(self, ty, val, tb)
    except BaseException as exc:
        record('scope-exit', task.id, deadline=self._clock,
               incoming=incoming,
               decision=f'reraises:{type(exc).__name__}')
        raise
    record('scope-exit', task.id, deadline=self._clock,
           incoming=incoming,
           decision='swallowed' if outcome else 'propagates')
    return outcome


curio.time._TimeoutAfter.__aenter__ = _traced_aenter
curio.time._TimeoutAfter.__aexit__ = _traced_aexit

# --- Jobs ------------------------------------------------------------------
async def nested_job():
    '''Inner window expires first (handled by app), then the outer window.'''
    task = await current_task()
    try:
        async with timeout_after(OUTER_WINDOW):
            try:
                async with timeout_after(INNER_WINDOW):
                    await sleep(INNER_WORK)          # overruns inner window
                record('inner-unreached', task.id)   # must not happen
            except TaskTimeout as exc:
                record('inner-handled-by-app', task.id,
                       exception=f'TaskTimeout{exc.args}')
            # The job recovered from the inner timeout and keeps working.
            record('resumed-after-inner', task.id)
            await sleep(OUTER_WORK)                  # overruns outer window
            record('outer-unreached', task.id)       # must not happen
        return 'nested-completed'                    # must not happen
    except TaskTimeout as exc:
        record('outer-timeout-ends-job', task.id,
               exception=f'TaskTimeout{exc.args}')
        raise


async def control_job():
    '''Finishes well inside its window; exits normally.'''
    async with timeout_after(CONTROL_WINDOW):
        await sleep(CONTROL_WORK)
    return 'control-completed'


async def main():
    nested = await spawn(nested_job)
    label_task(nested, 'nested')
    control = await spawn(control_job)
    label_task(control, 'control')

    for task, label in ((nested, 'nested'), (control, 'control')):
        try:
            result = await task.join()
            record('job-exit', task.id, state='completed', result=result)
        except TaskError as exc:
            # join() wraps a crashed task's exception in TaskError; the
            # actual final exception of the job is the __cause__.
            cause = exc.__cause__
            record('job-exit', task.id, state='crashed',
                   final_exception=f'{type(cause).__name__}{cause.args}')
        except BaseException as exc:
            record('job-exit', task.id, state='error',
                   exception=f'{type(exc).__name__}{exc.args}')


# --- Verdicts ---------------------------------------------------------------
def _find(kind, job=None, **match):
    out = []
    for ev in _events:
        if ev['kind'] != kind:
            continue
        if job and ev['job'] != job:
            continue
        if all(ev['detail'].get(k) == v for k, v in match.items()):
            out.append(ev)
    return out


def verdicts():
    v = []
    wakes = _find('kernel-wakeup', 'nested', sleep_type='timeout')
    inner_wake = wakes[0] if wakes else None
    outer_wake = wakes[1] if len(wakes) > 1 else None
    inner_handled = _find('inner-handled-by-app', 'nested')
    resumed = _find('resumed-after-inner', 'nested')
    exits = _find('job-exit', 'nested')

    v.append(('V1 inner window expired first, before the outer one',
              bool(inner_wake and outer_wake and inner_handled
                   and inner_wake['seq'] < inner_handled[0]['seq']
                   < outer_wake['seq'])))
    v.append(('V2 job recovered by itself after the inner window expired '
              '(app caught TaskTimeout and the same task kept running)',
              bool(inner_handled and resumed
                   and inner_handled[0]['seq'] < resumed[0]['seq']
                   and not _find('inner-unreached', 'nested'))))
    outer_ended = (exits and exits[0]['detail']['state'] == 'crashed'
                   and exits[0]['detail'].get('final_exception', '').startswith('TaskTimeout')
                   and outer_wake and outer_wake['seq'] < exits[0]['seq']
                   and _find('outer-timeout-ends-job', 'nested')
                   and not _find('outer-unreached', 'nested'))
    v.append(('V3 outer request was ended by the OUTER window expiring '
              '(kernel timer -> TaskTimeout at the outer scope -> task exit), '
              'not by a peer cancel and not by normal completion',
              bool(outer_ended)))
    control_exit = _find('job-exit', 'control')
    v.append(('V4 control job completed normally inside its window',
              bool(control_exit
                   and control_exit[0]['detail']['state'] == 'completed'
                   and control_exit[0]['detail'].get('result') == 'control-completed')))
    return v


LIMITS = [
    'whether the inner window ever expired at all -- the final TaskTimeout '
    'looks identical whether one window or both windows fired;',
    'whether the application observed/handled the inner timeout, or it '
    'propagated past inner scopes untouched;',
    'whether the job recovered and made progress after the inner expiry, '
    'or was already stuck (no resume marker exists in the final exception);',
    'which layer\'s deadline actually fired -- TaskTimeout carries only the '
    'delivery clock (args[0]), not the identity of the expired deadline;',
    'whether termination was timer-driven or an external cancel racing the '
    'timer -- both surface as CancelledError subclasses;',
    'when the kernel actually woke to deliver the timeout, and how late the '
    'delivery was (kernel-wakeup lateness is only in the time-queue records).',
]


def main_report():
    curio.run(main)

    print('=== Event timeline (all events correlated by job / task id) ===')
    t0 = _events[0]['clock'] if _events else 0
    for ev in _events:
        detail = ', '.join(f'{k}={v!r}' for k, v in ev['detail'].items())
        print(f"#{ev['seq']:>3} t+{ev['clock'] - t0:7.3f}s "
              f"{ev['job']:<8} {ev['kind']:<22} {detail}")

    print('\nNote: a kernel-wakeup whose deadline no longer matches the '
          'task\'s armed timer is discarded by the kernel as stale\n'
          '(e.g. the inner job\'s sleep timer disarmed at the inner expiry '
          'matures later and is dropped).')

    print('\n=== Verdicts ===')
    results = verdicts()
    for text, ok in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {text}")

    print('\n=== If a ticket only has the final exception, these stay unconfirmed ===')
    for item in LIMITS:
        print(f'  - {item}')

    report = {
        'scenario': {
            'inner_window': INNER_WINDOW, 'inner_work': INNER_WORK,
            'outer_window': OUTER_WINDOW, 'outer_work': OUTER_WORK,
            'control_window': CONTROL_WINDOW, 'control_work': CONTROL_WORK,
        },
        'events': _events,
        'verdicts': [{'text': t, 'passed': ok} for t, ok in results],
        'unconfirmable_from_final_exception_only': LIMITS,
    }
    with open(REPORT_PATH, 'w') as f:
        json.dump(report, f, indent=2)
    print(f'\nReport written to {REPORT_PATH}')

    if not all(ok for _, ok in results):
        raise SystemExit(1)


if __name__ == '__main__':
    main_report()
