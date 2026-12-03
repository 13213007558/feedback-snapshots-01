# test_queue_groups.py
#
# Acceptance tests for optional per-group capacity reservations on
# the Curio async Queue.
#
# The timing-critical scenario is orchestrated with Curio Events
# (explicit handoff gates) rather than wall-clock sleeps: the trace
# records the actual dequeue order, the point at which each group
# becomes writable again, and the point at which join() returns.

import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import curio
from curio import *
from curio.errors import CancelledError


class ItemGates:
    '''Three handoff gates for one queued item.'''

    def __init__(self):
        self.got = Event()      # consumer has dequeued the item
        self.hold = Event()     # driver keeps the item unacknowledged
        self.acked = Event()    # consumer has called task_done()


STOP = 'STOP'


async def wait_until(predicate, attempts=200, delay=0.01):
    for _ in range(attempts):
        if predicate():
            return
        await sleep(delay)
    raise AssertionError('timed out waiting for condition')


async def gated_consumer(queue, gates, trace, start=None):
    if start is not None:
        await start.wait()
    while True:
        item = await queue.get()
        trace.append('get:%s' % item)
        item_gates = gates[item]
        await item_gates.got.set()
        await item_gates.hold.wait()
        await queue.task_done()
        trace.append('done:%s' % item)
        await item_gates.acked.set()
        if item == STOP:
            return


async def acceptance_scenario():
    '''
    The exact acceptance narrative:

    * urgent group (capacity 2) is filled, then one normal task
      (capacity 1) is admitted;
    * one urgent producer is cancelled while sitting in the urgent
      put-waiter FIFO;
    * a second urgent producer finishes after the consumer has taken
      its item but before task_done();
    * the trace pins the real dequeue order, the moment each group
      becomes writable again (at get, not at ack), and when join()
      returns (only after every task_done()).
    '''
    trace = []
    queue = Queue(groups={'urgent': 2, 'normal': 1})
    gates = {}

    def gates_for(item):
        item_gates = ItemGates()
        gates[item] = item_gates
        return item_gates

    consume_start = Event()
    consumer = await spawn(gated_consumer(queue, gates, trace, consume_start))

    # The second urgent producer owns U1.  It enqueues U1 and then
    # stays alive on u1_exit so its termination can be placed inside
    # the get(U1) -> task_done(U1) window by the driver.
    u1_queued = Event()
    u1_exit = Event()
    gates_for('U1')

    async def urgent_producer_u1():
        await queue.put('U1', group='urgent')
        trace.append('queued:U1')
        await u1_queued.set()
        await u1_exit.wait()
        trace.append('ended:U1-producer')

    producer_u1 = await spawn(urgent_producer_u1())
    await u1_queued.wait()

    # Fill the urgent group to its reserved capacity of two.
    gates_for('U2')
    await queue.put('U2', group='urgent')
    trace.append('urgent-full')
    assert queue.group_qsize('urgent') == 2
    assert queue.group_full('urgent')

    # A normal task uses the normal group's own slot while urgent is full.
    gates_for('N1')
    await queue.put('N1', group='normal')
    trace.append('normal-admitted')
    assert queue.group_qsize('urgent') == 2
    assert queue.group_qsize('normal') == 1
    assert queue.qsize() == 3

    # First urgent producer: blocked in the urgent waiter FIFO and
    # cancelled there, before any item is admitted on its behalf.
    pc_ready = Event()

    async def cancelled_urgent_producer():
        trace.append('Pc:waiting')
        await pc_ready.set()
        try:
            await queue.put('U3', group='urgent')
            trace.append('Pc:unexpected-put')
        except CancelledError:
            trace.append('Pc:cancelled')
            raise

    pc = await spawn(cancelled_urgent_producer())
    await pc_ready.wait()
    await wait_until(lambda: len(queue._group_put_waiting['urgent']) == 1)
    assert len(queue._group_put_waiting['urgent']) == 1
    await pc.cancel()
    assert 'Pc:cancelled' in trace
    assert queue.group_qsize('urgent') == 2
    assert len(queue._group_put_waiting['urgent']) == 0
    assert queue.group_unfinished('urgent') == 2

    # A join watcher; join() must stay blocked until all acks arrive.
    join_returned = Event()

    async def join_watcher():
        await queue.join()
        trace.append('join-returned')
        await join_returned.set()

    joiner = await spawn(join_watcher())
    await wait_until(lambda: len(queue._join_waiting) == 1)
    assert not join_returned.is_set()

    # Release the consumer.  It dequeues U1 first.
    await consume_start.set()
    await gates['U1'].got.wait()
    trace.append('driver:observed-get-U1')
    assert trace.index('Pc:cancelled') < trace.index('get:U1')
    assert [label for label in trace if label.startswith('get:')] == ['get:U1']

    # U1's dequeue released an urgent slot immediately (U1 is still
    # unacknowledged): a fresh urgent put is admitted at once.
    gates_for('U4')
    await queue.put('U4', group='urgent')
    trace.append('urgent-writable-at-get-U1')
    assert queue.group_qsize('urgent') == 2  # U2 and U4 buffered

    # The second urgent producer ends now, inside the unacked window.
    assert not gates['U1'].acked.is_set()
    await u1_exit.set()
    await producer_u1.join()
    assert 'ended:U1-producer' in trace
    assert not join_returned.is_set()
    assert queue.group_unfinished('urgent') == 3  # U1 checked out + U2 + U4

    # Acknowledge U1.  The ledger returns to the urgent group, but the
    # global join still has outstanding work.
    await gates['U1'].hold.set()
    await gates['U1'].acked.wait()
    assert trace.index('get:U1') < trace.index('ended:U1-producer')
    assert trace.index('ended:U1-producer') < trace.index('done:U1')
    assert not join_returned.is_set()
    assert queue.group_unfinished('urgent') == 2

    # Consumer takes U2 (urgent) and parks before acknowledging.
    await gates['U2'].got.wait()
    assert [label for label in trace if label.startswith('get:')][-1] == 'get:U2'
    assert not join_returned.is_set()
    await gates['U2'].hold.set()
    await gates['U2'].acked.wait()

    # Consumer takes N1 (normal).  The normal group becomes writable at
    # this dequeue point, before N1 is acknowledged.
    await gates['N1'].got.wait()
    assert [label for label in trace if label.startswith('get:')][-1] == 'get:N1'
    gates_for('N2')
    await queue.put('N2', group='normal')
    trace.append('normal-writable-at-get-N1')
    assert queue.group_qsize('normal') == 1
    assert queue.group_unfinished('normal') == 2
    assert not join_returned.is_set()

    # Ack N1; consumer takes U4 (urgent).
    await gates['N1'].hold.set()
    await gates['N1'].acked.wait()
    await gates['U4'].got.wait()
    assert [label for label in trace if label.startswith('get:')][-1] == 'get:U4'
    await gates['U4'].hold.set()
    await gates['U4'].acked.wait()

    # Consumer takes N2 (normal) last among the real items.
    await gates['N2'].got.wait()
    assert [label for label in trace if label.startswith('get:')][-1] == 'get:N2'
    await gates['N2'].hold.set()
    await gates['N2'].acked.wait()

    # Every real item is now acknowledged; join() returns at this point.
    await wait_until(join_returned.is_set)
    assert join_returned.is_set()
    assert trace.index('done:N2') < trace.index('join-returned')
    assert queue._task_count == 0
    assert {name: queue.group_unfinished(name) for name in queue._group_caps} == {
        'urgent': 0, 'normal': 0}
    await joiner.join()

    # Drain the gated consumer with a sentinel.
    gates_for(STOP)
    await queue.put(STOP, group='normal')
    await gates[STOP].got.wait()
    await gates[STOP].hold.set()
    await gates[STOP].acked.wait()
    await consumer.join()

    dequeue_order = [
        label[4:] for label in trace
        if label.startswith('get:') and label != 'get:' + STOP
    ]
    assert dequeue_order == ['U1', 'U2', 'N1', 'U4', 'N2'], dequeue_order
    return trace


async def reserved_capacity_scenario():
    queue = Queue(groups={'urgent': 2, 'normal': 1})
    await queue.put('u1', group='urgent')
    await queue.put('u2', group='urgent')
    assert queue.group_full('urgent')
    assert not queue.group_full('normal')
    await queue.put('n1', group='normal')
    assert queue.group_full('normal')
    assert queue.qsize('urgent') == 2
    assert queue.qsize('normal') == 1

    for bad_groups in ({'a': 0}, {'a': -1}, {'a': '2'}, {'a': True}, {}):
        try:
            Queue(groups=bad_groups)
        except ValueError:
            pass
        else:
            raise AssertionError('accepted invalid groups %r' % (bad_groups,))

    try:
        await queue.put('x', group='secret')
    except ValueError:
        pass
    else:
        raise AssertionError('unknown group was accepted')

    grouped = GroupedQueue({'fast': 1})
    await grouped.put(1, group='fast')
    assert await grouped.get() == 1
    await grouped.task_done()
    await grouped.join()

    chinese = Queue(groups={'紧急': 1, '普通': 1})
    await chinese.put('紧急任务', group='紧急')
    await chinese.put('普通任务', group='普通')
    assert await chinese.get() == '紧急任务'
    await chinese.task_done()
    assert await chinese.get() == '普通任务'
    await chinese.task_done()
    await chinese.join()


async def cancel_waiter_then_wake_scenario():
    # A cancelled waiter leaves a stale FIFO entry; a later wake must
    # discard it and still deliver the free slot to a live waiter of
    # the same group.
    trace = []
    queue = Queue(groups={'urgent': 1})
    await queue.put('U0', group='urgent')

    ready = Event()

    async def blocked_producer(item, ready_event):
        await ready_event.set()
        await queue.put(item, group='urgent')
        trace.append('put:%s' % item)

    cancelled_task = await spawn(blocked_producer('U1', ready))
    await ready.wait()
    await wait_until(lambda: len(queue._group_put_waiting['urgent']) == 1)
    await cancelled_task.cancel()
    assert trace == []
    assert queue.group_qsize('urgent') == 1

    # Dequeue U0 frees the only slot; no live waiter exists yet.
    assert await queue.get() == 'U0'
    await queue.task_done()

    # Fill the slot again and stage a live waiter behind the stale entry.
    await queue.put('U2', group='urgent')
    ready2 = Event()
    survivor = await spawn(blocked_producer('U3', ready2))
    await ready2.wait()
    await wait_until(lambda: len(queue._group_put_waiting['urgent']) == 1)
    assert len(queue._group_put_waiting['urgent']._queue) == 2  # stale + live

    # The next dequeue wakes the live waiter despite the stale head entry.
    assert await queue.get() == 'U2'
    await wait_until(lambda: 'put:U3' in trace)
    await queue.task_done()

    assert await queue.get() == 'U3'
    await queue.task_done()
    await queue.join()
    await survivor.join()


async def wake_affinity_scenario():
    # A dequeue in one group wakes only that group's waiters; a blocked
    # producer retries against its own group's current capacity.
    trace = []
    queue = Queue(groups={'urgent': 1, 'normal': 1})
    await queue.put('U0', group='urgent')
    await queue.put('N0', group='normal')

    u_ready = Event()
    n_ready = Event()

    async def waiter(name, item, group, ready):
        await ready.set()
        await queue.put(item, group=group)
        trace.append(name)

    u_waiter = await spawn(waiter('Uwait', 'U1', 'urgent', u_ready))
    n_waiter = await spawn(waiter('Nwait', 'N1', 'normal', n_ready))
    await wait_until(lambda: len(queue._group_put_waiting['urgent']) == 1)
    await wait_until(lambda: len(queue._group_put_waiting['normal']) == 1)

    assert await queue.get() == 'U0'
    await wait_until(lambda: 'Uwait' in trace)
    assert 'Nwait' not in trace
    assert len(queue._group_put_waiting['normal']) == 1
    await queue.task_done()

    assert await queue.get() == 'N0'
    await wait_until(lambda: 'Nwait' in trace)
    await queue.task_done()

    assert await queue.get() == 'U1'
    await queue.task_done()
    assert await queue.get() == 'N1'
    await queue.task_done()
    await queue.join()
    await u_waiter.join()
    await n_waiter.join()


async def group_join_scenario():
    queue = Queue(groups={'urgent': 1, 'normal': 1})
    await queue.put('u', group='urgent')
    await queue.put('n', group='normal')

    urgent_joined = Event()

    async def urgent_joiner():
        await queue.join(group='urgent')
        await urgent_joined.set()

    urgent_task = await spawn(urgent_joiner())
    await wait_until(lambda: len(queue._group_join_waiting['urgent']) == 1)

    assert await queue.get() == 'u'
    await queue.task_done()
    await wait_until(urgent_joined.is_set)
    assert urgent_joined.is_set()

    global_joined = Event()

    async def global_joiner():
        await queue.join()
        await global_joined.set()

    global_task = await spawn(global_joiner())
    await wait_until(lambda: len(queue._join_waiting) == 1)
    assert not global_joined.is_set()

    assert await queue.get() == 'n'
    await queue.task_done()
    await wait_until(global_joined.is_set)
    await urgent_task.join()
    await global_task.join()


async def priority_group_scenario():
    queue = PriorityQueue(groups={'p': 3})
    await queue.put((2, 'b'), group='p')
    await queue.put((1, 'a'), group='p')
    await queue.put((3, 'c'), group='p')
    ordered = []
    for _ in range(3):
        ordered.append((await queue.get())[1])
        await queue.task_done()
    assert ordered == ['a', 'b', 'c'], ordered
    await queue.join()


async def ungrouped_rejects_group_scenario():
    queue = Queue(maxsize=1)
    await queue.put(1)
    try:
        await queue.put(2, group='urgent')
    except TypeError:
        pass
    else:
        raise AssertionError('group argument accepted on ungrouped queue')

    assert await queue.get() == 1
    await queue.task_done()
    await queue.join()


async def put_timeout_cancels_waiter_scenario():
    # A timeout delivered while a grouped put is blocked must remove the
    # waiter cleanly and leave the group usable afterwards.
    queue = Queue(groups={'urgent': 1})
    await queue.put('U0', group='urgent')
    try:
        await timeout_after(0.2, queue.put('U1', group='urgent'))
        raise AssertionError('expected TaskTimeout')
    except TaskTimeout:
        pass

    assert len(queue._group_put_waiting['urgent']) == 0
    assert queue.group_qsize('urgent') == 1

    assert await queue.get() == 'U0'
    await queue.task_done()
    await queue.put('U2', group='urgent')
    assert await queue.get() == 'U2'
    await queue.task_done()
    await queue.join()


async def producer_cancelled_after_delivery_scenario():
    # A producer whose put() has completed and whose item is already
    # checked out by a consumer is cancelled while the item is still
    # unacknowledged.  The queue's capacity and join accounting must not
    # depend on the producer task's lifetime: the slot was released at
    # get(), the unfinished ledger stays until task_done(), and join()
    # only returns after the consumer acknowledges the item.
    trace = []
    queue = Queue(groups={'urgent': 1})
    got = Event()
    hold = Event()
    acked = Event()

    async def consumer():
        item = await queue.get()
        trace.append('get:%s' % item)
        await got.set()
        await hold.wait()
        await queue.task_done()
        trace.append('done:%s' % item)
        await acked.set()

    consumer_task = await spawn(consumer())

    parked = Event()

    async def producer():
        await queue.put('U1', group='urgent')
        trace.append('put-returned')
        await parked.set()
        try:
            await Event().wait()
        except CancelledError:
            trace.append('producer-cancelled-after-handoff')
            raise

    producer_task = await spawn(producer())
    await parked.wait()
    await got.wait()

    assert 'get:U1' in trace
    assert not acked.is_set()
    assert queue.group_qsize('urgent') == 0
    assert queue.group_unfinished('urgent') == 1

    await producer_task.cancel()
    assert 'producer-cancelled-after-handoff' in trace

    join_returned = Event()

    async def join_watcher():
        await queue.join()
        await join_returned.set()

    joiner = await spawn(join_watcher())
    await wait_until(lambda: len(queue._join_waiting) == 1)
    assert not join_returned.is_set()
    assert queue.group_unfinished('urgent') == 1

    await hold.set()
    await acked.wait()
    await wait_until(join_returned.is_set)
    await joiner.join()
    await consumer_task.join()

    assert trace.index('get:U1') < trace.index('producer-cancelled-after-handoff')
    assert trace.index('producer-cancelled-after-handoff') < trace.index('done:U1')


def test_queue_groups_acceptance(kernel):
    trace = kernel.run(acceptance_scenario())
    assert trace.count('get:U1') == 1


def test_queue_groups_reserved_capacity(kernel):
    kernel.run(reserved_capacity_scenario())


def test_queue_groups_cancel_waiter_then_wake(kernel):
    kernel.run(cancel_waiter_then_wake_scenario())


def test_queue_groups_wake_affinity(kernel):
    kernel.run(wake_affinity_scenario())


def test_queue_groups_group_join(kernel):
    kernel.run(group_join_scenario())


def test_queue_groups_priority(kernel):
    kernel.run(priority_group_scenario())


def test_queue_groups_ungrouped_rejects_group(kernel):
    kernel.run(ungrouped_rejects_group_scenario())


def test_queue_groups_put_timeout(kernel):
    kernel.run(put_timeout_cancels_waiter_scenario())


def test_queue_groups_producer_cancelled_after_delivery(kernel):
    kernel.run(producer_cancelled_after_delivery_scenario())


async def _run_all_standalone():
    trace = await acceptance_scenario()
    print('--- acceptance trace ---')
    for index, label in enumerate(trace):
        print('%02d %s' % (index, label))
    print('acceptance scenario: %d events OK' % len(trace))
    await reserved_capacity_scenario()
    print('reserved capacity scenario OK')
    await cancel_waiter_then_wake_scenario()
    print('cancel-waiter-then-wake scenario OK')
    await wake_affinity_scenario()
    print('wake-affinity scenario OK')
    await group_join_scenario()
    print('group-join scenario OK')
    await priority_group_scenario()
    print('priority-group scenario OK')
    await ungrouped_rejects_group_scenario()
    print('ungrouped compatibility scenario OK')
    await put_timeout_cancels_waiter_scenario()
    print('put-timeout-cancels-waiter scenario OK')
    await producer_cancelled_after_delivery_scenario()
    print('producer-cancelled-after-delivery scenario OK')
    print('ALL QUEUE GROUP CHECKS PASSED')


if __name__ == '__main__':
    curio.run(_run_all_standalone())
