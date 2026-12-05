import asyncio

import pytest

from aws_xray_sdk.core.async_context import AsyncContext
from aws_xray_sdk.core.emitters.udp_emitter import UDPEmitter
from aws_xray_sdk.core.exceptions.exceptions import ScopedTagNotFoundException
from aws_xray_sdk.core.scoped_tags import ScopedTagRegistry, STORAGE_KEY
from tests.util import get_new_stubbed_recorder


class InMemoryEmitter(UDPEmitter):
    """Records every emitted entity in send order without touching the network."""

    def __init__(self):
        super().__init__('127.0.0.1:2000')
        self.sent = []

    def send_entity(self, entity):
        self.sent.append(entity)


class LocalOnlyTagRegistry(ScopedTagRegistry):
    """Naive baseline: ending a lifecycle only clears the current task's storage.

    Descendant tasks keep their inherited copy of the tag and can still read
    it after the owning request ended. Tests use this to prove the shared
    lifecycle registry closes the gap.
    """

    def close_tag(self, name):
        tags = getattr(self._local, STORAGE_KEY, None)
        if not tags or name not in tags:
            raise ScopedTagNotFoundException('no registered scoped tag named %r' % name)

        # Naive behavior: discard the tag map from the current task only. The
        # descendant inherited its own pointer to the same map before cleanup,
        # so its tag stays readable after the owning lifecycle ended.
        task = asyncio.current_task()
        entities = task.context.get('entities')
        self._local.clear()
        # Keep trace entities so the owner segment still ends normally; only
        # the scoped tag map is what this local cleanup is allowed to drop.
        if entities is not None:
            task.context['entities'] = entities


def _reset_current_task_context():
    """Drop inherited X-Ray state so each test/request root starts independent.

    Only the SDK's own context keys are removed; other frameworks (and the
    test runner) may store their own state on the same task context.
    """
    task = asyncio.current_task()
    if task is not None and hasattr(task, 'context'):
        task.context.pop('entities', None)
        task.context.pop(STORAGE_KEY, None)


def _make_recorder(event_loop):
    recorder = get_new_stubbed_recorder()
    recorder.configure(
        service='scoped-tag-service',
        sampling=False,
        context=AsyncContext(loop=event_loop),
        emitter=InMemoryEmitter(),
        context_missing='RUNTIME_ERROR',
    )
    recorder._scoped_tag_registry = ScopedTagRegistry(loop=event_loop)
    return recorder


@pytest.fixture
def recorder(event_loop):
    recorder = _make_recorder(event_loop)
    _reset_current_task_context()
    yield recorder
    recorder.clear_trace_entities()
    _reset_current_task_context()


async def _grandchild(recorder, state, label):
    async with recorder.in_subsegment_async('grandchild-%s' % label) as subsegment:
        state['parent_ids']['grandchild-%s' % label] = subsegment.parent_id
        state['all_started'].set()
        await state['gate'].wait()
        try:
            state['reads'][label] = recorder.read_scoped_tag('tenant')
        except ScopedTagNotFoundException:
            state['reads'][label] = None
        return subsegment


async def _child(recorder, state, label):
    async with recorder.in_subsegment_async('child-%s' % label) as subsegment:
        state['parent_ids']['child-%s' % label] = subsegment.parent_id
        grand_task = asyncio.create_task(_grandchild(recorder, state, label))
        state['all_started'].set()
        await state['gate'].wait()
        # Spawned only after the gate opens: a descendant derived from the
        # still-running child after the owning request lifecycle ended.
        late_task = None
        if state.get('spawn_late'):
            late_task = asyncio.create_task(_late_descendant(recorder, state))
        grandchild = await grand_task
        late = await late_task if late_task else None
        return subsegment, grandchild, late


async def _late_descendant(recorder, state):
    # The task inherited the cancelled request's context, including the tag map.
    assert recorder.is_scoped_tag_open('tenant') is False
    with pytest.raises(ScopedTagNotFoundException):
        recorder.read_scoped_tag('tenant')
    async with recorder.in_subsegment_async('late-descendant') as subsegment:
        state['parent_ids']['late-descendant'] = subsegment.parent_id
        return subsegment


async def _request(recorder, label, state):
    """Top-level request: segment + scoped tag, then a detached child tree."""
    async with recorder.in_segment_async('segment-%s' % label) as segment:
        async with recorder.scoped_tag('tenant', 'value-%s' % label):
            child_task = asyncio.create_task(_child(recorder, state, label))
            state['task'] = child_task
            state['segment'] = segment
            await state['request_ready'].wait()
            # Park the request while the three-layer tree stays in flight.
            await state['gate'].wait()
            return segment


def _new_state(spawn_late=False):
    return {
        'gate': asyncio.Event(),
        'all_started': asyncio.Event(),
        'request_ready': asyncio.Event(),
        'reads': {},
        'parent_ids': {},
        'task': None,
        'segment': None,
        'spawn_late': spawn_late,
    }


async def test_cancelled_request_closes_tag_for_running_descendants(recorder):
    cancelled_state = _new_state(spawn_late=True)
    healthy_state = _new_state()

    cancelled_request = asyncio.create_task(
        _request(recorder, 'cancelled', cancelled_state))
    healthy_request = asyncio.create_task(
        _request(recorder, 'healthy', healthy_state))

    # Deterministic barriers: both trees have opened every layer before cancel.
    await cancelled_state['all_started'].wait()
    await healthy_state['all_started'].wait()
    cancelled_state['request_ready'].set()
    healthy_state['request_ready'].set()
    await asyncio.sleep(0)

    cancelled_segment = cancelled_state['segment']
    healthy_segment = healthy_state['segment']

    # Subsegments opened before the lifecycle ends keep their real parent ids.
    assert cancelled_state['parent_ids']['child-cancelled'] == cancelled_segment.id
    assert healthy_state['parent_ids']['child-healthy'] == healthy_segment.id

    # Cancel one parent request while both descendant trees are still paused.
    cancelled_request.cancel()
    with pytest.raises(asyncio.CancelledError):
        await cancelled_request
    assert not cancelled_state['task'].done()

    # Release the descendant trees. The cancelled child spawns a further
    # descendant after the close; it must find a revoked tag but still open a
    # normal subsegment parented through the inherited trace context.
    cancelled_state['gate'].set()
    healthy_state['gate'].set()
    cancelled_child, cancelled_grandchild, late_subsegment = \
        await cancelled_state['task']
    healthy_child, healthy_grandchild, _ = await healthy_state['task']
    await healthy_request

    # Grandchildren opened before cancellation are parented to the real child.
    assert cancelled_grandchild.parent_id == cancelled_child.id
    assert healthy_grandchild.parent_id == healthy_child.id
    assert late_subsegment.parent_id == cancelled_child.id
    assert late_subsegment.in_progress is False

    # Read reconciliation: revoked tag vs. the other request's live same-named tag.
    assert cancelled_state['reads']['cancelled'] is None
    assert healthy_state['reads']['healthy'] == 'value-healthy'
    assert cancelled_child.in_progress is False
    assert cancelled_grandchild.in_progress is False
    assert healthy_child.in_progress is False
    assert healthy_grandchild.in_progress is False

    # Reconcile the in-memory emitter. Below the streaming threshold, finished
    # subsegments stay nested inside their segment document instead of being
    # sent standalone. Both segments are emitted, each after its preserved
    # subtree has fully closed: revoking the tag never tears down parenting.
    emitted = recorder.emitter.sent
    assert emitted == [cancelled_segment, healthy_segment]
    for segment in emitted:
        assert segment.in_progress is False
        assert segment.ready_to_send()

    def _names(segment):
        names = []

        def _walk(entity):
            for child in entity.subsegments:
                names.append(child.name)
                _walk(child)

        _walk(segment)
        return names

    cancelled_tree = _names(cancelled_segment)
    healthy_tree = _names(healthy_segment)
    assert 'child-cancelled' in cancelled_tree
    assert 'grandchild-cancelled' in cancelled_tree
    assert 'late-descendant' in cancelled_tree
    assert 'child-healthy' in healthy_tree
    assert 'grandchild-healthy' in healthy_tree

    # Serialized documents carry the real parent ids through every layer.
    def _doc_index(segment):
        index = {}

        def _walk(node):
            for child in node.get('subsegments', []):
                index[child['name']] = child
                _walk(child)

        _walk(segment.to_dict())
        return index

    cancelled_doc = _doc_index(cancelled_segment)
    healthy_doc = _doc_index(healthy_segment)
    assert cancelled_doc['child-cancelled']['parent_id'] == cancelled_segment.id
    assert healthy_doc['child-healthy']['parent_id'] == healthy_segment.id
    assert cancelled_doc['grandchild-cancelled']['parent_id'] == \
        cancelled_doc['child-cancelled']['id']
    assert cancelled_doc['late-descendant']['parent_id'] == \
        cancelled_doc['child-cancelled']['id']
    assert healthy_doc['grandchild-healthy']['parent_id'] == \
        healthy_doc['child-healthy']['id']


async def test_same_named_tag_isolated_between_concurrent_requests(event_loop):
    # Two unrelated requests start from a clean root with no inherited X-Ray
    # state, so the task factory gives each request its own context and tag map.
    _reset_current_task_context()
    recorder = _make_recorder(event_loop)
    release = asyncio.Event()
    both_started = asyncio.Event()
    started_count = 0
    reads = []

    async def request(segment_name, tag_value):
        nonlocal started_count
        async with recorder.in_segment_async(segment_name) as segment:
            async with recorder.scoped_tag('tenant', tag_value):
                async with recorder.in_subsegment_async('work'):
                    started_count += 1
                    if started_count == 2:
                        both_started.set()
                    await both_started.wait()
                    await release.wait()
                    read_value = recorder.read_scoped_tag('tenant')
                    reads.append(read_value)
                    assert read_value == tag_value
        return segment

    requests = [
        asyncio.create_task(request('request-a', 'value-a')),
        asyncio.create_task(request('request-b', 'value-b')),
    ]
    await both_started.wait()
    release.set()
    segments = await asyncio.gather(*requests)

    assert set(reads) == {'value-a', 'value-b'}
    emitted_segments = [
        entity for entity in recorder.emitter.sent
        if not getattr(entity, 'type', None)
    ]
    assert set(emitted_segments) == set(segments)


async def test_local_only_cleanup_leaks_tag_to_running_descendants(
        recorder, event_loop):
    recorder._scoped_tag_registry = LocalOnlyTagRegistry(loop=event_loop)
    gate = asyncio.Event()
    read_results = []

    async def descendant():
        await gate.wait()
        read_results.append(recorder.read_scoped_tag('tenant'))

    async def owner():
        async with recorder.in_segment_async('owner'):
            async with recorder.scoped_tag('tenant', 'secret'):
                task = asyncio.create_task(descendant())
                await asyncio.sleep(0)
                return task

    descendant_task = await owner()
    gate.set()
    await descendant_task

    # The naive cleanup wiped only the owner task's local map; the descendant
    # inherited its own copy and still reads the supposedly closed tag.
    assert read_results == ['secret']

    # The shared registry revokes the same inherited tag instead.
    shared = ScopedTagRegistry(loop=event_loop)
    shared.register_tag('tenant', 'secret')
    shared_gate = asyncio.Event()

    async def shared_descendant():
        await shared_gate.wait()
        return shared.is_tag_open('tenant')

    task = asyncio.create_task(shared_descendant())
    await asyncio.sleep(0)
    shared.close_tag('tenant')
    shared_gate.set()
    assert await task is False


async def test_unregistered_tag_keeps_trace_behavior(recorder):
    async with recorder.in_segment_async('no-tags') as segment:
        async with recorder.in_subsegment_async('plain-work') as subsegment:
            assert subsegment.parent_id == segment.id
        assert recorder.is_scoped_tag_open('never-registered') is False
        with pytest.raises(ScopedTagNotFoundException):
            recorder.read_scoped_tag('never-registered')

    assert recorder.emitter.sent[-1] is segment
    assert segment.ready_to_send()
