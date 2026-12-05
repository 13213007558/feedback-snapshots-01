"""Acceptance scenario: one disclosure rule for parent and early child.

The backend delivers trace fragments twice through the recorder's real send
paths: a closed child subsegment is streamed out as soon as the streaming
threshold is breached (here threshold ``0``), so the child reaches the
emitter first; the parent segment is delivered when it closes. Both sends
funnel through one :class:`~aws_xray_sdk.core.emitters.in_memory_emitter.
InMemoryEmitter` configured with a single
:class:`~aws_xray_sdk.core.utils.disclosure.DisclosureRule`.

The external collector view may contain exactly the approved marker group
plus the X-Ray identity/association/timing fields; internal annotations and
metadata stay complete on the original Segment/Subsegment records.

Run directly without pytest (the repository venv has no pytest installed):

    .venv/bin/python tests/test_disclosure_delivery.py

Under pytest the ``test_*`` functions are collected as usual.
"""

import json
import re
import sys
import traceback

from aws_xray_sdk.core.recorder import AWSXRayRecorder
from aws_xray_sdk.core.models.segment import Segment
from aws_xray_sdk.core.models.subsegment import Subsegment
from aws_xray_sdk.core.emitters.in_memory_emitter import InMemoryEmitter
from aws_xray_sdk.core.emitters.disclosure_emitter import DisclosureEmitter
from aws_xray_sdk.core.emitters.udp_emitter import PROTOCOL_HEADER
from aws_xray_sdk.core.utils.disclosure import DisclosureRule

TRACE_ID = '1-67b8a2c3-0123456789abcdef01234567'
TRACE_ID_PATTERN = re.compile(r'^1-[0-9a-f]{8}-[0-9a-f]{24}$')
ENTITY_ID_PATTERN = re.compile(r'^[0-9a-f]{16}$')

#: The single group of markers the external collector is allowed to see.
MARKER_GROUP = ('public_marker', 'rollout_tag')
MARKER_VALUES = {
    'public_marker': 'approved-for-external-collector',
    'rollout_tag': 'group-alpha',
}

CHILD_INTERNAL_NOTE = '子段内部附注：工单 T-7788 的完整处理备注（含内部结论）'
PARENT_INTERNAL_NOTE = '父段内部附注：所有附注仅保留在内部原记录'
CHILD_SECRET = 'internal-only-secret-value'
CHILD_METADATA = {
    'card_ref': 'tok_internal_9f3a7c',
    'note': 'child full internal metadata',
}
PARENT_METADATA = {
    'ticket': 'T-7788',
    'note': 'parent full internal metadata',
}

#: Exact top-level field sets the rule projects for each fragment kind.
PARENT_DELIVERED_FIELDS = {
    'name', 'id', 'trace_id', 'start_time', 'end_time', 'annotations',
}
CHILD_DELIVERED_FIELDS = PARENT_DELIVERED_FIELDS | {
    'parent_id', 'type', 'namespace',
}

FORBIDDEN_STRINGS = (
    CHILD_INTERNAL_NOTE,
    PARENT_INTERNAL_NOTE,
    CHILD_SECRET,
    CHILD_METADATA['card_ref'],
    CHILD_METADATA['note'],
    PARENT_METADATA['ticket'],
    PARENT_METADATA['note'],
    'parent_internal_note',
    'child_internal_note',
    'secret_ref',
    'metadata',
    'aws',
    'service',
    'cause',
    'http',
)


def build_disclosure_rule():
    """The one disclosure rule shared by every delivery in the scenario."""
    return DisclosureRule.external_collector(marker_keys=MARKER_GROUP)


def run_parent_child_scenario(rule=None):
    """Drive the real recorder through a child-first two-delivery sequence.

    Returns a context dict with the rule, emitter, recorder, original
    entities and the two captured deliveries.
    """
    rule = rule or build_disclosure_rule()
    emitter = InMemoryEmitter(rule=rule)

    recorder = AWSXRayRecorder()
    recorder.configure(
        sampling=False,
        context_missing='RUNTIME_ERROR',
        emitter=emitter,
        streaming_threshold=0,
    )

    parent = recorder.begin_segment('backend-order-parent', traceid=TRACE_ID)
    for marker_key in MARKER_GROUP:
        parent.put_annotation(marker_key, MARKER_VALUES[marker_key])
    parent.put_annotation('parent_internal_note', PARENT_INTERNAL_NOTE)
    parent.put_metadata('internal_note', PARENT_METADATA, namespace='internal')

    child = recorder.begin_subsegment('payment-child')
    for marker_key in MARKER_GROUP:
        child.put_annotation(marker_key, MARKER_VALUES[marker_key])
    child.put_annotation('child_internal_note', CHILD_INTERNAL_NOTE)
    child.put_annotation('secret_ref', CHILD_SECRET)
    child.put_metadata('internal_note', CHILD_METADATA, namespace='internal')

    # Closing the child with the parent still open breaches threshold 0,
    # so the streaming path sends the closed child out immediately.
    recorder.end_subsegment()
    assert len(emitter.deliveries) == 1, 'child must be delivered first'
    child_delivery = emitter.deliveries[0]

    # Closing the parent then sends the root fragment (child already
    # streamed out and removed from the parent's subsegment list).
    recorder.end_segment()
    assert len(emitter.deliveries) == 2, 'parent must be delivered second'
    parent_delivery = emitter.deliveries[1]

    return {
        'rule': rule,
        'emitter': emitter,
        'recorder': recorder,
        'parent': parent,
        'child': child,
        'child_delivery': child_delivery,
        'parent_delivery': parent_delivery,
    }


def _delivered_documents(context):
    return (
        context['child_delivery'].document,
        context['parent_delivery'].document,
    )


def _flatten_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _flatten_strings(key)
            yield from _flatten_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _flatten_strings(item)


def test_child_is_actually_delivered_before_parent():
    context = run_parent_child_scenario()
    deliveries = context['emitter'].deliveries

    assert [delivery.seq for delivery in deliveries] == [1, 2]
    assert deliveries[0].entity is context['child']
    assert deliveries[1].entity is context['parent']

    child_doc, parent_doc = _delivered_documents(context)
    assert child_doc['type'] == 'subsegment'
    assert child_doc['name'] == 'payment-child'
    assert parent_doc['name'] == 'backend-order-parent'
    assert 'type' not in parent_doc
    assert [doc.get('type', 'segment') for doc in context['emitter'].documents] == [
        'subsegment', 'segment',
    ]


def test_association_identifiers_are_preserved_and_linked():
    context = run_parent_child_scenario()
    child_doc, parent_doc = _delivered_documents(context)

    assert TRACE_ID_PATTERN.match(child_doc['trace_id'])
    assert TRACE_ID_PATTERN.match(parent_doc['trace_id'])
    assert child_doc['trace_id'] == TRACE_ID
    assert parent_doc['trace_id'] == TRACE_ID

    assert ENTITY_ID_PATTERN.match(child_doc['id'])
    assert ENTITY_ID_PATTERN.match(parent_doc['id'])
    assert child_doc['id'] != parent_doc['id']
    assert child_doc['parent_id'] == parent_doc['id']

    # Delivered identifiers are the identifiers of the original records.
    assert child_doc['id'] == context['child'].id
    assert parent_doc['id'] == context['parent'].id
    assert child_doc['parent_id'] == context['parent'].id
    assert child_doc['trace_id'] == context['child'].trace_id


def test_each_delivery_contains_exactly_the_approved_fields():
    context = run_parent_child_scenario()
    child_doc, parent_doc = _delivered_documents(context)

    assert set(child_doc) == CHILD_DELIVERED_FIELDS
    assert set(parent_doc) == PARENT_DELIVERED_FIELDS

    # Retained values are the SDK record values, untouched by projection.
    assert child_doc['start_time'] == context['child'].start_time
    assert child_doc['end_time'] == context['child'].end_time
    assert child_doc['namespace'] == 'local'
    assert parent_doc['start_time'] == context['parent'].start_time
    assert parent_doc['end_time'] == context['parent'].end_time

    # The wire frame keeps the existing X-Ray protocol envelope.
    for delivery in context['emitter'].deliveries:
        header, _, payload = delivery.message.partition('\n')
        assert header == PROTOCOL_HEADER
        assert payload == delivery.payload
        assert json.loads(payload) == delivery.document


def test_external_delivery_shows_only_the_approved_marker_group():
    context = run_parent_child_scenario()
    child_doc, parent_doc = _delivered_documents(context)
    expected_markers = dict(MARKER_VALUES)

    assert child_doc['annotations'] == expected_markers
    assert parent_doc['annotations'] == expected_markers

    delivered_strings = set()
    for delivery in context['emitter'].deliveries:
        delivered_strings.update(_flatten_strings(delivery.document))
        # Raw framed bytes must not carry internal keys/values either
        # (ASCII secrets are visible verbatim; non-ASCII values are checked
        # structurally above/below via the parsed documents).
        for forbidden in ('secret_ref', 'child_internal_note',
                          'parent_internal_note', CHILD_SECRET,
                          CHILD_METADATA['card_ref']):
            assert forbidden not in delivery.message

    for forbidden in FORBIDDEN_STRINGS:
        assert forbidden not in delivered_strings, (
            'forbidden content reached the external delivery: %r' % forbidden
        )

    # No internal-only sections survive the allow-list projection.
    assert 'metadata' not in child_doc
    assert 'metadata' not in parent_doc
    for section in ('aws', 'service', 'http', 'cause', 'sql', 'user'):
        assert section not in child_doc
        assert section not in parent_doc


def test_both_exits_use_the_same_rule_and_projection():
    rule = build_disclosure_rule()
    context = run_parent_child_scenario(rule=rule)

    assert context['emitter'].rule is rule
    for delivery in context['emitter'].deliveries:
        # Every actual delivery is exactly this one rule's projection of the
        # entity's full SDK serialization dict.
        assert rule.project(delivery.entity.to_dict()) == delivery.document


def test_original_records_read_back_with_complete_notes():
    context = run_parent_child_scenario()
    child = context['child']
    parent = context['parent']

    # Live original objects still carry the complete annotation sets.
    assert child.annotations['public_marker'] == MARKER_VALUES['public_marker']
    assert child.annotations['rollout_tag'] == MARKER_VALUES['rollout_tag']
    assert child.annotations['child_internal_note'] == CHILD_INTERNAL_NOTE
    assert child.annotations['secret_ref'] == CHILD_SECRET
    assert parent.annotations['public_marker'] == MARKER_VALUES['public_marker']
    assert parent.annotations['rollout_tag'] == MARKER_VALUES['rollout_tag']
    assert parent.annotations['parent_internal_note'] == PARENT_INTERNAL_NOTE

    # Internal metadata is untouched as well.
    assert child.metadata['internal']['internal_note'] == CHILD_METADATA
    assert parent.metadata['internal']['internal_note'] == PARENT_METADATA

    # Reading the original records back through their own serialization
    # yields the complete values, including the Chinese internal note.
    child_full = json.loads(child.serialize())
    parent_full = json.loads(parent.serialize())
    assert child_full['annotations']['secret_ref'] == CHILD_SECRET
    assert child_full['annotations']['child_internal_note'] == CHILD_INTERNAL_NOTE
    assert child_full['metadata']['internal']['internal_note'] == CHILD_METADATA
    assert parent_full['annotations']['parent_internal_note'] == PARENT_INTERNAL_NOTE
    assert parent_full['metadata']['internal']['internal_note'] == PARENT_METADATA

    # Projection built new containers instead of aliasing the live maps.
    assert context['child_delivery'].document['annotations'] is not child.annotations
    assert 'secret_ref' in child.annotations
    assert 'parent_internal_note' in parent.annotations


class _RecordingTransport:
    """Minimal emitter contract recorder/DisclosureEmitter can forward to."""

    def __init__(self):
        self.serialized = []
        self.entities = []

    def send_entity(self, entity):
        self.entities.append(entity)
        self.serialized.append(entity.serialize())

    def set_daemon_address(self, address):
        self.address = address


def test_disclosure_emitter_wrapper_applies_rule_to_both_send_paths():
    rule = build_disclosure_rule()
    transport = _RecordingTransport()
    wrapped_emitter = DisclosureEmitter(transport, rule)

    recorder = AWSXRayRecorder()
    recorder.configure(
        sampling=False,
        context_missing='RUNTIME_ERROR',
        emitter=wrapped_emitter,
        streaming_threshold=0,
    )

    parent = recorder.begin_segment('wrap-parent', traceid=TRACE_ID)
    parent.put_annotation('public_marker', MARKER_VALUES['public_marker'])
    parent.put_annotation('parent_internal_note', PARENT_INTERNAL_NOTE)
    child = recorder.begin_subsegment('wrap-child')
    child.put_annotation('public_marker', MARKER_VALUES['public_marker'])
    child.put_annotation('secret_ref', CHILD_SECRET)

    recorder.end_subsegment()
    recorder.end_segment()

    assert len(transport.serialized) == 2
    child_doc = json.loads(transport.serialized[0])
    parent_doc = json.loads(transport.serialized[1])

    assert child_doc['name'] == 'wrap-child'
    assert child_doc['type'] == 'subsegment'
    assert parent_doc['name'] == 'wrap-parent'
    assert child_doc['trace_id'] == parent_doc['trace_id'] == TRACE_ID
    assert child_doc['parent_id'] == parent_doc['id']
    assert child_doc['annotations'] == {'public_marker': MARKER_VALUES['public_marker']}
    assert parent_doc['annotations'] == {'public_marker': MARKER_VALUES['public_marker']}
    assert CHILD_SECRET not in transport.serialized[0]
    assert PARENT_INTERNAL_NOTE not in transport.serialized[1]

    # The wrapper projected copies; the application objects stay complete.
    assert child.annotations['secret_ref'] == CHILD_SECRET
    assert parent.annotations['parent_internal_note'] == PARENT_INTERNAL_NOTE


def test_rule_recurses_through_nested_subsegments_with_same_policy():
    rule = build_disclosure_rule()

    parent = Segment('nested-parent', traceid=TRACE_ID)
    child = Subsegment('nested-child', 'local', parent)
    parent.add_subsegment(child)
    child.put_annotation('public_marker', MARKER_VALUES['public_marker'])
    child.put_annotation('secret_ref', 'nested-secret-value')
    child.close()
    parent.close()

    projected = rule.project(parent.to_dict())
    nested_child = projected['subsegments'][0]
    assert nested_child['annotations'] == {
        'public_marker': MARKER_VALUES['public_marker'],
    }
    assert 'nested-secret-value' not in json.dumps(projected)
    # Original nested record still has the full annotation.
    assert child.annotations['secret_ref'] == 'nested-secret-value'


def test_rule_projection_is_copy_only():
    rule = DisclosureRule(
        allowed_fields={'name', 'id'},
        allowed_annotation_keys={'approved'},
    )
    original = {
        'name': 'record',
        'id': '0123456789abcdef',
        'annotations': {'approved': 'yes', 'private': 'no'},
        'dropped_section': {'x': 1},
    }

    projected = rule.project(original)

    assert projected == {
        'name': 'record',
        'id': '0123456789abcdef',
        'annotations': {'approved': 'yes'},
    }
    assert original['annotations'] == {'approved': 'yes', 'private': 'no'}
    assert projected['annotations'] is not original['annotations']


def print_audit(context):
    """Print the per-delivery field/association ledger and original readback."""
    rule = context['rule']
    print('=' * 78)
    print('Acceptance audit — child-first parent/child delivery, one disclosure rule')
    print('Approved marker group: %s' % (', '.join(sorted(rule.allowed_annotation_keys)),))
    print('Allowed top-level fields: %s' % ', '.join(sorted(rule.allowed_fields)))

    for delivery in context['emitter'].deliveries:
        document = delivery.document
        kind = document.get('type', 'segment')
        print('-' * 78)
        print('DELIVERY #%d  kind=%s  name=%r  via=%s' % (
            delivery.seq, kind, document.get('name'), type(context['emitter']).__name__,
        ))
        print('External collector document (actual delivered fields):')
        print(json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True))
        print('Wire envelope: %s' % delivery.message.split('\n', 1)[0])

    child_doc = context['child_delivery'].document
    parent_doc = context['parent_delivery'].document
    print('-' * 78)
    print('Association identifiers:')
    print('  shared trace_id : child=%s' % child_doc['trace_id'])
    print('                    parent=%s' % parent_doc['trace_id'])
    print('  child.id        : %s' % child_doc['id'])
    print('  parent.id       : %s' % parent_doc['id'])
    print('  child.parent_id : %s (== parent.id: %s)' % (
        child_doc['parent_id'], child_doc['parent_id'] == parent_doc['id'],
    ))

    print('-' * 78)
    print('Read back from the ORIGINAL records (internal complete values):')
    print('  child.annotations = %s' % json.dumps(
        context['child'].annotations, ensure_ascii=False, sort_keys=True))
    print('  parent.annotations = %s' % json.dumps(
        context['parent'].annotations, ensure_ascii=False, sort_keys=True))
    print('  child.metadata = %s' % json.dumps(
        context['child'].metadata, ensure_ascii=False, sort_keys=True))
    print('  parent.metadata = %s' % json.dumps(
        context['parent'].metadata, ensure_ascii=False, sort_keys=True))
    print('=' * 78)


def run_standalone_checks():
    test_functions = [
        (name, function)
        for name, function in sorted(globals().items())
        if name.startswith('test_') and callable(function)
    ]
    failures = 0
    for name, function in test_functions:
        try:
            function()
        except Exception:
            failures += 1
            print('FAIL %s' % name)
            traceback.print_exc()
        else:
            print('PASS %s' % name)
    return len(test_functions), failures


def main():
    context = run_parent_child_scenario()
    print_audit(context)

    total, failures = run_standalone_checks()
    print('-' * 78)
    if failures:
        print('VERIFICATION FAILED: %d/%d check groups failed' % (failures, total))
        return 1
    print('VERIFICATION PASSED: %d/%d check groups succeeded' % (total, total))
    return 0


if __name__ == '__main__':
    sys.exit(main())
