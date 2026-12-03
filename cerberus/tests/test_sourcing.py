# -*- coding: utf-8 -*-

import json
import os

import pytest

from cerberus import SourcePolicy, SourcingValidator, errors
from cerberus.sourcing import ALIAS_CONFLICT


FIXTURE_DIR = os.path.join(os.path.dirname(__file__), 'fixtures', 'sourcing')

SCHEMA = {
    'source': {'type': 'string', 'allowed': ['internal-tool', 'partner']},
    'order_id': {'type': 'string', 'required': True},
    'customer': {
        'type': 'dict',
        'required': True,
        'allow_unknown': True,
        'schema': {
            'name': {'type': 'string', 'required': True},
            'email': {
                'type': 'string',
                'regex': r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$',
            },
            'address': {
                'type': 'dict',
                'allow_unknown': False,
                'purge_unknown': True,
                'schema': {'street': {'type': 'string', 'required': True}},
            },
        },
    },
}

POLICIES = {
    'internal-tool': SourcePolicy(
        name='internal-tool',
        allow_unknown=True,
        purge_unknown=False,
        aliases={'buyer_email': 'email'},
    ),
    'partner': SourcePolicy(
        name='partner',
        allow_unknown=False,
        purge_unknown=False,
        aliases={'client_email': 'email'},
    ),
}


def load_document(name):
    with open(os.path.join(FIXTURE_DIR, name), encoding='utf-8') as handle:
        return json.load(handle)


@pytest.fixture
def internal_document():
    return load_document('internal_order.json')


@pytest.fixture
def partner_document():
    return load_document('partner_order.json')


@pytest.fixture
def conflicting_document():
    return load_document('conflicting_order.json')


@pytest.fixture
def validator():
    return SourcingValidator(SCHEMA, source_policies=POLICIES)


def collect_error_codes(validator):
    def walk(error_list):
        codes = set()
        for error in error_list:
            codes.add(error.code)
            if error.child_errors:
                codes.update(walk(error.child_errors))
        return codes

    return walk(validator._errors)


def test_internal_document_keeps_unknown_fields_in_archive(
    validator, internal_document
):
    assert validator.validate(internal_document)
    assert validator.current_source == 'internal-tool'

    archive = validator.archive
    assert archive['ingestion_batch'] == 'batch-2026-12-03'
    assert archive['customer']['internal_note'] == 'reviewed by ops'
    # The nested sub-schema has its own rule and rejects the unknown field,
    # while the outer mapping keeps its unknown fields.
    assert 'routing_hint' not in archive['customer']['address']
    assert archive['customer']['address']['street'] == '221B Baker Street'


def test_internal_public_view_only_exposes_approved_fields(
    validator, internal_document
):
    assert validator.validate(internal_document)

    public_view = validator.public_view
    assert 'ingestion_batch' not in public_view
    assert 'internal_note' not in public_view['customer']
    assert public_view['customer'] == {
        'name': 'Ada Lovelace',
        'email': 'ada@example.com',
        'address': {'street': '221B Baker Street'},
    }


def test_partner_document_rejects_root_unknown_but_keeps_nested_unknown(
    validator, partner_document
):
    assert not validator.validate(partner_document)
    assert validator.current_source == 'partner'

    codes = collect_error_codes(validator)
    assert errors.UNKNOWN_FIELD.code in codes

    unknown_paths = set()

    def walk(error_list):
        for error in error_list:
            if error.code == errors.UNKNOWN_FIELD.code:
                unknown_paths.add(error.document_path)
            if error.child_errors:
                walk(error.child_errors)

    walk(validator._errors)
    assert ('ingestion_batch',) in unknown_paths
    # Unknown fields are allowed one level down by the nested schema.
    assert ('customer', 'internal_note') not in unknown_paths
    # The deeper sub-schema purges its own unknown field instead of reporting
    # it, so no error is raised on that path.
    assert ('customer', 'address', 'routing_hint') not in unknown_paths
    assert 'routing_hint' not in validator.document['customer']['address']


def test_partner_error_uses_unknown_field_path(validator, partner_document):
    assert not validator.validate(partner_document)
    pretty_errors = validator.errors
    assert pretty_errors['ingestion_batch'][0] == 'unknown field'
    assert validator.document['customer']['internal_note'] == 'reviewed by ops'


def test_conflicting_legacy_names_report_locatable_conflict(
    validator, conflicting_document
):
    assert not validator.validate(conflicting_document)

    conflicts = [
        error
        for error in validator._errors
        if error.code == ALIAS_CONFLICT.code
    ]
    assert len(conflicts) == 2

    conflict_paths = {error.document_path for error in conflicts}
    assert conflict_paths == {
        ('customer', 'client_email'),
        ('customer', 'buyer_email'),
    }

    client_email_error = next(
        error
        for error in conflicts
        if error.document_path == ('customer', 'client_email')
    )
    legacy, canonical, source, all_legs, eligible_sources = client_email_error.info
    assert legacy == 'client_email'
    assert canonical == 'email'
    assert source == 'partner'
    assert set(all_legs) == {'client_email', 'buyer_email'}
    assert eligible_sources == ('partner',)


def test_conflict_is_traceable_to_effective_field_and_source(
    validator, conflicting_document
):
    assert not validator.validate(conflicting_document)

    records = validator.provenance_for(('customer', 'email'))
    assert {record['legacy'] for record in records} == {
        'client_email',
        'buyer_email',
    }
    by_legacy = {record['legacy']: record for record in records}
    assert by_legacy['client_email']['status'] == 'conflict'
    assert by_legacy['client_email']['source'] == 'partner'
    assert by_legacy['buyer_email']['status'] == 'conflict'
    # The partner policy does not know this internal legacy name.
    assert by_legacy['buyer_email']['eligible'] is False
    assert by_legacy['buyer_email']['eligible_sources'] == ('internal-tool',)


def test_conflict_renders_through_error_handler(validator, conflicting_document):
    assert not validator.validate(conflicting_document)
    pretty_errors = validator.errors
    nested = pretty_errors['customer'][0]
    message = nested['client_email'][0]
    assert 'email' in message
    assert 'partner' in message
    assert 'buyer_email' in message


def test_eligible_legacy_name_is_normalized_and_archived(
    validator, conflicting_document
):
    document = dict(conflicting_document)
    document['customer'] = dict(conflicting_document['customer'])
    del document['customer']['buyer_email']

    assert validator.validate(document)
    assert validator.archive['customer']['email'] == 'grace@example.com'
    assert 'client_email' not in validator.archive['customer']

    records = validator.provenance_for(('customer', 'email'))
    assert len(records) == 1
    assert records[0]['legacy'] == 'client_email'
    assert records[0]['status'] == 'normalized'
    assert records[0]['eligible_sources'] == ('partner',)


def test_internal_legacy_name_is_foreign_to_partner_source(
    validator, conflicting_document
):
    document = dict(conflicting_document)
    document['customer'] = dict(conflicting_document['customer'])
    del document['customer']['client_email']

    assert not validator.validate(document)
    conflicts = [
        error
        for error in validator._errors
        if error.code == ALIAS_CONFLICT.code
    ]
    assert len(conflicts) == 1
    assert conflicts[0].document_path == ('customer', 'buyer_email')
    assert conflicts[0].info[0] == 'buyer_email'
    assert conflicts[0].info[2] == 'partner'


def test_unknown_field_permission_does_not_carry_between_runs(
    validator, internal_document, partner_document
):
    assert validator.validate(internal_document)
    assert validator.allow_unknown is True

    assert not validator.validate(partner_document)
    assert validator.allow_unknown is False
    assert errors.UNKNOWN_FIELD.code in collect_error_codes(validator)
    assert validator.archive is None
    assert validator.public_view is None


def test_explicit_source_overrides_document_marker(validator, partner_document):
    assert validator.validate(partner_document, source='internal-tool')
    assert validator.current_source == 'internal-tool'
    assert validator.archive['ingestion_batch'] == 'batch-2026-12-03'
    assert validator.archive['customer']['internal_note'] == 'reviewed by ops'


def test_unknown_source_falls_back_to_plain_validation():
    validator = SourcingValidator(SCHEMA, source_policies=POLICIES)
    document = load_document('partner_order.json')
    document['source'] = 'mystery'

    assert not validator.validate(document)
    assert validator.current_source is None
    assert validator.archive is None
    error_codes = collect_error_codes(validator)
    # The marker itself violates the schema, and without a policy unknown
    # fields are handled by Cerberus' default behaviour.
    assert errors.UNALLOWED_VALUE.code in error_codes
    assert errors.UNKNOWN_FIELD.code in error_codes


def test_unknown_source_resets_permissions_from_previous_run(
    validator, internal_document
):
    assert validator.validate(internal_document)
    assert validator.allow_unknown is True

    document = load_document('partner_order.json')
    document['source'] = 'mystery'
    assert not validator.validate(document)
    assert validator.allow_unknown is False
    assert errors.UNKNOWN_FIELD.code in collect_error_codes(validator)


def test_validator_without_policies_matches_plain_cerberus():
    plain = SourcingValidator(SCHEMA)
    assert plain.validate(
        {'order_id': 'ORD-1', 'customer': {'name': 'Ada'}}
    )
    assert plain.archive is None
    assert plain.public_view is None

    assert not plain.validate(
        {
            'order_id': 'ORD-1',
            'bogus': 1,
            'customer': {'name': 'Ada'},
        }
    )
    assert errors.UNKNOWN_FIELD.code in collect_error_codes(plain)


def test_validated_helper_still_returns_document(validator, internal_document):
    document = validator.validated(internal_document)
    assert document is validator.document
    assert document['customer']['email'] == 'ada@example.com'
