from datetime import datetime
from datetime import timezone

import pytest

from detect_secrets.core import approval as approvals
from detect_secrets.core import baseline
from detect_secrets.core.potential_secret import PotentialSecret
from detect_secrets.settings import transient_settings
from testing.factories import potential_secret_factory
from testing.mocks import mock_named_temporary_file


KEY = b'test-approval-signing-key'
NOW = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
MONTH_END = datetime(2026, 11, 30, 23, 59, 59, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def settings():
    with transient_settings({
        'plugins_used': [{'name': 'Base64HighEntropyString', 'limit': 3.0}],
        'filters_used': [],
    }):
        yield


def test_approval_is_scoped_to_identity():
    secret = potential_secret_factory(filename='a.py', secret='secret', type='Type')
    other_file = potential_secret_factory(filename='b.py', secret='secret', type='Type')

    approval = approvals.Approval.create(
        secret,
        expires_at=MONTH_END,
        approved_by='security',
        reason='demo',
        key=KEY,
    )

    assert approval.verify(KEY) == (True, 'verified')
    assert approval.identity == approvals.identity(secret)
    assert approval.identity != approvals.identity(other_file)
    assert approval.status(KEY, NOW) == (approvals.STATUS_APPROVED, 'verified')


def test_approval_expiry_is_inclusive_until_end_of_day():
    secret = potential_secret_factory()

    approval = approvals.Approval.create(
        secret,
        expires_at=MONTH_END,
        approved_by='security',
        reason='demo',
        key=KEY,
    )

    assert approval.status(KEY, MONTH_END)[0] == approvals.STATUS_APPROVED
    assert approval.status(
        KEY,
        datetime(2026, 12, 1, 0, 0, 1, tzinfo=timezone.utc),
    )[0] == approvals.STATUS_EXPIRED


def test_approval_signature_detects_tampering():
    secret = potential_secret_factory()
    approval = approvals.Approval.create(
        secret,
        expires_at=MONTH_END,
        approved_by='security',
        reason='demo',
        key=KEY,
    )

    approval.data['filename'] = 'other.py'

    assert approval.verify(KEY)[0] is False
    assert approval.status(KEY, NOW) == (
        approvals.STATUS_PENDING_REVIEW,
        'approval_id_mismatch',
    )


def test_approval_requires_key():
    secret = potential_secret_factory()
    approval = approvals.Approval.create(
        secret,
        expires_at=MONTH_END,
        approved_by='security',
        reason='demo',
        key=KEY,
    )

    assert approval.status(None, NOW) == (
        approvals.STATUS_PENDING_REVIEW,
        'approval_key_unavailable',
    )


def test_summary_distinguishes_approval_from_copied_marker():
    original = potential_secret_factory(filename='a.py', secret='secret', type='Type')
    copied = potential_secret_factory(filename='b.py', secret='secret', type='Type')
    approval = approvals.Approval.create(
        original,
        expires_at=MONTH_END,
        approved_by='security',
        reason='demo',
        key=KEY,
    )
    markers = {
        ('a.py', 1): [approval.id],
        ('b.py', 1): [approval.id],
    }

    summary = approvals.build_summary(
        [('a.py', original), ('b.py', copied)],
        [approval],
        KEY,
        when=NOW,
        markers=markers,
    )

    statuses = {
        item['filename']: (item['status'], item['reason'])
        for item in summary['decisions']
    }
    assert statuses['a.py'] == (approvals.STATUS_APPROVED, 'verified')
    assert statuses['b.py'] == (
        approvals.STATUS_PENDING_REVIEW,
        'approval_marker_without_matching_record',
    )
    assert summary['counts'][approvals.STATUS_PENDING_REVIEW] == 1


def test_summary_keeps_legacy_baseline_separate():
    legacy = potential_secret_factory(filename='legacy.py', secret='old', type='Type')

    summary = approvals.build_summary(
        [('legacy.py', legacy)],
        [],
        KEY,
        when=NOW,
        legacy_identities={approvals.identity(legacy)},
    )

    assert summary['decisions'][0]['status'] == approvals.STATUS_LEGACY_BASELINE
    assert summary['counts'][approvals.STATUS_APPROVED] == 0
    assert summary['counts'][approvals.STATUS_LEGACY_BASELINE] == 1


def test_summary_marks_expired():
    secret = potential_secret_factory()
    approval = approvals.Approval.create(
        secret,
        expires_at=MONTH_END,
        approved_by='security',
        reason='demo',
        key=KEY,
    )

    summary = approvals.build_summary(
        [(secret.filename, secret)],
        [approval],
        KEY,
        when=datetime(2026, 12, 1, 0, 0, 1, tzinfo=timezone.utc),
    )

    assert summary['decisions'][0]['status'] == approvals.STATUS_EXPIRED
    assert summary['review'][0]['reason'] == 'approval_expired'


def test_baseline_round_trip_preserves_approvals_and_summary(monkeypatch):
    secret = potential_secret_factory(
        filename='config.py',
        secret='c2VjcmV0',
        type='Base64 High Entropy String',
        line_number=1,
    )
    approval = approvals.Approval.create(
        secret,
        expires_at=MONTH_END,
        approved_by='security',
        reason='demo',
        key=KEY,
    )

    from detect_secrets.core.secrets_collection import SecretsCollection
    collection = SecretsCollection()
    collection[secret.filename].add(secret)
    collection.approvals = [approval]

    data = baseline.format_for_output(collection, key=KEY)
    assert data['approvals'][0]['id'] == approval.id
    assert data['decision_summary']['decisions'][0]['status'] == 'approved'

    reloaded = baseline.load(data, filename='.secrets.baseline')
    assert reloaded.approvals[0].id == approval.id
