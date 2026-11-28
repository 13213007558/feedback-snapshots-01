"""Time-bounded security approvals for individual findings.

An approval is authoritative only when it is a structured record with a valid
signature *and* it matches the finding's current identity (filename, secret
hash, and secret type).  A comment such as ``# pragma: allowlist secret`` is a
plain ignore; it is deliberately never treated as an approval.  Likewise, an
approval id copied into another file is only a claim, and cannot grant access.
"""
import hashlib
import hmac
import json
import os
import re
from calendar import monthrange
from datetime import date
from datetime import datetime
from datetime import time
from datetime import timezone
from typing import Any
from typing import Dict
from typing import Iterable
from typing import List
from typing import Optional
from typing import Sequence
from typing import Set
from typing import Tuple

from .potential_secret import PotentialSecret
from ..util.path import convert_local_os_path


APPROVAL_VERSION = 1

STATUS_APPROVED = 'approved'
STATUS_EXPIRED = 'expired'
STATUS_INLINE_IGNORED = 'inline_ignored'
STATUS_LEGACY_BASELINE = 'legacy_baseline'
STATUS_ORPHANED = 'orphaned'
STATUS_PENDING_REVIEW = 'pending_review'

REVIEW_STATUSES = {
    STATUS_EXPIRED,
    STATUS_ORPHANED,
    STATUS_PENDING_REVIEW,
}
ALLOWED_STATUSES = {
    STATUS_APPROVED,
    STATUS_LEGACY_BASELINE,
}

APPROVAL_MARKER_RE = re.compile(
    r'detect[-_]secrets\s*:\s*approval\s+([A-Za-z0-9][A-Za-z0-9._-]*)',
    re.IGNORECASE,
)

_APPROVAL_FIELDS = (
    'approval_version',
    'scope',
    'filename',
    'hashed_secret',
    'type',
    'approved_at',
    'expires_at',
    'approved_by',
    'reason',
    'key_id',
)


class ApprovalError(ValueError):
    pass


def current_time() -> datetime:
    """Return the evaluation clock.

    ``DETECT_SECRETS_NOW`` exists so that expiry can be exercised in a
    temporary project without changing the system clock.
    """
    override = os.environ.get('DETECT_SECRETS_NOW')
    if override:
        return parse_timestamp(override)
    return datetime.now(timezone.utc)


def parse_timestamp(value: str) -> datetime:
    value = value.strip()
    if value.endswith('Z'):
        value = value[:-1] + '+00:00'
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as e:
        raise ApprovalError(f'Invalid timestamp: {value!r}') from e

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def format_timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_expiry(value: str) -> datetime:
    """Parse an approval expiry.

    A bare date (e.g. ``2026-11-30``) means the end of that day.  The keyword
    ``month-end`` means the end of the current month.
    """
    value = value.strip()
    clock = current_time()
    if value.lower() in {'month-end', 'end-of-month', 'eom'}:
        return end_of_month(clock)
    if re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
        day = date.fromisoformat(value)
        return datetime.combine(day, time(23, 59, 59), tzinfo=timezone.utc)
    return parse_timestamp(value)


def end_of_month(value: Optional[datetime] = None) -> datetime:
    value = value or current_time()
    last_day = monthrange(value.year, value.month)[1]
    return datetime(
        value.year,
        value.month,
        last_day,
        23,
        59,
        59,
        tzinfo=timezone.utc,
    )


def load_key(key_file: Optional[str] = None) -> Optional[bytes]:
    """Load the approval signing key.

    Precedence: explicit path, ``DETECT_SECRETS_APPROVAL_KEY_FILE``, then
    ``DETECT_SECRETS_APPROVAL_KEY``.  Never store this key in the repository.
    """
    filename = key_file or os.environ.get('DETECT_SECRETS_APPROVAL_KEY_FILE')
    if filename:
        try:
            with open(filename, 'rb') as f:
                return f.read().strip()
        except OSError as e:
            raise ApprovalError(f'Unable to read approval key: {e}') from e

    value = os.environ.get('DETECT_SECRETS_APPROVAL_KEY')
    if value:
        return value.encode('utf-8')

    return None


def key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:16]


def identity(secret: PotentialSecret) -> Tuple[str, str, str]:
    return (
        convert_local_os_path(secret.filename),
        secret.secret_hash,
        secret.type,
    )


def identity_from_dict(data: Dict[str, Any]) -> Tuple[str, str, str]:
    return (
        convert_local_os_path(str(data['filename'])),
        str(data['hashed_secret']),
        str(data['type']),
    )


def _canonical(data: Dict[str, Any]) -> str:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=True,
    )


class Approval:
    """A signed, expiring approval for exactly one finding identity."""

    def __init__(self, data: Dict[str, Any]) -> None:
        self.data = dict(data)

    @classmethod
    def create(
        cls,
        secret: PotentialSecret,
        *,
        expires_at: datetime,
        approved_by: str,
        reason: str,
        key: bytes,
    ) -> 'Approval':
        approved_at = current_time()
        record = {
            'approval_version': APPROVAL_VERSION,
            'scope': 'secret',
            'filename': convert_local_os_path(secret.filename),
            'hashed_secret': secret.secret_hash,
            'type': secret.type,
            'approved_at': format_timestamp(approved_at),
            'expires_at': format_timestamp(expires_at),
            'approved_by': approved_by,
            'reason': reason,
            'key_id': key_id(key),
        }
        canonical = _canonical(record)
        record['id'] = hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:16]
        record['signature'] = hmac.new(
            key,
            canonical.encode('utf-8'),
            hashlib.sha256,
        ).hexdigest()
        return cls(record)

    @property
    def id(self) -> str:
        return str(self.data.get('id', ''))

    @property
    def expires_at(self) -> Optional[datetime]:
        value = self.data.get('expires_at')
        if not value:
            return None
        try:
            return parse_timestamp(str(value))
        except ApprovalError:
            return None

    @property
    def approved_at(self) -> Optional[datetime]:
        value = self.data.get('approved_at')
        if not value:
            return None
        try:
            return parse_timestamp(str(value))
        except ApprovalError:
            return None

    @property
    def identity(self) -> Optional[Tuple[str, str, str]]:
        try:
            return identity_from_dict(self.data)
        except (KeyError, TypeError, ValueError):
            return None

    def verify(self, key: Optional[bytes]) -> Tuple[bool, str]:
        if key is None:
            return False, 'approval_key_unavailable'

        missing = [field for field in _APPROVAL_FIELDS if field not in self.data]
        if missing or 'id' not in self.data or 'signature' not in self.data:
            return False, 'malformed_approval'

        if self.data.get('approval_version') != APPROVAL_VERSION:
            return False, 'unsupported_approval_version'

        if self.data.get('key_id') != key_id(key):
            return False, 'approval_key_mismatch'

        body = {field: self.data.get(field) for field in _APPROVAL_FIELDS}
        canonical = _canonical(body)
        expected_id = hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:16]
        if not hmac.compare_digest(str(self.data.get('id')), expected_id):
            return False, 'approval_id_mismatch'

        expected_signature = hmac.new(
            key,
            canonical.encode('utf-8'),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(str(self.data.get('signature')), expected_signature):
            return False, 'invalid_approval_signature'

        return True, 'verified'

    def status(self, key: Optional[bytes], when: datetime) -> Tuple[str, str]:
        if self.data.get('revoked_at'):
            return STATUS_PENDING_REVIEW, 'approval_revoked'

        verified, reason = self.verify(key)
        if not verified:
            return STATUS_PENDING_REVIEW, reason

        expires_at = self.expires_at
        if expires_at is None:
            return STATUS_PENDING_REVIEW, 'malformed_approval_expiry'

        if when > expires_at:
            return STATUS_EXPIRED, 'approval_expired'

        return STATUS_APPROVED, 'verified'

    def json(self) -> Dict[str, Any]:
        return dict(self.data)


def approvals_from_baseline(baseline: Dict[str, Any]) -> List[Approval]:
    output = []
    for item in baseline.get('approvals', []) or []:
        if isinstance(item, dict):
            output.append(Approval(item))
    return output


def _marker_ids_for_line(
    markers: Optional[Dict[Tuple[str, int], List[str]]],
    filename: str,
    line_number: int,
) -> List[str]:
    if not markers:
        return []

    filename = convert_local_os_path(filename)
    output = list(markers.get((filename, line_number), []))
    # A standalone marker comment commonly precedes the finding.
    output.extend(markers.get((filename, line_number - 1), []))
    return output


def find_approval_markers(filename: str) -> Dict[int, List[str]]:
    """Find approval claims in a file.

    These are references only; the signature and identity in the approval
    record decide whether the finding is actually approved.
    """
    output: Dict[int, List[str]] = {}
    try:
        with open(filename, encoding='utf-8', errors='ignore') as f:
            for line_number, line in enumerate(f, start=1):
                ids = APPROVAL_MARKER_RE.findall(line)
                if ids:
                    output[line_number] = ids
    except OSError:
        return {}

    return output


def markers_for_files(filenames: Iterable[str]) -> Dict[Tuple[str, int], List[str]]:
    output: Dict[Tuple[str, int], List[str]] = {}
    for filename in filenames:
        for line_number, ids in find_approval_markers(filename).items():
            output[(convert_local_os_path(filename), line_number)] = ids
    return output



def _decision(
    secret: PotentialSecret,
    status: str,
    reason: str,
    approval: Optional[Approval] = None,
) -> Dict[str, Any]:
    output: Dict[str, Any] = {
        'filename': convert_local_os_path(secret.filename),
        'line_number': secret.line_number,
        'type': secret.type,
        'hashed_secret': secret.secret_hash,
        'status': status,
        'reason': reason,
    }
    if approval is not None:
        output.update({
            'approval_id': approval.id,
            'approved_by': approval.data.get('approved_by'),
            'approved_at': approval.data.get('approved_at'),
            'expires_at': approval.data.get('expires_at'),
        })
    return output


def evaluate_secret(
    secret: PotentialSecret,
    approvals: Sequence[Approval],
    key: Optional[bytes],
    when: datetime,
    *,
    legacy: bool = False,
    marker_claimed: bool = False,
) -> Tuple[str, str, Optional[Approval]]:
    """Evaluate one finding against approval records.

    ``legacy`` means the finding comes from a baseline entry that has no
    structured approval.  It remains a backwards-compatible ignore, but is
    reported separately from a formal approval.
    """
    secret_identity = identity(secret)
    matching = [item for item in approvals if item.identity == secret_identity]

    expired: Optional[Approval] = None
    review_reason = 'not_approved'

    for approval in matching:
        status, reason = approval.status(key, when)
        if status == STATUS_APPROVED:
            return STATUS_APPROVED, reason, approval
        if status == STATUS_EXPIRED:
            expired = approval
            review_reason = reason
        else:
            review_reason = reason

    if expired is not None:
        return STATUS_EXPIRED, review_reason, expired

    if matching:
        return STATUS_PENDING_REVIEW, review_reason, None

    if marker_claimed:
        return STATUS_PENDING_REVIEW, 'approval_marker_without_matching_record', None

    if legacy:
        return STATUS_LEGACY_BASELINE, 'baseline_entry_without_formal_approval', None

    return STATUS_PENDING_REVIEW, 'not_approved', None


def _digest(value: Any) -> str:
    return 'sha256:' + hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(',', ':')).encode('utf-8'),
    ).hexdigest()


def build_summary(
    findings: Iterable[Tuple[str, PotentialSecret]],
    approvals: Sequence[Approval],
    key: Optional[bytes],
    when: Optional[datetime] = None,
    *,
    legacy_identities: Optional[Set[Tuple[str, str, str]]] = None,
    inline_ignored: Iterable[Tuple[str, PotentialSecret]] = (),
    markers: Optional[Dict[Tuple[str, int], List[str]]] = None,
    include_orphans: bool = True,
) -> Dict[str, Any]:
    """Build a machine-checkable summary of all decisions.

    Every decision is derived from the current scan and the current clock.  The
    summary includes approval and summary digests so a reader can verify that
    the displayed status agrees with the structured records.
    """
    when = when or current_time()
    legacy_identities = legacy_identities or set()
    approvals = list(approvals)
    decisions: List[Dict[str, Any]] = []
    matched_approval_ids: Set[str] = set()

    for _, secret in findings:
        secret_identity = identity(secret)
        marker_claimed = bool(
            _marker_ids_for_line(markers, secret.filename, secret.line_number),
        )
        status, reason, approval = evaluate_secret(
            secret,
            approvals,
            key,
            when,
            legacy=secret_identity in legacy_identities,
            marker_claimed=marker_claimed,
        )
        if approval is not None:
            matched_approval_ids.add(approval.id)
        decisions.append(_decision(secret, status, reason, approval))

    for item in inline_ignored:
        secret = item[1] if isinstance(item, tuple) else item
        decisions.append(_decision(
            secret,
            STATUS_INLINE_IGNORED,
            'inline_allowlist_pragma_is_not_an_approval',
        ))

    for approval in approvals:
        if approval.id in matched_approval_ids:
            continue
        if not include_orphans:
            continue
        status, reason = approval.status(key, when)
        decision = {
            'filename': approval.data.get('filename'),
            'line_number': None,
            'type': approval.data.get('type'),
            'hashed_secret': approval.data.get('hashed_secret'),
            'status': status if status == STATUS_EXPIRED else STATUS_ORPHANED,
            'reason': reason if status == STATUS_EXPIRED else 'no_matching_current_finding',
            'approval_id': approval.id,
            'approved_by': approval.data.get('approved_by'),
            'approved_at': approval.data.get('approved_at'),
            'expires_at': approval.data.get('expires_at'),
        }
        decisions.append(decision)

    decisions.sort(
        key=lambda item: (
            str(item.get('filename') or ''),
            int(item.get('line_number') or 0),
            str(item.get('type') or ''),
            str(item.get('status') or ''),
            str(item.get('approval_id') or ''),
        ),
    )

    counts = {
        STATUS_APPROVED: 0,
        STATUS_EXPIRED: 0,
        STATUS_INLINE_IGNORED: 0,
        STATUS_LEGACY_BASELINE: 0,
        STATUS_ORPHANED: 0,
        STATUS_PENDING_REVIEW: 0,
    }
    for decision in decisions:
        status = str(decision['status'])
        counts[status] = counts.get(status, 0) + 1

    summary: Dict[str, Any] = {
        'approval_version': APPROVAL_VERSION,
        'evaluated_at': format_timestamp(when),
        'policy': (
            'Formal approval requires a verified signed record matching the '
            'current filename, secret hash, and type, and not expired at '
            'evaluated_at. Inline comments and copied approval ids are not authority.'
        ),
        'key_id': key_id(key) if key else None,
        'counts': counts,
        'decisions': decisions,
        'review': [
            decision
            for decision in decisions
            if decision['status'] in REVIEW_STATUSES
        ],
        'approval_digest': _digest(
            [approval.json() for approval in sorted(approvals, key=lambda item: item.id)],
        ),
    }
    summary['summary_digest'] = _digest(summary)
    return summary



def legacy_identities_from_baseline(baseline: Any) -> Set[Tuple[str, str, str]]:
    """Return identities of baseline results that have no formal approval.

    ``baseline`` may be a ``SecretsCollection`` or a raw baseline dictionary.
    """
    output: Set[Tuple[str, str, str]] = set()
    if hasattr(baseline, 'approvals'):
        collection = baseline
        approvals = collection.approvals
        items = (
            (filename, secret)
            for filename, secrets in collection.data.items()
            for secret in secrets
        )
    else:
        approvals = approvals_from_baseline(baseline)
        items = (
            (filename, PotentialSecret.load_secret_from_dict({
                'filename': filename,
                **item,
            }))
            for filename, items in baseline.get('results', {}).items()
            for item in items
        )

    approved_identities = {
        approval.identity for approval in approvals if approval.identity is not None
    }
    for _, secret in items:
        secret_identity = identity(secret)
        if secret_identity not in approved_identities:
            output.add(secret_identity)
    return output
