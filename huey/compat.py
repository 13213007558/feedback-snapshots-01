"""
Compatibility migration rules for Huey task payloads.

When producers switch to a new serialization configuration before the
worker fleet has been fully upgraded, the queue and schedule may contain a
mix of wire formats. This module defines the rules for that rollout:

* **Formats.** The plain :class:`~huey.serializer.Serializer` writes bare
  pickled (and optionally compressed) payloads -- the legacy format, version
  ``1``. :class:`~huey.serializer.VersionedSerializer` writes a magic-prefixed
  envelope carrying an explicit format version (``2`` and later).
* **Compatibility window.** Each legacy format version may be given a
  last-read deadline (a naive :class:`datetime.datetime`, on the same time
  basis as the Huey instance). Legacy records at or before the deadline are
  deliverable; past the deadline they are classified as expired and are
  never executed, but are retained in the live queue/schedule so operations
  can still inspect and recover them.
* **Claim handling.** When a worker claims a raw record,
  :class:`MigrationPolicy.classify` decides whether the record is current,
  legacy-readable, legacy-expired, unsupported (a format version this worker
  does not read) or unreadable (a malformed frame). The Huey claim path
  executes readable records, retains expired legacy records in their original
  lane, and copies unsupported/unreadable/undecodable records into the
  recoverable-record ledger with their raw bytes intact.
* **Migration write paths.** New enqueues, scheduler relay of due scheduled
  tasks and retries all serialize through the configured serializer, so an
  upgraded worker automatically writes current-format records. In particular,
  a retry of an old-format task that is re-scheduled by an upgraded worker is
  migrated to the new format even when its ETA crosses the legacy read
  deadline.

The module is deliberately free of :mod:`huey.api` imports so the policy can
be used by tests and tooling without pulling in the full Huey runtime.
"""

import logging
from collections import namedtuple

from huey.exceptions import HueyException
from huey.serializer import ENVELOPE_FORMAT_VERSION
from huey.serializer import peek_envelope_version
from huey.utils import utcnow


logger = logging.getLogger('huey.compat')


# Wire format versions understood by the migration rules.
FORMAT_LEGACY = 1
FORMAT_ENVELOPE = ENVELOPE_FORMAT_VERSION
CURRENT_FORMAT = FORMAT_ENVELOPE

KNOWN_FORMATS = (FORMAT_LEGACY, FORMAT_ENVELOPE)

# Classification states returned by MigrationPolicy.classify().
STATE_CURRENT = 'current'
STATE_LEGACY_READABLE = 'legacy_readable'
STATE_LEGACY_EXPIRED = 'legacy_expired'
STATE_UNSUPPORTED = 'unsupported_version'
STATE_UNREADABLE = 'unreadable'

# Reason codes recorded on retained/quarantined records and audit entries.
REASON_LEGACY_EXPIRED = 'legacy_format_expired'
REASON_UNSUPPORTED_VERSION = 'unsupported_format_version'
REASON_MALFORMED_ENVELOPE = 'malformed_envelope'
REASON_DESERIALIZE_ERROR = 'deserialize_error'

SOURCE_QUEUE = 'queue'
SOURCE_SCHEDULE = 'schedule'


class MigrationError(HueyException):
    """Base class for migration-policy errors."""


class RecordInfo(namedtuple('RecordInfo', (
        'version', 'family', 'state', 'reason', 'deadline',
        'within_window'))):
    """
    Frame-level classification of a raw stored record.

    :ivar int version: format version (``1`` for bare legacy payloads).
    :ivar str family: ``'legacy'`` for bare payloads or ``'envelope'`` for
        versioned frames.
    :ivar str state: one of the ``STATE_*`` constants.
    :ivar str reason: machine-readable reason code when not deliverable.
    :ivar datetime.datetime deadline: legacy last-read deadline, if any.
    :ivar bool within_window: whether the legacy compatibility window is
        still open at the classification time.
    """
    __slots__ = ()


class RecoveryEntry(namedtuple('RecoveryEntry', (
        'id', 'source', 'reason', 'format_version', 'raw', 'captured_at',
        'detail'))):
    """
    A record that was claimed from a queue/schedule but could not be executed
    by the claiming worker. The original raw bytes are preserved so the record
    can be replayed after the fleet is upgraded or the policy is extended.
    """
    __slots__ = ()


class MigrationPolicy(object):
    """
    Compatibility policy for a single worker/producer profile.

    :param int current_version: format version written by this profile.
    :param supported_versions: format versions this profile may read. Defaults
        to all known formats. A not-yet-updated worker can be modeled with
        ``supported_versions=(FORMAT_LEGACY,)``.
    :param dict legacy_read_deadlines: mapping of legacy format version to
        the naive :class:`datetime.datetime` after which that format must no
        longer be delivered. ``None`` (or a missing entry) means no deadline.
    :param clock: zero-argument callable returning the current naive
        datetime. Defaults to UTC now; tests pass a controllable clock.
    """
    def __init__(self, current_version=CURRENT_FORMAT,
                 supported_versions=None, legacy_read_deadlines=None,
                 clock=None):
        self.current_version = current_version
        if supported_versions is None:
            supported_versions = KNOWN_FORMATS
        self.supported_versions = tuple(supported_versions)
        self.legacy_read_deadlines = dict(legacy_read_deadlines or {})
        self.clock = clock

    def now(self):
        if self.clock is not None:
            return self.clock()
        return utcnow()

    def legacy_deadline(self, version=FORMAT_LEGACY):
        return self.legacy_read_deadlines.get(version)

    def legacy_within_window(self, at=None, version=FORMAT_LEGACY):
        """Return whether legacy ``version`` may still be read at ``at``."""
        deadline = self.legacy_deadline(version)
        if deadline is None:
            return True
        if at is None:
            at = self.now()
        return at <= deadline

    def is_supported(self, version):
        return version in self.supported_versions

    def classify(self, data, at=None):
        """
        Classify raw stored bytes without fully deserializing the task.

        Returns a :class:`RecordInfo`. This never raises for corrupt payload
        content: framing problems are reported as ``STATE_UNREADABLE`` and
        full decode failures are caught by the Huey claim path.
        """
        if at is None:
            at = self.now()

        try:
            envelope_version = peek_envelope_version(data)
        except Exception as exc:
            logger.warning('Malformed envelope header: %s', exc)
            return RecordInfo(None, 'envelope', STATE_UNREADABLE,
                              REASON_MALFORMED_ENVELOPE, None, None)

        if envelope_version is None:
            deadline = self.legacy_deadline(FORMAT_LEGACY)
            within_window = deadline is None or at <= deadline
            if not within_window:
                return RecordInfo(
                    FORMAT_LEGACY, 'legacy', STATE_LEGACY_EXPIRED,
                    REASON_LEGACY_EXPIRED, deadline, False)
            return RecordInfo(
                FORMAT_LEGACY, 'legacy', STATE_LEGACY_READABLE, None,
                deadline, True)

        if not self.is_supported(envelope_version):
            return RecordInfo(
                envelope_version, 'envelope', STATE_UNSUPPORTED,
                REASON_UNSUPPORTED_VERSION, None, None)

        return RecordInfo(
            envelope_version, 'envelope', STATE_CURRENT, None, None, None)

    def reader_report(self, at=None):
        """
        Operations view of which format versions this profile can read.

        Returns a list of dictionaries, one per known format version, with
        the supported flag, the legacy read deadline and whether the
        compatibility window is currently open.
        """
        if at is None:
            at = self.now()

        report = []
        for version in KNOWN_FORMATS:
            if version == FORMAT_LEGACY:
                deadline = self.legacy_deadline(FORMAT_LEGACY)
                within_window = deadline is None or at <= deadline
                report.append({
                    'version': version,
                    'family': 'legacy',
                    'role': 'legacy',
                    'supported': self.is_supported(version),
                    'read_deadline': deadline,
                    'within_compatibility_window': within_window,
                    'readable': self.is_supported(version) and within_window,
                })
            else:
                report.append({
                    'version': version,
                    'family': 'envelope',
                    'role': ('current' if version == self.current_version
                             else 'envelope'),
                    'supported': self.is_supported(version),
                    'read_deadline': None,
                    'within_compatibility_window': True,
                    'readable': self.is_supported(version),
                })
        return report
