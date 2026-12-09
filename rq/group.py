from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any
from uuid import uuid4

from redis import Redis
from redis.client import Pipeline

from . import Queue
from .defaults import RQ_KEY_PREFIX
from .exceptions import NoSuchGroupError
from .job import Job, JobStatus
from .queue import EnqueueData
from .results import Result
from .serializers import resolve_serializer
from .utils import as_text, missing_keys


class GroupMemberState(str, Enum):
    """Lifecycle state of a group member as observed through Redis.

    The job-backed states mirror :class:`~rq.job.JobStatus`; the extra states
    describe registration bookkeeping that is only visible in the group ledger.
    """

    ACCEPTED = 'accepted'
    CREATED = JobStatus.CREATED.value
    QUEUED = JobStatus.QUEUED.value
    STARTED = JobStatus.STARTED.value
    FINISHED = JobStatus.FINISHED.value
    FAILED = JobStatus.FAILED.value
    DEFERRED = JobStatus.DEFERRED.value
    SCHEDULED = JobStatus.SCHEDULED.value
    STOPPED = JobStatus.STOPPED.value
    CANCELED = JobStatus.CANCELED.value
    RATE_LIMITED = JobStatus.RATE_LIMITED.value
    READY_TO_ENQUEUE = JobStatus.READY_TO_ENQUEUE.value
    WITHDRAWN = 'withdrawn'
    DANGLING = 'dangling'
    NEVER_EXISTED = 'never_existed'


TERMINAL_JOB_STATUSES = {
    JobStatus.FINISHED.value,
    JobStatus.FAILED.value,
    JobStatus.STOPPED.value,
}
JOB_STATUS_VALUES = {status.value for status in JobStatus}

LEDGER_VERSION = 1


def local_number_field(local_no: Any) -> str:
    """Canonical hash field for a caller supplied group-local number."""
    if isinstance(local_no, bytes):
        return as_text(local_no)
    return str(local_no)


def encode_ledger_record(
    *,
    local_no: Any,
    job_id: str,
    entry: str | None,
    accepted_at: float,
    seq: int | None = None,
    withdrawn: bool = False,
    withdrawn_at: float | None = None,
) -> str:
    record: dict[str, Any] = {
        'v': LEDGER_VERSION,
        'local': local_no,
        'job': job_id,
        'entry': entry,
        'at': accepted_at,
        'seq': seq,
        'withdrawn': withdrawn,
    }
    if withdrawn_at is not None:
        record['withdrawn_at'] = withdrawn_at
    return json.dumps(record, separators=(',', ':'), ensure_ascii=False)


def decode_ledger_record(raw: Any) -> dict[str, Any]:
    if isinstance(raw, bytes):
        raw = as_text(raw)
    try:
        record = json.loads(raw)
    except (TypeError, ValueError):
        return {'v': 0, 'local': None, 'job': None, 'entry': None, 'at': None, 'withdrawn': False}
    return record if isinstance(record, dict) else {}


def copy_redis_key(source: Redis, target: Redis, key: str) -> bool:
    """Copy a single key between two independent Redis instances.

    The remaining TTL is preserved. Returns ``False`` when the key does not
    exist on ``source``. Used by :class:`GroupCutover` to move the job and
    result records that back group memberships.
    """
    payload = source.dump(key)
    if payload is None:
        return False
    ttl_ms = source.pttl(key)
    ttl = 0 if ttl_ms is None or ttl_ms < 0 else int(ttl_ms)
    target.restore(key, ttl, payload, replace=True)
    return True


@dataclass
class GroupMember:
    """One member of a :class:`Group`, classified from live Redis state.

    ``local_no`` is the group-scoped business number: the same value may exist
    in different groups and refers to a different member in each. ``job_id`` is
    the globally unique RQ job identifier. ``state`` uses
    :class:`GroupMemberState`; ``result_state`` is ``available``, ``cleaned``
    (terminal job whose result key has been removed or expired) or ``none``.
    """

    group_name: str
    local_no: str
    job_id: str | None
    state: str
    entry: str | None = None
    status: str | None = None
    result_state: str = 'none'
    accepted_at: float | None = None
    withdrawn: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GroupAudit:
    """Verifiable enumeration of a group plus reconciliation against the legacy set."""

    group_name: str
    members: list[GroupMember]
    counts: dict[str, int]
    legacy_set_job_ids: list[str]
    unledgered_job_ids: list[str]
    ledger_job_ids_not_in_set: list[str]

    @property
    def total(self) -> int:
        return len(self.members)

    @property
    def dangling(self) -> list[GroupMember]:
        return [member for member in self.members if member.state == GroupMemberState.DANGLING.value]

    @property
    def withdrawn(self) -> list[GroupMember]:
        return [member for member in self.members if member.state == GroupMemberState.WITHDRAWN.value]

    @property
    def cleaned_results(self) -> list[GroupMember]:
        return [member for member in self.members if member.result_state == 'cleaned']

    @property
    def never_existed(self) -> list[GroupMember]:
        return [member for member in self.members if member.state == GroupMemberState.NEVER_EXISTED.value]

    def problems(self) -> list[str]:
        problems: list[str] = []
        if self.dangling:
            problems.append('dangling members: ' + ', '.join(m.local_no for m in self.dangling))
        if self.unledgered_job_ids:
            problems.append('legacy set entries without ledger records: ' + ', '.join(self.unledgered_job_ids))
        if self.ledger_job_ids_not_in_set:
            problems.append('ledger members missing from legacy set: ' + ', '.join(self.ledger_job_ids_not_in_set))
        return problems

    def to_dict(self) -> dict[str, Any]:
        return {
            'group': self.group_name,
            'total': self.total,
            'counts': self.counts,
            'members': [member.to_dict() for member in self.members],
            'legacy_set_job_ids': self.legacy_set_job_ids,
            'unledgered_job_ids': self.unledgered_job_ids,
            'ledger_job_ids_not_in_set': self.ledger_job_ids_not_in_set,
            'problems': self.problems(),
        }


@dataclass
class GroupSyncReport:
    """Result of a :class:`GroupCutover.sync` transfer between two Redis instances."""

    group_name: str
    source_label: str
    target_label: str
    ledger_members: int = 0
    ledger_fields_written: int = 0
    set_members_reconciled: int = 0
    tombstones_propagated: int = 0
    jobs_copied: int = 0
    results_copied: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Group:
    """A Group is a container for tracking multiple jobs with a single identifier."""

    REDIS_GROUP_NAME_PREFIX = RQ_KEY_PREFIX + ':group:'
    REDIS_GROUP_KEY = RQ_KEY_PREFIX + ':groups'
    REDIS_GROUP_CLEANING_KEY = RQ_KEY_PREFIX + ':clean_groups'
    # Group-scoped local-number ledger. ``:members`` is a HASH keyed by the
    # caller's local number (the same number in two groups lives under two
    # different group keys), ``:jobindex`` maps RQ job ids back to local
    # numbers and ``:seq`` allocates dense group-local sequence numbers.
    REDIS_GROUP_MEMBERS_SUFFIX = ':members'
    REDIS_GROUP_JOB_INDEX_SUFFIX = ':jobindex'
    REDIS_GROUP_SEQ_SUFFIX = ':seq'

    def __init__(self, connection: Redis, name: str | None = None, serializer=None):
        self.name = name if name else str(uuid4().hex)
        self.connection = connection
        self.serializer = resolve_serializer(serializer)
        self.key = f'{self.REDIS_GROUP_NAME_PREFIX}{self.name}'
        self.members_key = self.key + self.REDIS_GROUP_MEMBERS_SUFFIX
        self.job_index_key = self.key + self.REDIS_GROUP_JOB_INDEX_SUFFIX
        self.seq_key = self.key + self.REDIS_GROUP_SEQ_SUFFIX

    def __repr__(self):
        return f'Group(id={self.name})'

    def _add_jobs(self, jobs: Iterable[Job], pipeline: Pipeline):
        """Add jobs to the group's legacy job-id set."""
        pipeline.sadd(self.key, *[job.id for job in jobs])
        pipeline.sadd(self.REDIS_GROUP_KEY, self.name)
        pipeline.execute()

    def _load_ledger(self) -> dict[str, dict[str, Any]]:
        """Return the group-local ledger as ``{local_number_field: record}``."""
        raw = self.connection.hgetall(self.members_key)
        return {local_number_field(field): decode_ledger_record(value) for field, value in raw.items()}

    def _queue_ledger_writes(
        self,
        jobs: Sequence[Job],
        pipeline: Pipeline,
        *,
        old_ledger: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        """Queue legacy set updates plus group-local ledger writes.

        The ledger maps each accepted ``(group, local_no)`` to its globally
        unique RQ job id. All commands are appended to ``pipeline`` so member
        registration commits together with job persistence and queue push.
        """
        pipeline.sadd(self.key, *[job.id for job in jobs])
        pipeline.sadd(self.REDIS_GROUP_KEY, self.name)
        old_ledger = old_ledger if old_ledger is not None else {}
        accepted_at = time.time()
        for job in jobs:
            meta = getattr(job, 'meta', None) or {}
            local_no = meta.get('group_local_no', meta.get('local_no'))
            entry = meta.get('group_entry', meta.get('entry'))
            if local_no is None:
                # Every group member gets a group-local number; enqueue_many
                # allocates the dense block and injects it into job.meta, so
                # this branch only guards direct callers of this helper.
                local_no = job.id
            field = local_number_field(local_no)
            previous = old_ledger.get(field)
            if previous and previous.get('job') and previous['job'] != job.id:
                # The same local number was re-accepted with a new job; drop
                # the stale reverse index entry so deletes cannot tombstone
                # the new mapping.
                pipeline.hdel(self.job_index_key, previous['job'])
            record = encode_ledger_record(
                local_no=local_no,
                job_id=job.id,
                entry=as_text(entry) if entry is not None else None,
                accepted_at=accepted_at,
            )
            pipeline.hset(self.members_key, field, record)
            pipeline.hset(self.job_index_key, job.id, field)

    def _allocate_local_numbers(self, job_datas: list[EnqueueData], local_numbers: Sequence[Any] | None):
        """Return job datas with ``group_local_no``/``group_entry`` metadata set.

        Explicit ``local_numbers`` are aligned with ``job_datas``; ``None``
        entries and batches without explicit numbers receive dense sequence
        numbers from the shared group counter (atomic ``INCRBY``, safe across
        the three independent entry processes).
        """
        if local_numbers is not None and len(local_numbers) != len(job_datas):
            raise ValueError(
                f'local_numbers has {len(local_numbers)} entries but {len(job_datas)} job datas were given'
            )

        explicit: list[Any | None] = []
        for index, job_data in enumerate(job_datas):
            meta = dict(job_data.meta or {})
            if 'group_local_no' not in meta and 'local_no' not in meta:
                if local_numbers is not None and index < len(local_numbers):
                    explicit.append(local_numbers[index])
                else:
                    explicit.append(None)
            else:
                explicit.append(meta.get('group_local_no', meta.get('local_no')))

        missing_count = sum(1 for value in explicit if value is None)
        next_seq = 1
        if missing_count:
            next_seq = int(self.connection.incrby(self.seq_key, missing_count)) - missing_count + 1

        prepared: list[EnqueueData] = []
        seq = next_seq
        for job_data, local_no in zip(job_datas, explicit):
            meta = dict(job_data.meta or {})
            if local_no is None:
                local_no = seq
                seq += 1
            meta.setdefault('group_local_no', local_no)
            prepared.append(job_data._replace(meta=meta))
        return prepared

    def cleanup(self):
        """Delete jobs from the group's job registry that have been deleted or expired from Redis.
        We assume while running this that alive jobs have all been fetched from Redis in fetch_jobs method"""
        job_ids_by_key = {Job.key_for(as_text(job)): as_text(job) for job in self.connection.smembers(self.key)}
        expired_job_ids = [job_ids_by_key[key] for key in missing_keys(self.connection, list(job_ids_by_key))]
        if expired_job_ids:
            self.connection.srem(self.key, *expired_job_ids)

    def enqueue_many(
        self,
        queue: Queue,
        job_datas: Iterable[EnqueueData],
        pipeline: Pipeline | None = None,
        *,
        local_numbers: Sequence[Any] | None = None,
        entry: str | None = None,
    ) -> list[Job]:
        """Enqueue many jobs and register them as group members.

        Args:
            queue: The queue to enqueue onto.
            job_datas: Prepared job data from :meth:`Queue.prepare_data`.
            pipeline: Optional caller-owned pipeline. When omitted a pipeline
                is created and executed here. When provided the caller owns
                execution, matching :meth:`Queue.enqueue_many` conventions.
            local_numbers: Optional group-scoped local numbers aligned with
                ``job_datas``. The same number may be reused by a different
                group; within this group it identifies one member. ``None``
                entries are allocated from the group sequence counter. Local
                numbers can also be supplied per job via
                ``Queue.prepare_data(..., meta={'group_local_no': ...})``.
            entry: Optional identifier of the independent producer entry
                (e.g. the peer index) recorded on every ledger member.

        Returns:
            The enqueued jobs.
        """
        materialized = list(job_datas)
        if entry is not None:
            materialized = [
                job_data._replace(meta={**(job_data.meta or {}), 'group_entry': entry}) for job_data in materialized
            ]
        materialized = self._allocate_local_numbers(materialized, local_numbers)

        pipe = pipeline if pipeline is not None else self.connection.pipeline()

        jobs = queue.enqueue_many(materialized, group_id=self.name, pipeline=pipe)

        old_ledger = self._load_ledger()
        self._queue_ledger_writes(jobs, pipe, old_ledger=old_ledger)

        if pipeline is None:
            pipe.execute()

        return jobs

    def get_jobs(self) -> list:
        """Retrieve list of job IDs from the group key in Redis"""
        self.cleanup()
        job_ids = [as_text(job) for job in self.connection.smembers(self.key)]
        return [job for job in Job.fetch_many(job_ids, self.connection, serializer=self.serializer) if job is not None]

    def _classify_member(
        self,
        field: str,
        record: dict[str, Any],
        job: Job | None,
        result_exists: bool,
    ) -> GroupMember:
        local_no = record.get('local', field)
        local_no = local_number_field(local_no)
        status: str | None = None
        if job is not None:
            try:
                raw_status = job.get_status(refresh=False)
            except Exception:  # pragma: no cover - defensive for partially restored jobs
                raw_status = getattr(job, '_status', None)
            if raw_status is not None:
                status_value = getattr(raw_status, 'value', raw_status)
                status = as_text(status_value)
        withdrawn = bool(record.get('withdrawn'))

        if withdrawn:
            state = GroupMemberState.WITHDRAWN.value
        elif job is None:
            state = GroupMemberState.DANGLING.value
        elif status in JOB_STATUS_VALUES:
            state = status
        else:
            state = GroupMemberState.ACCEPTED.value

        if result_exists:
            result_state = 'available'
        elif status in TERMINAL_JOB_STATUSES:
            # The job reached a terminal state and its result key is gone:
            # its result was written and later cleaned (TTL expiry or an
            # explicit Result.delete_all), unlike a member that never existed.
            result_state = 'cleaned'
        else:
            result_state = 'none'

        entry = record.get('entry')
        return GroupMember(
            group_name=self.name,
            local_no=local_no,
            job_id=record.get('job'),
            state=state,
            entry=as_text(entry) if entry is not None else None,
            status=status,
            result_state=result_state,
            accepted_at=record.get('at'),
            withdrawn=withdrawn,
        )

    def members(self) -> list[GroupMember]:
        """Return every accepted ledger member with its classified live state.

        A small fixed number of pipelined round trips is used regardless of
        group size (ledger HGETALL, batched job HGETALL via
        :meth:`Job.fetch_many`, one batched result-key EXISTS), which keeps
        per-group queries well under the 100 ms P99 budget.
        """
        ledger = self._load_ledger()
        if not ledger:
            return []

        job_ids: list[str] = []
        for record in ledger.values():
            job_id = record.get('job')
            if job_id and job_id not in job_ids:
                job_ids.append(as_text(job_id))

        jobs_by_id: dict[str, Job] = {}
        if job_ids:
            for job in Job.fetch_many(job_ids, self.connection, serializer=self.serializer):
                if job is not None:
                    jobs_by_id[job.id] = job

        results_present: set[str] = set()
        if job_ids:
            with self.connection.pipeline() as pipeline:
                for job_id in job_ids:
                    pipeline.exists(Result.get_key(job_id))
                existence = pipeline.execute()
            results_present = {job_id for job_id, exists in zip(job_ids, existence) if exists}

        members = [
            self._classify_member(
                field,
                record,
                jobs_by_id.get(as_text(record['job'])) if record.get('job') else None,
                as_text(record['job']) in results_present if record.get('job') else False,
            )
            for field, record in ledger.items()
        ]
        members.sort(key=lambda member: (member.accepted_at is None, member.accepted_at or 0, member.local_no))
        return members

    def inspect_local(self, local_no: Any) -> GroupMember:
        """Classify one group-scoped local number.

        A local number with no ledger record in this group returns a member in
        the ``never_existed`` state; this is distinct from a ledger member whose
        result has been cleaned or whose job reference is dangling.
        """
        field = local_number_field(local_no)
        for member in self.members():
            if member.local_no == field:
                return member
        return GroupMember(
            group_name=self.name, local_no=field, job_id=None, state=GroupMemberState.NEVER_EXISTED.value
        )

    def audit(self) -> GroupAudit:
        """Enumerate the group and reconcile the ledger with the legacy job-id set."""
        members = self.members()
        counts = Counter(member.state for member in members)
        legacy_set_job_ids = sorted(as_text(job_id) for job_id in self.connection.smembers(self.key))
        ledger_job_ids = {member.job_id for member in members if member.job_id}
        active_ledger_job_ids = {
            member.job_id for member in members if member.job_id and member.state != GroupMemberState.WITHDRAWN.value
        }
        legacy_ids = set(legacy_set_job_ids)
        return GroupAudit(
            group_name=self.name,
            members=members,
            counts=dict(sorted(counts.items())),
            legacy_set_job_ids=legacy_set_job_ids,
            unledgered_job_ids=sorted(legacy_ids - ledger_job_ids),
            ledger_job_ids_not_in_set=sorted(active_ledger_job_ids - legacy_ids),
        )

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable verifiable snapshot of this side's group."""
        audit = self.audit()
        return {
            'group': self.name,
            'key': self.key,
            'captured_at': time.time(),
            'counts': audit.counts,
            'legacy_set_job_ids': audit.legacy_set_job_ids,
            'members': [member.to_dict() for member in audit.members],
            'problems': audit.problems(),
        }

    def register_member(
        self,
        *,
        local_no: Any,
        job_id: str,
        entry: str | None = None,
        accepted_at: float | None = None,
        pipeline: Pipeline | None = None,
    ) -> GroupMember:
        """Record an already persisted job under a group-scoped local number.

        Useful when jobs are enqueued through :class:`Queue` directly and the
        group ledger must be updated out of band (for example during migration
        replay). The mapping is upserted idempotently.
        """
        field = local_number_field(local_no)
        pipe = pipeline if pipeline is not None else self.connection.pipeline()
        record = encode_ledger_record(
            local_no=local_no,
            job_id=job_id,
            entry=entry,
            accepted_at=accepted_at if accepted_at is not None else time.time(),
        )
        pipe.hset(self.members_key, field, record)
        pipe.hset(self.job_index_key, job_id, field)
        pipe.sadd(self.key, job_id)
        pipe.sadd(self.REDIS_GROUP_KEY, self.name)
        if pipeline is None:
            pipe.execute()
        return self.inspect_local(field)

    def delete_job(self, job_id: str, pipeline: Pipeline | None = None, *, local_no: Any | None = None):
        """Remove a job id from the group's legacy set and tombstone its ledger member.

        The ledger entry is retained as a ``withdrawn`` tombstone so an
        explicitly withdrawn/accepted member stays auditable and is never
        confused with a local number that never existed.
        """
        pipe = pipeline if pipeline is not None else self.connection.pipeline()
        pipe.srem(self.key, job_id)

        field = (
            local_number_field(local_no) if local_no is not None else self.connection.hget(self.job_index_key, job_id)
        )
        if field is not None:
            field = local_number_field(field)
            ledger = self._load_ledger()
            previous = ledger.get(field, {})
            record = encode_ledger_record(
                local_no=previous.get('local', field),
                job_id=job_id,
                entry=previous.get('entry'),
                accepted_at=previous.get('at') or time.time(),
                seq=previous.get('seq'),
                withdrawn=True,
                withdrawn_at=time.time(),
            )
            pipe.hset(self.members_key, field, record)

        if pipeline is None:
            pipe.execute()

    @classmethod
    def create(cls, connection: Redis, name: str | None = None, serializer=None):
        return cls(name=name, connection=connection, serializer=serializer)

    @classmethod
    def fetch(cls, name: str, connection: Redis, serializer=None):
        """Fetch an existing group from Redis"""
        group = cls(name=name, connection=connection, serializer=serializer)
        if not connection.exists(Group.get_key(group.name)):
            raise NoSuchGroupError
        return group

    @classmethod
    def all(cls, connection: Redis) -> list[Group]:
        "Returns an iterable of all Groups."
        group_keys = [as_text(key) for key in connection.smembers(cls.REDIS_GROUP_KEY)]
        groups = []
        for key in group_keys:
            try:
                groups.append(cls.fetch(key, connection=connection))
            except NoSuchGroupError:
                connection.srem(cls.REDIS_GROUP_KEY, key)
        return groups

    @classmethod
    def get_key(cls, name: str) -> str:
        """Return the Redis key of the set containing a group's jobs"""
        return cls.REDIS_GROUP_NAME_PREFIX + name

    @classmethod
    def acquire_maintenance_lock(cls, connection: Redis, timeout: int) -> bool:
        """Returns a boolean indicating whether a lock to clean all groups
        is acquired. The lock is never released explicitly. It expires after
        `timeout` seconds so groups are cleaned at most once per window
        across all workers.

        Returns:
            lock_acquired (bool)
        """
        return bool(connection.set(cls.REDIS_GROUP_CLEANING_KEY, 1, nx=True, ex=timeout))

    @classmethod
    def clean_registries(cls, connection: Redis):
        """Loop through groups and delete those that have been deleted.
        If group still has jobs in its registry, delete those that have expired"""
        groups = Group.all(connection=connection)
        with connection.pipeline() as p:
            # Remove expired jobs from groups
            for group in groups:
                group.cleanup()
            p.execute()
            # Remove empty groups from group registry
            for group in groups:
                p.exists(group.key)
            results = p.execute()
            expired_group_ids = []
            for i, key_exists in enumerate(results):
                if not key_exists:
                    expired_group_ids.append(groups[i].name)
            if expired_group_ids:
                p.srem(cls.REDIS_GROUP_KEY, *expired_group_ids)
            p.execute()


class GroupCutover:
    """Reconcile one named group between two independent Redis instances.

    This is the migration/switch-back companion to :class:`Group`. The three
    independent producer entries keep accepting members on the authoritative
    side; at cutover (and again at rollback) :meth:`sync` transfers the
    group-scoped ledger, the legacy job-id set and the backing job/result keys
    to the other instance. Transfers are idempotent and additive: local numbers
    are scoped by the group key and RQ job ids are globally unique, so equal
    local numbers belonging to different groups can never be merged.

    Example::

        cutover = GroupCutover('batch-42', old_redis, new_redis)
        report = cutover.sync(cutover.old, cutover.new)
        assert cutover.compare()['mismatched'] == []
        snapshot = cutover.snapshot('new')
    """

    def __init__(self, name: str, old_connection: Redis, new_connection: Redis, serializer=None):
        self.name = name
        self.old = Group(name=name, connection=old_connection, serializer=serializer)
        self.new = Group(name=name, connection=new_connection, serializer=serializer)

    def group_for(self, side: str) -> Group:
        if side == 'old':
            return self.old
        if side == 'new':
            return self.new
        raise ValueError(f"side must be 'old' or 'new', got {side!r}")

    def snapshot(self, side: str) -> dict[str, Any]:
        """Return a verifiable member snapshot of one side ('old' or 'new')."""
        return self.group_for(side).snapshot()

    def compare(self) -> dict[str, list[str]]:
        """Compare the ``(local_no -> job_id)`` ledgers on both instances."""
        old_members = {member.local_no: member.job_id for member in self.old.members()}
        new_members = {member.local_no: member.job_id for member in self.new.members()}
        old_fields, new_fields = set(old_members), set(new_members)
        return {
            'old_only': sorted(old_fields - new_fields),
            'new_only': sorted(new_fields - old_fields),
            'mismatched': sorted(
                local_no for local_no in old_fields & new_fields if old_members[local_no] != new_members[local_no]
            ),
        }

    def sync(
        self,
        source: Group,
        target: Group,
        *,
        source_label: str | None = None,
        target_label: str | None = None,
        copy_job_records: bool = True,
        copy_results: bool = True,
    ) -> GroupSyncReport:
        """Merge ``source``'s group ledger into ``target``.

        Ledger fields and the reverse job index are upserted; the legacy set is
        reconciled per member (live members are added, withdrawn tombstones are
        removed). Missing job hashes (and optionally result keys) are copied
        with ``DUMP``/``RESTORE`` preserving TTL. Re-running is safe.
        """
        source_label = source_label or ('old' if source is self.old else 'source')
        target_label = target_label or ('new' if target is self.new else 'target')
        ledger = source._load_ledger()
        report = GroupSyncReport(
            group_name=self.name,
            source_label=source_label,
            target_label=target_label,
            ledger_members=len(ledger),
        )
        if not ledger:
            return report

        target_ledger = target._load_ledger()
        with target.connection.pipeline() as pipeline:
            pipeline.sadd(target.REDIS_GROUP_KEY, target.name)
            for field, record in ledger.items():
                job_id = record.get('job')
                if not job_id:
                    continue
                job_id = as_text(job_id)
                raw_record = encode_ledger_record(
                    local_no=record.get('local', field),
                    job_id=job_id,
                    entry=record.get('entry'),
                    accepted_at=record.get('at') or time.time(),
                    seq=record.get('seq'),
                    withdrawn=bool(record.get('withdrawn')),
                    withdrawn_at=record.get('withdrawn_at'),
                )
                pipeline.hset(target.members_key, field, raw_record)
                pipeline.hset(target.job_index_key, job_id, field)
                report.ledger_fields_written += 1
                if record.get('withdrawn'):
                    pipeline.srem(target.key, job_id)
                    report.tombstones_propagated += 1
                else:
                    pipeline.sadd(target.key, job_id)
                report.set_members_reconciled += 1
                previous = target_ledger.get(field)
                if previous and previous.get('job') and previous['job'] != job_id:
                    pipeline.hdel(target.job_index_key, previous['job'])
            pipeline.execute()

        # Merge the dense local-number counters so later allocations never reuse
        # a sequence number already handed out on either side.
        source_seq = source.connection.get(source.seq_key)
        target_seq = target.connection.get(target.seq_key)
        source_seq_value = int(source_seq) if source_seq is not None else 0
        target_seq_value = int(target_seq) if target_seq is not None else 0
        if source_seq_value > target_seq_value:
            target.connection.set(target.seq_key, source_seq_value)

        if copy_job_records:
            live_job_ids = [
                as_text(record['job'])
                for record in ledger.values()
                if record.get('job') and not record.get('withdrawn')
            ]
            if live_job_ids:
                with target.connection.pipeline() as pipeline:
                    for job_id in live_job_ids:
                        pipeline.exists(Job.key_for(job_id))
                    existing = pipeline.execute()
                for job_id, exists in zip(live_job_ids, existing):
                    if exists:
                        continue
                    if copy_redis_key(source.connection, target.connection, Job.key_for(job_id)):
                        report.jobs_copied += 1
                    if copy_results:
                        if copy_redis_key(source.connection, target.connection, Result.get_key(job_id)):
                            report.results_copied += 1

        return report
