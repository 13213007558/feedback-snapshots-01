"""Permission-convergence checks for handing archives over to another site.

Archive members carry both numerical identifiers (``uid``/``gid``) and, on most
formats, textual names (``uname``/``gname``). On the receiving host the numbers
may already belong to different people and the names may collide with existing
accounts, so an entry is only releasable when every identity source resolves to
an explicitly approved receiving identity and its mode bits stay inside the
approved range.

Hard links do not name independent objects: every link of the same inode must
be judged against the same target object. The audit groups links under the
path of the member they point to and records one verdict per physical object.
"""

from dataclasses import dataclass, field
from enum import Enum
import os

from .exception import ArchiveError
from .read import file_reader
from .write import file_writer


class FindingCode(str, Enum):
    """Reviewable reasons an entry fails the handover policy."""

    IDENTITY_CONFLICT = 'identity_conflict'
    TARGET_NOT_APPROVED = 'target_not_approved'
    MODE_OUT_OF_RANGE = 'mode_out_of_range'
    HARDLINK_IDENTITY_MISMATCH = 'hardlink_identity_mismatch'
    HARDLINK_MODE_MISMATCH = 'hardlink_mode_mismatch'
    DANGLING_HARDLINK = 'dangling_hardlink'


class HandoffRejected(ArchiveError):
    """Raised when an archive cannot be released under the handover policy."""

    def __init__(self, report):
        self.report = report
        super().__init__(
            f"handoff rejected: {len(report.findings)} finding(s) across "
            f"{len(report.objects)} archive object(s)"
        )


@dataclass(frozen=True)
class HandoffPolicy:
    """The approved receiving identities and the modes they may receive.

    Args:
        uid_to_user: mapping of source numerical user ids to the approved
            receiving user name; entries whose id is missing are not approved.
        uname_to_user: mapping of source user names to the approved receiving
            user name; it must converge with ``uid_to_user`` for every entry.
        gid_to_group: mapping of source numerical group ids to the approved
            receiving group name.
        gname_to_group: mapping of source group names to the approved
            receiving group name; it must converge with ``gid_to_group``.
        allowed_mode_mask: bits that an entry's permission mode is allowed to
            set; any other set bit (including setuid/setgid/sticky) is out of
            range. Mutually exclusive with ``allowed_modes``.
        allowed_modes: explicit set of acceptable permission modes. Mutually
            exclusive with ``allowed_mode_mask``.
    """

    uid_to_user: dict
    uname_to_user: dict
    gid_to_group: dict
    gname_to_group: dict
    allowed_mode_mask: int = None
    allowed_modes: frozenset = None

    def __post_init__(self):
        if self.allowed_mode_mask is not None and self.allowed_modes is not None:
            raise ValueError(
                "allowed_mode_mask and allowed_modes are mutually exclusive"
            )
        if self.allowed_mode_mask is None and self.allowed_modes is None:
            raise ValueError(
                "one of allowed_mode_mask or allowed_modes is required"
            )
        if self.allowed_modes is not None:
            object.__setattr__(
                self, 'allowed_modes', frozenset(self.allowed_modes)
            )

    def mode_allowed(self, perm):
        if self.allowed_modes is not None:
            return perm in self.allowed_modes
        return perm & ~self.allowed_mode_mask == 0


@dataclass
class Finding:
    """A single, individually reviewable policy violation."""

    code: FindingCode
    pathname: str
    detail: str
    object_path: str = None

    def as_dict(self):
        data = {
            'code': self.code.value,
            'pathname': self.pathname,
            'detail': self.detail,
        }
        if self.object_path is not None:
            data['object_path'] = self.object_path
        return data


@dataclass
class ObjectRecord:
    """The verdict for one physical object and every link that names it."""

    object_path: str
    member_paths: list = field(default_factory=list)
    owner: str = None
    group: str = None
    perm: int = None
    findings: list = field(default_factory=list)

    def as_dict(self):
        return {
            'object_path': self.object_path,
            'member_paths': list(self.member_paths),
            'owner': self.owner,
            'group': self.group,
            'perm': self.perm,
            'finding_codes': [f.code.value for f in self.findings],
        }


@dataclass
class AuditReport:
    """Reviewable audit evidence: per-entry findings and per-object verdicts."""

    entries: list
    objects: dict
    findings: list

    @property
    def approved(self):
        return not self.findings

    @property
    def finding_codes(self):
        return sorted({f.code for f in self.findings})

    def findings_for(self, pathname):
        return [f for f in self.findings if f.pathname == pathname]

    def as_dict(self):
        return {
            'approved': self.approved,
            'entries': list(self.entries),
            'objects': [record.as_dict()
                        for record in self.objects.values()],
            'findings': [finding.as_dict() for finding in self.findings],
        }


def _resolve_identity(kind, numeric_id, name, id_map, name_map):
    """Resolve the numeric and textual identity sources of one entry.

    Returns ``(target, findings)``: ``target`` is the approved receiving
    identity when both sources converge, otherwise ``None``.
    """
    numeric_target = id_map.get(numeric_id)
    name_target = name_map.get(name) if name else None
    findings = []

    if numeric_target is None or (name and name_target is None):
        unresolved = []
        if numeric_target is None:
            unresolved.append(f"{kind}id {numeric_id}")
        if name and name_target is None:
            unresolved.append(f"{kind}name {name!r}")
        findings.append((
            FindingCode.TARGET_NOT_APPROVED,
            "unapproved identity source: " + ", ".join(unresolved)
        ))
        target = None
    elif name and numeric_target != name_target:
        findings.append((
            FindingCode.IDENTITY_CONFLICT,
            f"{kind}id {numeric_id} resolves to {numeric_target!r} but "
            f"{kind}name {name!r} resolves to {name_target!r}"
        ))
        target = None
    else:
        target = numeric_target
    return target, findings


def audit_archive(archive, policy):
    """Audit an archive against the approved handover policy.

    Args:
        archive: a path to an archive file, or an iterable of
            :class:`~libarchive.entry.ArchiveEntry` (e.g. an open reader from
            :func:`libarchive.memory_reader` for an in-memory archive).
        policy: a :class:`HandoffPolicy` describing the approved receiving
            identities and permission range.

    Returns:
        AuditReport: audit evidence, including a per-object verdict. The
        report's ``approved`` attribute tells whether a distributable copy may
        be generated.
    """
    if isinstance(archive, (str, bytes, os.PathLike)):
        with file_reader(os.fspath(archive)) as reader:
            return _audit_entries(iter(reader), policy)
    return _audit_entries(iter(archive), policy)


def _audit_entries(entries, policy):
    entries_audited = []
    objects = {}
    findings = []
    records_by_path = {}

    for entry in entries:
        pathname = entry.pathname
        entries_audited.append(pathname)
        record = _entry_record(entry)
        entry_findings = []

        owner, owner_findings = _resolve_identity(
            'u', entry.uid, entry.uname,
            policy.uid_to_user, policy.uname_to_user,
        )
        for code, detail in owner_findings:
            entry_findings.append((code, detail))

        group, group_findings = _resolve_identity(
            'g', entry.gid, entry.gname,
            policy.gid_to_group, policy.gname_to_group,
        )
        for code, detail in group_findings:
            entry_findings.append((code, detail))

        if not policy.mode_allowed(entry.perm):
            entry_findings.append((
                FindingCode.MODE_OUT_OF_RANGE,
                f"permission mode {entry.perm:#05o} is outside the approved range"
            ))

        if entry.islnk:
            object_path = entry.linkpath
            target = objects.get(object_path)
            if target is None:
                # The link names no earlier member: keep it reviewable as its
                # own unresolved object rather than silently dropping it.
                target = ObjectRecord(
                    object_path=object_path, owner=owner, group=group,
                    perm=entry.perm,
                )
                objects[object_path] = target
                entry_findings.append((
                    FindingCode.DANGLING_HARDLINK,
                    f"hard link points to {object_path!r}, which is not an "
                    "earlier member of the archive"
                ))
            else:
                source = records_by_path[object_path]
                if (entry.uid, entry.uname, entry.gid, entry.gname) != (
                    source['uid'], source['uname'],
                    source['gid'], source['gname'],
                ):
                    entry_findings.append((
                        FindingCode.HARDLINK_IDENTITY_MISMATCH,
                        f"link identity "
                        f"({entry.uid}, {entry.uname!r}, {entry.gid}, "
                        f"{entry.gname!r}) differs from object "
                        f"({source['uid']}, {source['uname']!r}, "
                        f"{source['gid']}, {source['gname']!r})"
                    ))
                if entry.perm != target.perm:
                    entry_findings.append((
                        FindingCode.HARDLINK_MODE_MISMATCH,
                        f"link mode {entry.perm:#05o} differs from object mode "
                        f"{target.perm:#05o}"
                    ))
        else:
            object_path = pathname
            target = ObjectRecord(
                object_path=object_path, owner=owner, group=group,
                perm=entry.perm,
            )
            objects[object_path] = target
            records_by_path[pathname] = record

        target.member_paths.append(pathname)
        for code, detail in entry_findings:
            finding = Finding(
                code=code, pathname=pathname, detail=detail,
                object_path=object_path,
            )
            findings.append(finding)
            target.findings.append(finding)

    return AuditReport(
        entries=entries_audited, objects=objects, findings=findings,
    )


def _entry_record(entry):
    return {
        'pathname': entry.pathname,
        'uid': entry.uid,
        'uname': entry.uname,
        'gid': entry.gid,
        'gname': entry.gname,
        'perm': entry.perm,
        'islnk': entry.islnk,
        'linkpath': entry.linkpath,
    }


def transfer_archive(source_path, destination_path, policy,
                     format_name='gnutar', filter_name=None):
    """Generate a distributable copy of an archive only if the audit passes.

    The source is audited first and the destination is only opened once every
    object is approved, so a rejected handover never leaves a file that looks
    like a released artifact.

    Args:
        source_path: path to the archive to hand over.
        destination_path: path of the distributable copy to generate.
        policy: a :class:`HandoffPolicy` with the approved identities and modes.
        format_name: output archive format, see :mod:`libarchive.write`.
        filter_name: optional output compression filter.

    Returns:
        AuditReport: the passing audit evidence for the released copy.

    Raises:
        HandoffRejected: if any member fails the policy; no output is written.
    """
    report = audit_archive(source_path, policy)
    if not report.approved:
        raise HandoffRejected(report)

    with file_reader(source_path) as reader:
        with file_writer(destination_path, format_name, filter_name) as writer:
            writer.add_entries(reader)
    return report
