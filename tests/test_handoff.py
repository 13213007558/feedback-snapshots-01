"""Permission-convergence checks for handing archives over to another site.

All identities below are fictional: the tests never consult the host's user
database. Local files are used to build the tree, but the numeric ids and names
carried by the archive members are invented for the handover scenario.
"""

import io
import os

import pytest
import tarfile

import libarchive
from libarchive.handoff import (
    FindingCode, HandoffPolicy, HandoffRejected, audit_archive,
    transfer_archive,
)


def _add_member(tar, name, *, data=b'', mode=0o640, uid=1001, gid=2001,
                uname='alice', gname='archivegrp', link=None):
    info = tarfile.TarInfo(name)
    info.mode = mode
    info.uid = uid
    info.gid = gid
    info.uname = uname
    info.gname = gname
    if link is not None:
        info.type = tarfile.LNKTYPE
        info.linkname = link
        tar.addfile(info)
    else:
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))


def _build_archive(path, members):
    with tarfile.open(path, 'w') as tar:
        for kwargs in members:
            _add_member(tar, **kwargs)


def _reader_entries(path):
    with libarchive.file_reader(path) as archive:
        return list(archive)


def _policy(uid_to_user, uname_to_user, gid_to_group, gname_to_group,
            allowed_mode_mask=0o777, allowed_modes=None):
    kwargs = dict(
        uid_to_user=uid_to_user,
        uname_to_user=uname_to_user,
        gid_to_group=gid_to_group,
        gname_to_group=gname_to_group,
    )
    if allowed_modes is not None:
        kwargs['allowed_modes'] = allowed_modes
    else:
        kwargs['allowed_mode_mask'] = allowed_mode_mask
    return HandoffPolicy(**kwargs)


# The baseline approved identities used by most tests. The extra group name
# 'othergrp' resolves to a different group than gid 2001, which exercises the
# identity-source conflict without relying on host account lookups.
GOOD_POLICY = _policy(
    uid_to_user={1001: 'rcv-alice'},
    uname_to_user={'alice': 'rcv-alice'},
    gid_to_group={2001: 'rcv-archive'},
    gname_to_group={'archivegrp': 'rcv-archive',
                    'othergrp': 'rcv-somewhere-else'},
)


def test_three_finding_codes_are_separately_reviewable(tmpdir):
    archive_path = os.path.join(tmpdir, 'cases.tar')
    _build_archive(archive_path, [
        dict(name='conflict.txt', uid=1001, gid=2001, gname='othergrp'),
        dict(name='unknown.txt', uid=1002),
        dict(name='wide.txt', mode=0o777),
    ])

    # World permission bits are outside the approved mode range.
    policy = _policy(
        uid_to_user={1001: 'rcv-alice'},
        uname_to_user={'alice': 'rcv-alice'},
        gid_to_group={2001: 'rcv-archive'},
        gname_to_group={'archivegrp': 'rcv-archive',
                        'othergrp': 'rcv-somewhere-else'},
        allowed_mode_mask=0o770,
    )
    report = audit_archive(archive_path, policy)
    assert not report.approved

    by_path = {entry: report.findings_for(entry)
               for entry in report.entries}

    conflict_codes = {f.code for f in by_path['conflict.txt']}
    assert conflict_codes == {FindingCode.IDENTITY_CONFLICT}

    unknown_codes = {f.code for f in by_path['unknown.txt']}
    assert unknown_codes == {FindingCode.TARGET_NOT_APPROVED}

    wide_codes = {f.code for f in by_path['wide.txt']}
    assert wide_codes == {FindingCode.MODE_OUT_OF_RANGE}

    assert report.finding_codes == sorted([
        FindingCode.IDENTITY_CONFLICT,
        FindingCode.MODE_OUT_OF_RANGE,
        FindingCode.TARGET_NOT_APPROVED,
    ])


def test_identity_conflict_is_number_versus_name_diverging(tmpdir):
    archive_path = os.path.join(tmpdir, 'conflict.tar')
    _build_archive(archive_path, [
        dict(name='f.txt', gid=2001, gname='archivegrp'),
    ])
    policy = _policy(
        uid_to_user={1001: 'rcv-alice'},
        uname_to_user={'alice': 'rcv-someone-else'},
        gid_to_group={2001: 'rcv-archive'},
        gname_to_group={'archivegrp': 'rcv-archive'},
    )

    report = audit_archive(archive_path, policy)
    finding = report.findings_for('f.txt')[0]
    assert finding.code is FindingCode.IDENTITY_CONFLICT
    assert 'rcv-alice' in finding.detail
    assert 'rcv-someone-else' in finding.detail


def test_target_not_approved_for_unknown_number(tmpdir):
    archive_path = os.path.join(tmpdir, 'unknown.tar')
    _build_archive(archive_path, [
        dict(name='f.txt', uid=1001, uname='alice', gid=2099, gname='archivegrp'),
    ])

    report = audit_archive(archive_path, GOOD_POLICY)
    codes = {f.code for f in report.findings_for('f.txt')}
    assert codes == {FindingCode.TARGET_NOT_APPROVED}
    assert any('gid 2099' in f.detail for f in report.findings_for('f.txt'))


def test_mode_out_of_range_detects_extra_bits(tmpdir):
    archive_path = os.path.join(tmpdir, 'mode.tar')
    _build_archive(archive_path, [
        dict(name='setuid.txt', mode=0o4750),
        dict(name='world.txt', mode=0o644),
    ])
    # Group may keep read/write only: no world bits, no setuid/setgid/sticky.
    policy = _policy(
        uid_to_user={1001: 'rcv-alice'},
        uname_to_user={'alice': 'rcv-alice'},
        gid_to_group={2001: 'rcv-archive'},
        gname_to_group={'archivegrp': 'rcv-archive'},
        allowed_modes=frozenset({0o640, 0o600, 0o440}),
    )

    report = audit_archive(archive_path, policy)
    codes_by_path = {
        entry: {f.code for f in report.findings_for(entry)}
        for entry in report.entries
    }
    assert codes_by_path['setuid.txt'] == {FindingCode.MODE_OUT_OF_RANGE}
    assert codes_by_path['world.txt'] == {FindingCode.MODE_OUT_OF_RANGE}


def test_allowed_mode_mask_accepts_only_permitted_bits(tmpdir):
    archive_path = os.path.join(tmpdir, 'mask.tar')
    _build_archive(archive_path, [dict(name='ok.txt', mode=0o640)])
    policy = _policy(
        uid_to_user={1001: 'rcv-alice'},
        uname_to_user={'alice': 'rcv-alice'},
        gid_to_group={2001: 'rcv-archive'},
        gname_to_group={'archivegrp': 'rcv-archive'},
        allowed_mode_mask=0o770,
    )
    assert audit_archive(archive_path, policy).approved


def test_policy_requires_exactly_one_mode_selector():
    with pytest.raises(ValueError):
        HandoffPolicy(
            uid_to_user={}, uname_to_user={}, gid_to_group={},
            gname_to_group={},
        )
    with pytest.raises(ValueError):
        HandoffPolicy(
            uid_to_user={}, uname_to_user={}, gid_to_group={},
            gname_to_group={}, allowed_mode_mask=0o777,
            allowed_modes=frozenset({0o640}),
        )


def test_hardlinks_share_one_object_verdict(tmpdir):
    archive_path = os.path.join(tmpdir, 'links.tar')
    _build_archive(archive_path, [
        dict(name='compliance.txt', data=b'policy text\n', mode=0o640),
        dict(name='compliance-link.txt', link='compliance.txt', mode=0o640),
    ])

    report = audit_archive(archive_path, GOOD_POLICY)
    assert report.approved

    obj = report.objects['compliance.txt']
    assert obj.member_paths == ['compliance.txt', 'compliance-link.txt']
    assert obj.owner == 'rcv-alice'
    assert obj.group == 'rcv-archive'
    assert obj.perm == 0o640
    assert obj.findings == []


def test_hardlink_mode_drift_is_reported_on_the_shared_object(tmpdir):
    archive_path = os.path.join(tmpdir, 'drift.tar')
    _build_archive(archive_path, [
        dict(name='compliance.txt', data=b'policy text\n', mode=0o640),
        dict(name='compliance-link.txt', link='compliance.txt', mode=0o660),
    ])

    report = audit_archive(archive_path, GOOD_POLICY)
    assert not report.approved
    finding = report.findings_for('compliance-link.txt')[0]
    assert finding.code is FindingCode.HARDLINK_MODE_MISMATCH
    assert finding.object_path == 'compliance.txt'
    obj = report.objects['compliance.txt']
    assert obj.member_paths == ['compliance.txt', 'compliance-link.txt']
    codes = {f.code for f in obj.findings}
    assert FindingCode.HARDLINK_MODE_MISMATCH in codes


def test_hardlink_identity_drift_is_reported_on_the_shared_object(tmpdir):
    archive_path = os.path.join(tmpdir, 'idrift.tar')
    _build_archive(archive_path, [
        dict(name='compliance.txt', data=b'policy text\n', mode=0o640),
        dict(name='compliance-link.txt', link='compliance.txt', mode=0o640,
             uid=1002, uname='bob'),
    ])

    policy = _policy(
        uid_to_user={1001: 'rcv-alice', 1002: 'rcv-bob'},
        uname_to_user={'alice': 'rcv-alice', 'bob': 'rcv-bob'},
        gid_to_group={2001: 'rcv-archive'},
        gname_to_group={'archivegrp': 'rcv-archive'},
    )
    report = audit_archive(archive_path, policy)
    assert not report.approved
    finding = report.findings_for('compliance-link.txt')[0]
    assert finding.code is FindingCode.HARDLINK_IDENTITY_MISMATCH
    assert finding.object_path == 'compliance.txt'
    obj = report.objects['compliance.txt']
    assert obj.member_paths == ['compliance.txt', 'compliance-link.txt']
    codes = {f.code for f in obj.findings}
    assert FindingCode.HARDLINK_IDENTITY_MISMATCH in codes


def test_dangling_hardlink_is_reported(tmpdir):
    archive_path = os.path.join(tmpdir, 'dangling.tar')
    _build_archive(archive_path, [
        dict(name='orphan-link.txt', link='missing.txt', mode=0o640),
    ])

    report = audit_archive(archive_path, GOOD_POLICY)
    codes = {f.code for f in report.findings_for('orphan-link.txt')}
    assert FindingCode.DANGLING_HARDLINK in codes
    obj = report.objects['missing.txt']
    assert obj.member_paths == ['orphan-link.txt']
    assert {f.code for f in obj.findings} == {FindingCode.DANGLING_HARDLINK}


def _local_tree_with_hardlink(base_dir):
    """A real on-disk file plus a hard link to the same inode."""
    source = os.path.join(base_dir, 'compliance.txt')
    link = os.path.join(base_dir, 'compliance-link.txt')
    with open(source, 'wb') as handle:
        handle.write(b'compliance policy text\n')
    os.chmod(source, 0o640)
    os.link(source, link)
    return source, link


def test_full_handoff_workflow(tmpdir):
    # Stage 1: a local compliant file and its hard link (same inode) are read
    # from disk. Fictional ids/names are then assigned regardless of the host
    # account, so no real user database is consulted.
    tree_dir = os.path.join(tmpdir, 'tree')
    os.mkdir(tree_dir)
    source, link = _local_tree_with_hardlink(tree_dir)

    source_archive = os.path.join(tmpdir, 'handover.tar')
    with tarfile.open(source_archive, 'w') as tar:
        for disk_path, arcname in (
            (source, 'compliance.txt'),
            (link, 'compliance-link.txt'),
        ):
            member = tar.gettarinfo(disk_path, arcname=arcname)
            member.uid = 1001
            member.uname = 'alice'
            member.gid = 2001
            member.gname = 'archivegrp'
            member.mode = 0o640
            with open(disk_path, 'rb') as handle:
                tar.addfile(member, handle if member.isreg() else None)

        # A later member whose gid number and gname point at different
        # receiving groups once the number alone gets mapped: gid 2002 belongs
        # to the records group, while the carried name 'archivegrp' belongs to
        # the archive group.
        _add_member(
            tar, 'records.txt', data=b'records\n', mode=0o640,
            uid=1001, uname='alice', gid=2002, gname='recordsgrp',
        )

    # Sanity check: the on-disk hard link was preserved as a tar hard link.
    staged_entries = _reader_entries(source_archive)
    assert staged_entries[1].islnk
    assert staged_entries[1].linkpath == 'compliance.txt'

    # The mapping as initially approved: gid 2002 is unknown, so this fails.
    initial_policy = _policy(
        uid_to_user={1001: 'rcv-alice'},
        uname_to_user={'alice': 'rcv-alice'},
        gid_to_group={2001: 'rcv-archive'},
        gname_to_group={'archivegrp': 'rcv-archive'},
    )
    report = audit_archive(source_archive, initial_policy)
    assert not report.approved
    codes = {f.code for f in report.findings_for('records.txt')}
    assert codes == {FindingCode.TARGET_NOT_APPROVED}

    # First real generation attempt: only internal audit evidence, no released
    # artifact may appear.
    destination = os.path.join(tmpdir, 'released.tar')
    with pytest.raises(HandoffRejected) as exc_info:
        transfer_archive(source_archive, destination, initial_policy)
    assert not exc_info.value.report.approved
    assert not os.path.exists(destination)

    # Correct the mapping so both identity sources converge on the records
    # group, then re-open the process for real generation. The approved mode
    # range is tightened so a later over-permissive member can still fail.
    corrected_policy = _policy(
        uid_to_user={1001: 'rcv-alice'},
        uname_to_user={'alice': 'rcv-alice'},
        gid_to_group={2001: 'rcv-archive', 2002: 'rcv-records'},
        gname_to_group={'archivegrp': 'rcv-archive',
                        'recordsgrp': 'rcv-records'},
        allowed_mode_mask=0o770,
    )
    passing = transfer_archive(source_archive, destination, corrected_policy)
    assert passing.approved
    assert os.path.exists(destination)

    # Re-open the actually generated archive and check identity, mode and link
    # attribution on every member. Content is read while iterating because an
    # entry can no longer stream its blocks once the reader moves past it.
    entries = {}
    contents = {}
    with libarchive.file_reader(destination) as archive:
        for entry in archive:
            entries[entry.pathname] = entry
            if not entry.islnk:
                contents[entry.pathname] = b''.join(entry.get_blocks())
    assert set(entries) == {
        'compliance.txt', 'compliance-link.txt', 'records.txt',
    }

    compliant = entries['compliance.txt']
    hardlink = entries['compliance-link.txt']
    records = entries['records.txt']

    assert not compliant.islnk
    assert hardlink.islnk and hardlink.linkpath == 'compliance.txt'
    for entry in (compliant, hardlink):
        assert entry.uid == 1001 and entry.uname == 'alice'
        assert entry.gid == 2001 and entry.gname == 'archivegrp'
        assert entry.perm == 0o640
    assert records.gid == 2002 and records.gname == 'recordsgrp'
    assert records.perm == 0o640
    assert contents['compliance.txt'] == b'compliance policy text\n'

    reopened = audit_archive(destination, corrected_policy)
    assert reopened.approved
    obj = reopened.objects['compliance.txt']
    assert obj.member_paths == ['compliance.txt', 'compliance-link.txt']

    # Run the check once more with a member exceeding the approved mode range:
    # the corrected identity mapping no longer saves it.
    wide_archive = os.path.join(tmpdir, 'wide.tar')
    _build_archive(wide_archive, [dict(name='wide.txt', mode=0o777)])
    wide_report = audit_archive(wide_archive, corrected_policy)
    assert not wide_report.approved
    assert wide_report.findings_for('wide.txt')[0].code \
        is FindingCode.MODE_OUT_OF_RANGE
    wide_destination = os.path.join(tmpdir, 'wide-released.tar')
    with pytest.raises(HandoffRejected):
        transfer_archive(wide_archive, wide_destination, corrected_policy)
    assert not os.path.exists(wide_destination)
