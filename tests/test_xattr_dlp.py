"""Acceptance tests for registered-xattr DLP archiving (question 57165).

The scenario is the one from the task brief:

* two sources, each a small member carrying one public (registered) and one
  internal (unregistered) extended attribute -- an input package entry that
  is copied and a new member built from an internal file on disk;
* one output route (pax) that can preserve xattrs and one local configuration
  (ustar) that cannot represent them;
* the reopened package is reconciled against the permit list and the
  originals, and policy refusal vs. format-induced loss produce distinct
  outcomes.
"""

import json
import os

import pytest

from libarchive import memory_reader
from libarchive.dlp import (
    CANONICAL_DISK_MEMBER,
    CANONICAL_INTERNAL_ATTR,
    CANONICAL_INTERNAL_VALUE,
    CANONICAL_PACKAGE_MEMBER,
    CANONICAL_PUBLIC_ATTR,
    CANONICAL_PUBLIC_VALUE,
    DISP_ALLOWED_DELIVERED,
    DISP_ALLOWED_FORMAT_LOSS,
    DISP_FORBIDDEN_FILTERED,
    EXIT_FORMAT_LOSS,
    EXIT_LEAK,
    EXIT_OK,
    EXIT_REJECTED,
    STATUS_COMPLIANT,
    STATUS_FORMAT_LOSS,
    STATUS_LEAK,
    STATUS_REJECTED,
    ExternalExportRejected,
    XattrAllowlist,
    build_canonical_workdir,
    export_external_archive,
    fs_set_xattr,
    fs_xattrs,
    main as dlp_main,
    probe_format_xattr_capability,
    read_delivered_members,
    run_demo,
)
from libarchive.write import custom_writer


def _sink(chunks):
    def write_func(data):
        chunks.append(bytes(data))
        return len(data)
    return write_func


@pytest.fixture
def xattr_supported(tmp_path):
    """Skip when the local filesystem cannot store user xattrs."""
    probe_file = tmp_path / 'xattr-probe'
    probe_file.write_bytes(b'x')
    try:
        fs_set_xattr(probe_file, 'dlp.test', b'ok')
        assert fs_xattrs(probe_file)['dlp.test'] == b'ok'
    except OSError as exc:  # pragma: no cover - platform dependent
        pytest.skip(f'filesystem does not support xattrs: {exc}')
    return True


def test_entry_xattr_api_roundtrip_through_pax():
    chunks = []
    with custom_writer(_sink(chunks), 'pax') as writer:
        writer.add_file_from_memory(
            'x.txt', 4, b'data',
            xattrs={'dlp.public': b'PUB', 'dlp.internal': b'INT'})
    with memory_reader(b''.join(chunks)) as archive:
        entries = list(archive)
    assert len(entries) == 1
    assert entries[0].xattrs == {
        'dlp.public': b'PUB', 'dlp.internal': b'INT'}


def test_entry_xattr_api_empty_for_ustar():
    chunks = []
    with custom_writer(_sink(chunks), 'ustar') as writer:
        writer.add_file_from_memory(
            'x.txt', 4, b'data', xattrs={'dlp.public': b'PUB'})
    with memory_reader(b''.join(chunks)) as archive:
        entry = next(iter(archive))
    assert entry.xattrs == {}


def test_capability_probe_distinguishes_pax_and_ustar():
    pax = probe_format_xattr_capability('pax')
    ustar = probe_format_xattr_capability('ustar')
    assert pax.xattr_supported is True
    assert pax.probe_roundtrip is True
    assert ustar.xattr_supported is False
    assert ustar.probe_roundtrip is False


def test_allowlist_loads_json_and_matches(tmp_path):
    path = tmp_path / 'allow.json'
    path.write_text(json.dumps({
        'attributes': [
            {'name': 'dlp.public', 'classification': 'public'},
        ]}), encoding='utf-8')
    allowlist = XattrAllowlist.from_file(path)
    assert allowlist.allows('dlp.public')
    assert not allowlist.allows('dlp.internal')
    assert XattrAllowlist(['a', 'b']).names() == frozenset({'a', 'b'})


def test_fs_xattr_helpers_roundtrip(xattr_supported, tmp_path):
    path = tmp_path / 'disk.txt'
    path.write_bytes(b'body')
    fs_set_xattr(path, CANONICAL_PUBLIC_ATTR, CANONICAL_PUBLIC_VALUE)
    fs_set_xattr(path, CANONICAL_INTERNAL_ATTR, CANONICAL_INTERNAL_VALUE)
    xattrs = fs_xattrs(path)
    assert xattrs[CANONICAL_PUBLIC_ATTR] == CANONICAL_PUBLIC_VALUE
    assert xattrs[CANONICAL_INTERNAL_ATTR] == CANONICAL_INTERNAL_VALUE


def test_canonical_demo_all_acceptance_checks_pass(tmp_path):
    summary = run_demo(tmp_path)
    assert summary['all_ok'] is True
    for name, ok in summary['checks'].items():
        assert ok is True, name
    runs = summary['runs']
    assert runs['pax_capable_output']['status'] == STATUS_COMPLIANT
    assert (runs['ustar_local_config_output']['status']
            == STATUS_FORMAT_LOSS)
    assert runs['policy_rejection']['status'] == STATUS_REJECTED
    assert runs['naive_unfiltered_contrast']['status'] == STATUS_LEAK
    assert (tmp_path / 'demo-report.json').exists()


def test_guarded_pax_export_delivers_only_registered_attrs(
        xattr_supported, tmp_path):
    root = build_canonical_workdir(tmp_path / 'scene')
    allowlist = XattrAllowlist.from_file(root / 'xattr-allowlist.json')
    output = tmp_path / 'external-pax.tar'

    report = export_external_archive(
        output, allowlist, format='pax', mode='strip',
        input_package=root / 'sources' / 'input-package.pax.tar',
        internal_files=[{
            'path': root / 'sources' / 'internal-note.txt',
            'arcname': CANONICAL_DISK_MEMBER,
        }],
    )

    assert report.status == STATUS_COMPLIANT
    assert output.exists()
    xattrs_by_member, hashes, reader_format = read_delivered_members(output)
    assert reader_format and 'pax' in reader_format.lower()
    # Both entry points ship exactly the one registered public attribute.
    assert xattrs_by_member[CANONICAL_PACKAGE_MEMBER] == {
        CANONICAL_PUBLIC_ATTR: CANONICAL_PUBLIC_VALUE}
    assert xattrs_by_member[CANONICAL_DISK_MEMBER] == {
        CANONICAL_PUBLIC_ATTR: CANONICAL_PUBLIC_VALUE}
    dispositions = {
        (f.member, f.attribute): f.disposition for f in report.findings}
    assert dispositions[
        (CANONICAL_PACKAGE_MEMBER, CANONICAL_PUBLIC_ATTR)
    ] == DISP_ALLOWED_DELIVERED
    assert dispositions[
        (CANONICAL_DISK_MEMBER, CANONICAL_PUBLIC_ATTR)
    ] == DISP_ALLOWED_DELIVERED
    assert dispositions[
        (CANONICAL_PACKAGE_MEMBER, CANONICAL_INTERNAL_ATTR)
    ] == DISP_FORBIDDEN_FILTERED
    assert dispositions[
        (CANONICAL_DISK_MEMBER, CANONICAL_INTERNAL_ATTR)
    ] == DISP_FORBIDDEN_FILTERED

    # The originals still expose the complete attribute set.
    from libarchive.dlp import scan_package
    original_package = scan_package(
        root / 'sources' / 'input-package.pax.tar')[0]
    assert original_package.xattrs[CANONICAL_PUBLIC_ATTR] == \
        CANONICAL_PUBLIC_VALUE
    assert original_package.xattrs[CANONICAL_INTERNAL_ATTR] == \
        CANONICAL_INTERNAL_VALUE
    original_disk = fs_xattrs(root / 'sources' / 'internal-note.txt')
    assert original_disk[CANONICAL_PUBLIC_ATTR] == CANONICAL_PUBLIC_VALUE
    assert original_disk[CANONICAL_INTERNAL_ATTR] == \
        CANONICAL_INTERNAL_VALUE


def test_reject_mode_refuses_before_writing(xattr_supported, tmp_path):
    root = build_canonical_workdir(tmp_path / 'scene')
    allowlist = XattrAllowlist.from_file(root / 'xattr-allowlist.json')
    output = tmp_path / 'rejected.tar'

    with pytest.raises(ExternalExportRejected) as exc_info:
        export_external_archive(
            output, allowlist, format='pax', mode='reject',
            input_package=root / 'sources' / 'input-package.pax.tar',
            internal_files=[{
                'path': root / 'sources' / 'internal-note.txt',
                'arcname': CANONICAL_DISK_MEMBER,
            }],
        )

    report = exc_info.value.report
    assert report.status == STATUS_REJECTED
    assert not output.exists()
    offending = {f.attribute for f in report.findings}
    assert CANONICAL_INTERNAL_ATTR in offending
    assert report.rejection['action'] == 'export_refused_before_write'


def test_ustar_local_config_shows_format_loss_distinct_from_rejection(
        xattr_supported, tmp_path):
    root = build_canonical_workdir(tmp_path / 'scene')
    allowlist = XattrAllowlist.from_file(root / 'xattr-allowlist.json')
    output = tmp_path / 'external-ustar.tar'

    report = export_external_archive(
        output, allowlist, format='ustar', mode='strip',
        input_package=root / 'sources' / 'input-package.pax.tar',
        internal_files=[{
            'path': root / 'sources' / 'internal-note.txt',
            'arcname': CANONICAL_DISK_MEMBER,
        }],
    )

    assert output.exists()
    assert report.status == STATUS_FORMAT_LOSS
    assert report.capability['xattr_supported'] is False
    loss_findings = [
        f for f in report.findings
        if f.disposition == DISP_ALLOWED_FORMAT_LOSS]
    lost_names = {(f.member, f.attribute) for f in loss_findings}
    assert (CANONICAL_PACKAGE_MEMBER, CANONICAL_PUBLIC_ATTR) in lost_names
    assert (CANONICAL_DISK_MEMBER, CANONICAL_PUBLIC_ATTR) in lost_names
    xattrs_by_member, _, _ = read_delivered_members(output)
    assert xattrs_by_member[CANONICAL_PACKAGE_MEMBER] == {}
    assert xattrs_by_member[CANONICAL_DISK_MEMBER] == {}


def test_add_files_xattr_filter_hook_on_disk_entry(xattr_supported, tmp_path):
    allowlist = XattrAllowlist([CANONICAL_PUBLIC_ATTR])
    disk_file = tmp_path / 'plain.txt'
    disk_file.write_bytes(b'disk content')
    fs_set_xattr(disk_file, CANONICAL_PUBLIC_ATTR, CANONICAL_PUBLIC_VALUE)
    fs_set_xattr(disk_file, CANONICAL_INTERNAL_ATTR, CANONICAL_INTERNAL_VALUE)
    output = tmp_path / 'filtered-disk.tar'

    from libarchive import file_writer
    with file_writer(os.fspath(output), 'pax') as writer:
        writer.add_files(
            os.fspath(disk_file),
            pathname='filtered/plain.txt',
            xattr_filter=allowlist.allows,
        )

    xattrs_by_member, _, _ = read_delivered_members(output)
    assert xattrs_by_member['filtered/plain.txt'] == {
        CANONICAL_PUBLIC_ATTR: CANONICAL_PUBLIC_VALUE}


def test_cli_demo_and_verify_exit_codes(xattr_supported, tmp_path, capsys):
    workdir = tmp_path / 'demo'
    assert dlp_main(['demo', '--workdir', str(workdir)]) == EXIT_OK
    allowlist = workdir / 'xattr-allowlist.json'
    original_package = workdir / 'sources' / 'input-package.pax.tar'
    original_file = workdir / 'sources' / 'internal-note.txt'

    pax_package = workdir / 'deliver' / 'external-pax.tar'
    assert dlp_main([
        'verify', str(pax_package),
        '--allowlist', str(allowlist),
        '--original-package', str(original_package),
        '--internal-file',
        f'{original_file}={CANONICAL_DISK_MEMBER}',
        '--format', 'pax',
    ]) == EXIT_OK

    ustar_package = workdir / 'deliver' / 'external-ustar.tar'
    assert dlp_main([
        'verify', str(ustar_package),
        '--allowlist', str(allowlist),
        '--original-package', str(original_package),
        '--internal-file',
        f'{original_file}={CANONICAL_DISK_MEMBER}',
    ]) == EXIT_FORMAT_LOSS

    naive_package = workdir / 'deliver' / 'naive-leak.tar'
    assert dlp_main([
        'verify', str(naive_package),
        '--allowlist', str(allowlist),
        '--original-package', str(original_package),
    ]) == EXIT_LEAK

    assert dlp_main([
        'export', str(workdir / 'export-reject.json'),
    ]) == EXIT_REJECTED
    capsys.readouterr()


def test_cli_capabilities_json(tmp_path, capsys):
    assert dlp_main(['capabilities', 'pax', 'ustar', '--json']) == EXIT_OK
    captured = capsys.readouterr()
    capabilities = json.loads(captured.out)
    by_format = {item['format']: item for item in capabilities}
    assert by_format['pax']['xattr_supported'] is True
    assert by_format['ustar']['xattr_supported'] is False
