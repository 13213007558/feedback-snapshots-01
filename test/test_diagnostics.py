"""Read-channel diagnostics tests.

These use repository archives plus a small recorded external-tool stand-in,
so the channel that was actually attempted can be checked without relying on
a real unrar/unar binary.
"""

import io
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import rarfile
from rarfile import backend, config, diagnostics


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _write_fake_tool(tmp_path: Path, name: str, body: str) -> str:
    """Create an executable script that reports itself like a tool."""
    path = tmp_path / name
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return str(path)


def _fake_unrar(tmp_path: Path, log: Path) -> str:
    """unrar stand-in that records argv and emits predictable data."""
    body = """#!{python}
import os, sys
with open({log!r}, "a", encoding="utf8") as fh:
    fh.write(repr(sys.argv[1:]) + "\\n")
# check invocation: unrar -inul -?
if "-?" in sys.argv:
    sys.exit(0)
# extraction: emit fixed payload so success path is deterministic
sys.stdout.buffer.write(b"R" * 2048)
sys.stdout.buffer.flush()
sys.exit(0)
""".format(python=sys.executable, log=str(log))
    return _write_fake_tool(tmp_path, "unrar-fake", body)


@pytest.fixture
def fake_unrar(tmp_path, monkeypatch):
    log = tmp_path / "unrar-argv.log"
    tool = _fake_unrar(tmp_path, log)
    monkeypatch.setattr(config, "UNRAR_TOOL", tool)
    monkeypatch.setattr(config, "UNAR_TOOL", str(tmp_path / "missing-unar"))
    monkeypatch.setattr(config, "SEVENZIP_TOOL", str(tmp_path / "missing-7z"))
    monkeypatch.setattr(config, "SEVENZIP2_TOOL", str(tmp_path / "missing-7zz"))
    monkeypatch.setattr(config, "BSDTAR_TOOL", str(tmp_path / "missing-bsdtar"))
    monkeypatch.setattr(config, "TAR_TOOL", str(tmp_path / "missing-bsdtar"))
    monkeypatch.setattr(config, "FORCE_TOOL", False)
    backend.tool_setup(force=True)
    yield log
    backend.tool_setup(force=True)


def _drop_crc(rf: rarfile.RarFile, name: str) -> None:
    """The fake tool returns fixed bytes, so ignore the real entry hash."""
    rf.getinfo(name)._md_expect = None


@pytest.fixture(autouse=True)
def _reset_backend():
    backend.tool_setup(force=True)
    yield
    backend.tool_setup(force=True)


# ---------------------------------------------------------------------------
# directory vs member body
# ---------------------------------------------------------------------------

def test_directory_failure_is_not_member_body():
    trace = rarfile.ReadTrace()
    with rarfile.RarFile("test/files/rar5-subdirs.rar", trace=trace) as rf:
        with pytest.raises(io.UnsupportedOperation):
            rf.open("sub/dir1/")
    failed = trace.failures[-1]
    assert failed.stage == "open"
    assert failed.entry_kind == "dir"
    assert failed.failure_scope == "directory"
    assert "sub/dir1" not in repr(trace.summary())


def test_missing_member_is_archive_scope():
    trace = rarfile.ReadTrace()
    with rarfile.RarFile("test/files/rar5-crc.rar", trace=trace) as rf:
        with pytest.raises(rarfile.NoRarEntry):
            rf.open("absent.txt")
    failed = trace.failures[-1]
    assert failed.failure_scope == "archive"


def test_password_required_is_member_scope_without_secret():
    trace = rarfile.ReadTrace()
    with rarfile.RarFile("test/files/rar3-comment-psw.rar", trace=trace) as rf:
        with pytest.raises(rarfile.PasswordRequired):
            rf.open("file1.txt")
    failed = trace.failures[-1]
    assert failed.failure_scope == "member"
    assert failed.password_used is False
    # no secret material of any kind is retained
    assert "file1" not in repr(trace.summary())


def test_direct_channel_success_records_direct_read():
    trace = rarfile.ReadTrace()
    with rarfile.RarFile("test/files/rar3-old.rar", trace=trace) as rf:
        data = rf.read("vols/smallfile.txt")
    assert len(data) == 2050
    stages = [(a.stage, a.channel) for a in trace]
    assert ("parse", "listing") in stages
    assert ("open", "direct") in stages
    assert ("read", "direct") in stages
    assert trace.failures == []


def test_public_error_is_unchanged_for_directory():
    with rarfile.RarFile("test/files/rar5-subdirs.rar") as rf:
        with pytest.raises(io.UnsupportedOperation):
            rf.open("sub/dir1/")


# ---------------------------------------------------------------------------
# subprocess argv and redaction
# ---------------------------------------------------------------------------

def test_subprocess_argv_has_password_but_trace_does_not(fake_unrar):
    trace = rarfile.ReadTrace()
    with rarfile.RarFile("test/files/rar5-psw.rar", trace=trace,
                         crc_check=False) as rf:
        _drop_crc(rf, "stest1.txt")
        data = rf.read("stest1.txt", "top-secret-123")
    assert data == b"R" * 2048

    argv = fake_unrar.read_text()
    assert "top-secret-123" in argv
    # the trace summary must never contain the password
    assert "top-secret-123" not in repr(trace.summary())
    reads = [a for a in trace if a.stage == "read" and a.channel == "subprocess"]
    assert reads and all(a.password_used for a in reads)
    assert any(a.password_used for a in trace if a.stage == "open")


def test_subprocess_without_password_uses_no_password_switch(fake_unrar):
    trace = rarfile.ReadTrace()
    with rarfile.RarFile("test/files/seektest.rar", trace=trace,
                         crc_check=False) as rf:
        _drop_crc(rf, "stest1.txt")
        rf.read("stest1.txt")  # compressed member goes through the fake tool
    argv_lines = fake_unrar.read_text().splitlines()
    assert any("-p-" in line for line in argv_lines)
    assert all(a.password_used is False for a in trace)


def test_missing_tool_classified_on_open(fake_unrar, tmp_path, monkeypatch):
    trace = rarfile.ReadTrace()
    with rarfile.RarFile("test/files/seektest.rar", trace=trace) as rf:
        monkeypatch.setattr(
            "rarfile.format.tool_setup",
            lambda *a, **k: (_ for _ in ()).throw(
                rarfile.RarCannotExec("Cannot find working tool")),
        )
        with pytest.raises(rarfile.RarCannotExec):
            rf.read("stest1.txt")
    failed = trace.failures[-1]
    assert failed.stage == "open"
    assert failed.channel == "subprocess"
    assert failed.failure_scope == "member"


# ---------------------------------------------------------------------------
# per-member password isolation
# ---------------------------------------------------------------------------

def test_local_password_does_not_change_other_reader(fake_unrar):
    trace = rarfile.ReadTrace()
    with rarfile.RarFile("test/files/rar5-psw.rar", trace=trace,
                         crc_check=False) as rf:
        _drop_crc(rf, "stest1.txt")
        f1 = rf.open("stest1.txt", "r", "one-password")
        f2 = rf.open("stest1.txt", "r", "other-password")
        try:
            a = f1.read()
            b = f2.read()
        finally:
            f1.close()
            f2.close()
    assert a == b == b"R" * 2048
    argv = fake_unrar.read_text()
    assert "one-password" in argv
    assert "other-password" in argv


def test_setpassword_invalidates_cached_key(monkeypatch):
    """Changing the password must not reuse a key derived earlier."""
    made = []

    def fake_s2k(pwd, salt, count=None):
        made.append(pwd)
        return b"k" * 32 if count is None else b"k" * 32

    monkeypatch.setattr("rarfile.format.rar5_s2k", fake_s2k)
    parser = rarfile.format.RAR5Parser(
        "x", "first", True, None, False, None, 0, False)
    parser._password = "first"
    parser._password_gen = 0
    parser._last_aes256_key = None
    assert parser._gen_key(0, b"s" * 16) == b"k" * 32
    parser.setpassword("second")
    parser._gen_key(0, b"s" * 16)
    assert made == [b"first", b"second"]


def test_trace_has_no_filenames_or_payloads(fake_unrar):
    trace = rarfile.ReadTrace()
    with rarfile.RarFile("test/files/rar5-psw.rar", trace=trace) as rf:
        rf.read("stest1.txt", "hidden-password")
    text = repr(trace.summary())
    for secret in ("stest1.txt", "hidden-password"):
        assert secret not in text


# ---------------------------------------------------------------------------
# success path keeps the old interface
# ---------------------------------------------------------------------------

def test_trace_is_opt_in_and_old_interface_unchanged():
    with rarfile.RarFile("test/files/rar5-crc.rar") as rf:
        assert rf.read_trace is None
        assert rf.last_read_error is None
        assert rf.read("stest2.txt") == rf.read("stest2.txt")


def test_enable_read_trace_after_open():
    with rarfile.RarFile("test/files/rar5-crc.rar") as rf:
        trace = rf.enable_read_trace()
        rf.read("stest2.txt")  # covered below
    assert trace.channels
    assert rf.read_trace is trace
