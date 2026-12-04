import getpass
import itertools
import sys
from unittest import mock

import pytest

from keyring import cli, credentials
from keyring.backends import chainer
from keyring.diagnostics import Outcome

from . import test_diagnostics as diag

flatten = itertools.chain.from_iterable


class PasswordEmitter:
    """
    Replacement for getpass() to emit passwords:

    >>> pe = PasswordEmitter('foo', 'bar')
    >>> pe()
    'foo'
    >>> pe()
    'bar'
    >>> pe()
    'foo'
    """

    def __init__(self, *passwords):
        self.passwords = flatten(itertools.repeat(passwords))

    def __call__(self, unused_prompt=None):
        return next(self.passwords)


@pytest.fixture
def mocked_set():
    with mock.patch('keyring.cli.set_password') as set_password:
        yield set_password


@pytest.fixture
def mocked_get_credential():
    with mock.patch('keyring.cli.get_credential') as get_credential:
        yield get_credential


def test_set_interactive(monkeypatch, mocked_set):
    tool = cli.CommandLineTool()
    tool.service = 'svc'
    tool.username = 'usr'
    monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
    monkeypatch.setattr(getpass, 'getpass', PasswordEmitter('foo123'))
    tool.do_set()
    mocked_set.assert_called_once_with('svc', 'usr', 'foo123')


def test_set_pipe(monkeypatch, mocked_set):
    tool = cli.CommandLineTool()
    tool.service = 'svc'
    tool.username = 'usr'
    monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
    monkeypatch.setattr(sys.stdin, 'read', lambda: 'foo123')
    tool.do_set()
    mocked_set.assert_called_once_with('svc', 'usr', 'foo123')


def test_set_pipe_newline(monkeypatch, mocked_set):
    tool = cli.CommandLineTool()
    tool.service = 'svc'
    tool.username = 'usr'
    monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
    monkeypatch.setattr(sys.stdin, 'read', lambda: 'foo123\n')
    tool.do_set()
    mocked_set.assert_called_once_with('svc', 'usr', 'foo123')


@pytest.mark.parametrize('format', ['json', 'plain'])
def test_get_anonymous(monkeypatch, mocked_get_credential, format, capsys):
    mocked_get_credential.return_value = credentials.AnonymousCredential('s3cret')
    tool = cli.CommandLineTool()
    tool.service = 'svc'
    tool.username = None
    tool.get_mode = 'creds'
    tool.output_format = format
    tool.do_get()
    assert 's3cret' in capsys.readouterr().out


@pytest.mark.parametrize('format', ['json', 'plain'])
def test_get(monkeypatch, mocked_get_credential, format, capsys):
    mocked_get_credential.return_value = credentials.SimpleCredential('alice', 's3cret')
    tool = cli.CommandLineTool()
    tool.service = 'svc'
    tool.username = 'alice'
    tool.get_mode = 'creds'
    tool.output_format = format
    tool.do_get()
    assert 's3cret' in capsys.readouterr().out


def test_diagnose_lookup_is_redacted(monkeypatch, capsys):
    instances = [diag.EmptyBackend(), diag.PopulatedBackend()]
    monkeypatch.setattr('keyring.backend.get_all_keyring', lambda: instances)
    monkeypatch.setattr('keyring.core.get_keyring', lambda: chainer.ChainerBackend())

    tool = cli.CommandLineTool()
    tool.service = diag.SERVICE
    tool.username = diag.USERNAME
    tool.keyring_backend = None
    tool.diagnose()

    captured = capsys.readouterr()
    out = captured.out
    assert 'credential lookup:' in out
    assert Outcome.missing.value in out
    assert Outcome.found.value in out

    # each backend is read exactly once and no credential is stringified
    assert [kr.calls for kr in instances] == [1, 1]
    assert all(kr.events == [] for kr in instances)

    # the emitted bytes carry backend names and outcomes, never the secret
    emitted = out.encode('utf-8')
    assert b'PopulatedBackend' in emitted
    assert diag.FICTIONAL_SECRET.encode('utf-8') not in emitted


def test_diagnose_lookup_hides_backend_exception(monkeypatch, capsys):
    instances = [diag.EmptyBackend(), diag.FailingBackend()]
    monkeypatch.setattr('keyring.backend.get_all_keyring', lambda: instances)
    monkeypatch.setattr('keyring.core.get_keyring', lambda: chainer.ChainerBackend())

    tool = cli.CommandLineTool()
    tool.service = diag.SERVICE
    tool.username = diag.USERNAME
    tool.keyring_backend = None
    tool.diagnose()

    captured = capsys.readouterr()
    out = captured.out
    assert Outcome.failed.value in out

    # the failing backend is still only consulted once
    assert [kr.calls for kr in instances] == [1, 1]

    # neither the exception type/message nor any secret reaches the bytes
    emitted = out.encode('utf-8')
    assert b'boom' not in emitted
    assert b'RuntimeError' not in emitted
    assert diag.FICTIONAL_SECRET.encode('utf-8') not in emitted
