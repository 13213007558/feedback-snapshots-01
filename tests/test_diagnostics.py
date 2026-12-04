"""
Tests for the public credential-lookup diagnostics.

The backends here hold only fictional data.  They also count every call and
use a credential whose string conversions are observable, so the tests can
prove that diagnostics neither re-read a backend nor stringify a credential.
"""

from __future__ import annotations

import pytest

from keyring import backend, credentials, diagnose
from keyring.backends import chainer
from keyring.compat import properties
from keyring.diagnostics import LookupReport, Outcome

FICTIONAL_SECRET = 'fictional-secret-do-not-real'
SERVICE = 'service'
USERNAME = 'alice'


class StringAwareCredential(credentials.SimpleCredential):
    """A credential that records any string conversion as a side effect."""

    def __init__(self, username, password, events):
        super().__init__(username, password)
        self._events = events

    def __str__(self):
        self._events.append('str')
        return super().__str__()

    def __repr__(self):
        self._events.append('repr')
        return super().__repr__()


class LocalBackend(backend.KeyringBackend):
    """In-memory backend counting the calls made against it."""

    # These backends only exist for these tests, so keep them out of global
    # backend discovery (and therefore out of the real ChainerBackend). The
    # tests wire them in explicitly through a monkeypatched get_all_keyring.
    @properties.classproperty
    def viable(cls):
        return False

    def __init__(self, entries=None, fail_with=None):
        super().__init__()
        self.calls = 0
        self.events: list[str] = []
        self.entries = dict(entries or {})
        self.fail_with = fail_with
        self.last_credential = None

    def get_password(self, service, username):
        self.calls += 1
        if self.fail_with is not None:
            raise self.fail_with('boom (fictional)')
        return self.entries.get((service, username))

    def set_password(self, service, username, password):
        self.entries[(service, username)] = password

    def get_credential(self, service, username):
        password = self.get_password(service, username)
        if password is None:
            return None
        self.last_credential = StringAwareCredential(
            username or 'stored-user', password, self.events
        )
        return self.last_credential


class EmptyBackend(LocalBackend):
    @properties.classproperty
    def priority(cls):
        return 2


class PopulatedBackend(LocalBackend):
    def __init__(self):
        super().__init__(entries={(SERVICE, USERNAME): FICTIONAL_SECRET})

    @properties.classproperty
    def priority(cls):
        return 1


class FailingBackend(LocalBackend):
    def __init__(self):
        super().__init__(fail_with=RuntimeError)

    @properties.classproperty
    def priority(cls):
        return 2


@pytest.fixture
def chain(monkeypatch):
    def factory(*classes):
        instances = [cls() for cls in classes]
        monkeypatch.setattr(backend, 'get_all_keyring', lambda: instances)
        return instances

    return factory


def fully_qualified(kr):
    cls = type(kr)
    return f'{cls.__module__}.{cls.__name__}'


def test_successful_fallback_traces_each_backend_once(chain):
    first, second = chain(EmptyBackend, PopulatedBackend)
    ring = chainer.ChainerBackend()

    with diagnose() as report:
        credential = ring.get_credential(SERVICE, USERNAME)

    assert isinstance(report, LookupReport)
    # the business object is the exact credential the winning backend made
    assert credential is second.last_credential
    assert credential.password == FICTIONAL_SECRET
    assert [step.backend for step in report.steps] == [
        fully_qualified(first),
        fully_qualified(second),
    ]
    assert [step.outcome for step in report.steps] == [
        Outcome.missing,
        Outcome.found,
    ]
    assert report.result is Outcome.found

    # exactly one call into each backend; no diagnostic re-read
    assert first.calls == 1
    assert second.calls == 1

    # the report never stringifies the returned credential
    assert second.events == []
    rendered = str(report)
    assert FICTIONAL_SECRET not in rendered
    assert FICTIONAL_SECRET.encode('utf-8') not in rendered.encode('utf-8')
    assert all(step.backend in rendered for step in report.steps)


def test_failing_backend_propagates_original_exception(chain):
    first, second = chain(EmptyBackend, FailingBackend)
    ring = chainer.ChainerBackend()
    original = RuntimeError('boom (fictional)')

    with diagnose() as report:
        with pytest.raises(RuntimeError) as exc_info:
            ring.get_credential(SERVICE, USERNAME)

    assert exc_info.value.args == original.args
    assert [step.outcome for step in report.steps] == [
        Outcome.missing,
        Outcome.failed,
    ]
    assert report.result is Outcome.failed
    assert first.calls == 1
    assert second.calls == 1

    # the exception object and its message never reach the rendered report
    rendered = str(report)
    assert 'boom' not in rendered
    assert 'RuntimeError' not in rendered
    assert FICTIONAL_SECRET not in rendered


def test_report_does_not_call_backends_or_stringify(chain):
    first, second = chain(EmptyBackend, PopulatedBackend)
    ring = chainer.ChainerBackend()

    with diagnose() as report:
        ring.get_credential(SERVICE, USERNAME)

    calls_before = (first.calls, second.calls)
    # rendering and inspecting the report trigger no further work
    str(report)
    repr(report)
    report.steps
    report.result
    assert (first.calls, second.calls) == calls_before
    assert second.events == []


def test_lookup_without_diagnose_records_nothing(chain):
    first, second = chain(EmptyBackend, PopulatedBackend)
    ring = chainer.ChainerBackend()
    credential = ring.get_credential(SERVICE, USERNAME)
    assert credential.password == FICTIONAL_SECRET
    assert first.calls == 1
    assert second.calls == 1


def test_get_password_failure_also_propagates(chain):
    first, second = chain(EmptyBackend, FailingBackend)
    ring = chainer.ChainerBackend()
    with diagnose() as report:
        with pytest.raises(RuntimeError):
            ring.get_password(SERVICE, USERNAME)
    assert [step.outcome for step in report.steps] == [
        Outcome.missing,
        Outcome.failed,
    ]


def test_report_is_reset_after_context(chain):
    chain(EmptyBackend, PopulatedBackend)
    ring = chainer.ChainerBackend()
    with diagnose() as report:
        ring.get_credential(SERVICE, USERNAME)
    assert len(report.steps) == 2

    # a later lookup outside the block is not recorded anywhere
    ring.get_credential(SERVICE, USERNAME)
    assert len(report.steps) == 2
