import json
from os.path import abspath, dirname
from os.path import join as pjoin

import pytest
from testpath import modified_env
from testpath.tempdir import TemporaryDirectory

from pyproject_hooks import (
    BackendUnavailable,
    BuildBackendHookCaller,
    BuildFailureEvent,
    DiagnosticCode,
    HookMissing,
    REDACTION_PLACEHOLDER,
    Stage,
    UnsupportedOperation,
    contains_sensitive,
    default_subprocess_runner,
    quiet_subprocess_runner,
    scrub_sensitive,
)
from pyproject_hooks._reporting import FailureReporter

SAMPLES_DIR = pjoin(dirname(abspath(__file__)), "samples")
BUILDSYS_PKGS = pjoin(SAMPLES_DIR, "buildsys_pkgs")

FAKE_SECRET = "glpat-FAKE-SECRET-VALUE-9f3k2"
FAKE_LOCAL_URL = "http://127.0.0.1:8080/hooks"
FAKE_BACKEND = "failing_backend"
FAILING_PKG = pjoin(SAMPLES_DIR, "pkg_failing")
SAFE_EVENT_KEYS = {
    "hook_name",
    "stage",
    "diagnostic_code",
    "exit_code",
    "withheld",
}


def get_failing_hooks(**kwargs):
    return BuildBackendHookCaller(FAILING_PKG, FAKE_BACKEND, ["backend"], **kwargs)


def event_is_clean(event):
    serialized = json.dumps(event.to_dict())
    assert FAKE_SECRET not in serialized
    assert FAKE_LOCAL_URL not in serialized
    assert REDACTION_PLACEHOLDER not in serialized
    assert set(event.to_dict()) == SAFE_EVENT_KEYS
    assert isinstance(event, BuildFailureEvent)
    assert all(isinstance(item, str) for item in event.withheld)


class DeepRunnerError(RuntimeError):
    """A custom runner failure wrapping the original subprocess failure."""

    def __init__(self, message, returncode, stdout, stderr, cause):
        super().__init__(message)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.cause = cause


def secret_leaking_runner(cmd, cwd=None, extra_environ=None):
    import os
    import subprocess

    env = os.environ.copy()
    if extra_environ:
        env.update(extra_environ)
    try:
        subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=True,
        )
    except Exception as exc:
        raise DeepRunnerError(
            "runner wrapping token=" + FAKE_SECRET + " via " + FAKE_LOCAL_URL,
            returncode=getattr(exc, "returncode", 1),
            stdout=getattr(exc, "stdout", None),
            stderr=getattr(exc, "stderr", None),
            cause=exc,
        ) from exc


def build_wheel(hooks, settings=None):
    with TemporaryDirectory() as wheel_dir:
        return hooks.build_wheel(wheel_dir, settings or {})


def build_sdist(hooks, settings=None):
    with TemporaryDirectory() as sdist_dir:
        return hooks.build_sdist(sdist_dir, settings or {})


def test_hook_missing_keeps_exception_and_sanitises_event():
    reporter = FailureReporter()
    hooks = get_failing_hooks(failure_reporter=reporter)

    with TemporaryDirectory() as metadata_dir:
        with pytest.raises(HookMissing) as exc_info:
            hooks.prepare_metadata_for_build_wheel(
                metadata_dir, {}, _allow_fallback=False
            )

    assert exc_info.value.hook_name == "prepare_metadata_for_build_wheel"
    assert exc_info.value.__context__ is None

    assert len(reporter.public_events) == 1
    event = reporter.public_events[0]
    assert event.hook_name == "prepare_metadata_for_build_wheel"
    assert event.stage == Stage.BACKEND
    assert event.diagnostic_code == DiagnosticCode.HOOK_MISSING
    assert event.exit_code is None
    event_is_clean(event)

    assert len(reporter.local_records) == 1
    record = reporter.local_records[0]
    assert record.exception_type == "HookMissing"
    assert record.raw_exception is exc_info.value
    assert record.traceback


def test_structured_rejection_secret_stays_local():
    reporter = FailureReporter()
    hooks = get_failing_hooks(failure_reporter=reporter)

    with pytest.raises(UnsupportedOperation):
        build_sdist(hooks)

    event, record = reporter.public_events[0], reporter.local_records[0]
    assert event.hook_name == "build_sdist"
    assert event.stage == Stage.BACKEND
    assert event.diagnostic_code == DiagnosticCode.UNSUPPORTED_OPERATION
    event_is_clean(event)

    assert FAKE_SECRET in record.traceback
    assert "traceback" in record.withheld


def test_subprocess_failure_with_quiet_runner():
    reporter = FailureReporter()
    hooks = BuildBackendHookCaller(
        FAILING_PKG,
        FAKE_BACKEND,
        ["backend"],
        runner=quiet_subprocess_runner,
        failure_reporter=reporter,
    )

    with pytest.raises(Exception) as exc_info:
        build_wheel(hooks)

    event, record = reporter.public_events[0], reporter.local_records[0]
    assert event.stage == Stage.SUBPROCESS
    assert event.diagnostic_code == DiagnosticCode.SUBPROCESS_FAILED
    assert event.exit_code == exc_info.value.returncode
    assert isinstance(event.exit_code, int)
    event_is_clean(event)

    assert FAKE_SECRET in record.stdout or FAKE_SECRET in record.stderr
    assert "stdout" in record.withheld or "stderr" in record.withheld


def test_custom_runner_same_secret_in_output_and_deep_error():
    public_received = []
    local_received = []
    reporter = FailureReporter(
        public_sink=public_received.append,
        local_sink=local_received.append,
    )
    hooks = BuildBackendHookCaller(
        FAILING_PKG,
        FAKE_BACKEND,
        ["backend"],
        runner=secret_leaking_runner,
        failure_reporter=reporter,
    )

    with pytest.raises(DeepRunnerError) as exc_info:
        build_wheel(hooks)

    assert isinstance(exc_info.value.__cause__, Exception)
    assert exc_info.value.__context__ is exc_info.value.__cause__

    assert len(public_received) == 1
    event = public_received[0]
    assert event.stage == Stage.SUBPROCESS
    assert event.diagnostic_code == DiagnosticCode.RUNNER_ERROR
    event_is_clean(event)

    assert len(local_received) == 1
    record = local_received[0]
    assert record.exception_type == "DeepRunnerError"
    assert record.raw_exception is exc_info.value
    assert FAKE_SECRET in record.exception_message
    assert FAKE_SECRET in record.traceback
    assert FAKE_SECRET in record.stdout or FAKE_SECRET in record.stderr
    assert "exception_message" in record.withheld


def test_backend_unavailable_is_structured_and_clean():
    reporter = FailureReporter()
    hooks = BuildBackendHookCaller(
        FAILING_PKG, "no_such_backend_module", ["backend"], failure_reporter=reporter
    )

    with pytest.raises(BackendUnavailable):
        hooks.get_requires_for_build_wheel({})

    event = reporter.public_events[0]
    assert event.stage == Stage.BACKEND
    assert event.diagnostic_code == DiagnosticCode.BACKEND_UNAVAILABLE
    event_is_clean(event)
    assert reporter.local_records[0].raw_exception is not None


def test_public_observer_error_keeps_original_build_failure():
    def broken_public_sink(event):
        raise RuntimeError("observer down")

    local_received = []
    reporter = FailureReporter(
        public_sink=broken_public_sink, local_sink=local_received.append
    )
    hooks = BuildBackendHookCaller(
        FAILING_PKG,
        FAKE_BACKEND,
        ["backend"],
        runner=secret_leaking_runner,
        failure_reporter=reporter,
    )

    with pytest.raises(DeepRunnerError) as exc_info:
        build_wheel(hooks)

    assert len(reporter.public_errors) == 1
    assert isinstance(reporter.public_errors[0], RuntimeError)
    assert exc_info.value.__context__ is exc_info.value.__cause__
    assert len(local_received) == 1
    assert local_received[0].raw_exception is exc_info.value


def test_local_observer_error_also_keeps_original_failure():
    def broken_local_sink(record):
        raise RuntimeError("local logger down")

    reporter = FailureReporter(local_sink=broken_local_sink)
    hooks = get_failing_hooks(failure_reporter=reporter)

    with pytest.raises(HookMissing):
        with TemporaryDirectory() as metadata_dir:
            hooks.prepare_metadata_for_build_wheel(
                metadata_dir, {}, _allow_fallback=False
            )

    assert len(reporter.local_errors) == 1
    assert len(reporter.public_events) == 1


def test_scrub_sensitive_replaces_secrets_in_text_only():
    text = "post token=" + FAKE_SECRET + " to " + FAKE_LOCAL_URL
    scrubbed = scrub_sensitive(text)
    assert FAKE_SECRET not in scrubbed
    assert FAKE_LOCAL_URL not in scrubbed
    assert REDACTION_PLACEHOLDER in scrubbed
    assert contains_sensitive(text)
    assert not contains_sensitive(scrubbed)


def test_successful_hook_emits_nothing():
    reporter = FailureReporter()
    hooks = get_failing_hooks(failure_reporter=reporter)
    assert hooks.get_requires_for_build_wheel({}) == []
    assert reporter.public_events == []
    assert reporter.local_records == []


def test_runner_signature_and_streams_are_untouched():
    seen = {}

    def spy_runner(cmd, cwd=None, extra_environ=None):
        seen["cmd"] = cmd
        seen["cwd"] = cwd
        seen["extra_environ"] = extra_environ
        return default_subprocess_runner(
            cmd, cwd=cwd, extra_environ=extra_environ
        )

    reporter = FailureReporter()
    hooks = BuildBackendHookCaller(
        FAILING_PKG,
        FAKE_BACKEND,
        ["backend"],
        runner=spy_runner,
        failure_reporter=reporter,
    )
    hooks.get_requires_for_build_wheel({})

    assert seen["cwd"] == abspath(FAILING_PKG)
    assert "_PYPROJECT_HOOKS_BUILD_BACKEND" in seen["extra_environ"]
    assert seen["cmd"][0]  # python executable is still the first entry


def test_failure_reporter_context_manager_restores_reporter():
    default_reporter = FailureReporter()
    hooks = get_failing_hooks(failure_reporter=default_reporter)

    scoped_reporter = FailureReporter()
    with hooks.failure_reporter(scoped_reporter):
        with pytest.raises(UnsupportedOperation):
            build_sdist(hooks)

    assert len(scoped_reporter.public_events) == 1
    assert default_reporter.public_events == []

    with pytest.raises(UnsupportedOperation):
        build_sdist(hooks)
    assert len(default_reporter.public_events) == 1


def test_no_reporter_preserves_original_behaviour():
    hooks = get_failing_hooks()
    with pytest.raises(UnsupportedOperation):
        build_sdist(hooks)
    with pytest.raises(Exception) as exc_info:
        build_wheel(hooks)
    assert getattr(exc_info.value, "returncode", None) is not None


def test_existing_samples_still_report_clean_events():
    source_dir = pjoin(SAMPLES_DIR, "pkg2")
    reporter = FailureReporter()
    hooks = BuildBackendHookCaller(
        source_dir, "buildsys_minimal", failure_reporter=reporter
    )
    with modified_env({"PYTHONPATH": BUILDSYS_PKGS}):
        with TemporaryDirectory() as metadata_dir:
            with pytest.raises(HookMissing):
                hooks.prepare_metadata_for_build_wheel(
                    metadata_dir, {}, _allow_fallback=False
                )

    event = reporter.public_events[0]
    assert event.hook_name == "prepare_metadata_for_build_wheel"
    assert event.diagnostic_code == DiagnosticCode.HOOK_MISSING
    event_is_clean(event)
