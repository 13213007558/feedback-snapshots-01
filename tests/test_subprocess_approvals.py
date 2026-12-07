from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from anyio import (
    ManagedProcessLauncher,
    ProcessApprovalRevoked,
    create_task_group,
    open_process,
    run_process,
    sleep,
)

INHERITED_TOKEN = "ARCHIVE_INHERIT_TOKEN"
CONVERTER_HOME = "ARCHIVE_CONVERTER_HOME"
PARENT_SECRET = "ARCHIVE_PARENT_SECRET"
FULL_INHERIT_PROBE = "ANYIO_FULL_INHERIT_PROBE"

# Local stand-in for the document conversion backend. Every invocation appends
# one record of the directory and environment it actually received at the
# platform launch boundary, then optionally blocks on a barrier file so the
# first delivery stays in flight while the test mutates its inputs.
CONVERTER_DOUBLE = """\
import json
import os
import sys
import time
from pathlib import Path

arguments = sys.argv[1:]
ledger_path = Path(arguments[arguments.index("--ledger") + 1])
barrier_path = None
if "--barrier" in arguments:
    barrier_path = Path(arguments[arguments.index("--barrier") + 1])

record = {"pid": os.getpid(), "cwd": os.getcwd(), "env": dict(os.environ)}
with ledger_path.open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(record, sort_keys=True) + os.linesep)
    handle.flush()
    os.fsync(handle.fileno())

if barrier_path is not None:
    deadline = time.monotonic() + 15
    while not barrier_path.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    if not barrier_path.exists():
        sys.stderr.write("converter double: barrier was never released\\n")
        sys.exit(3)

print("conversion finished for", os.environ.get("DOC_FORMAT", "unknown"))
"""

# Dumps the full environment it was started with, used to prove that the
# original AnyIO entries keep inheriting the complete parent environment.
ENV_DUMP_DOUBLE = """\
import json
import os
import sys
from pathlib import Path

output_path = Path(sys.argv[1])
output_path.write_text(
    json.dumps({"cwd": os.getcwd(), "env": dict(os.environ)}),
    encoding="utf-8",
)
"""


def install_converter_double(tmp_path: Path) -> tuple[Path, Path]:
    script_path = tmp_path / "converter_backend_double.py"
    script_path.write_text(CONVERTER_DOUBLE, encoding="utf-8")
    ledger_path = tmp_path / "backend-launch-ledger.jsonl"
    return script_path, ledger_path


def read_ledger(ledger_path: Path) -> list[dict[str, Any]]:
    if not ledger_path.exists():
        return []

    records: list[dict[str, Any]] = []
    for line in ledger_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))

    return records


async def wait_for_ledger_records(
    ledger_path: Path, count: int, timeout: float = 10.0
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            records = read_ledger(ledger_path)
        except json.JSONDecodeError:
            records = []

        if len(records) >= count:
            return records

        await sleep(0.02)

    raise AssertionError(
        f"timed out waiting for {count} ledger record(s); "
        f"got {read_ledger(ledger_path)!r}"
    )


async def wait_until(predicate: Callable[[], bool], timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return

        await sleep(0.01)

    raise AssertionError("timed out waiting for the expected launch state")


def converter_command(
    script_path: Path, ledger_path: Path, *, barrier_path: Path | None = None
) -> list[str]:
    command = [sys.executable, str(script_path), "--ledger", str(ledger_path)]
    if barrier_path is not None:
        command.extend(["--barrier", str(barrier_path)])

    return command


async def test_prepare_freezes_effective_cwd_and_environment(
    tmp_path: Path,
) -> None:
    inheritance_source = {
        INHERITED_TOKEN: "source-v1",
        CONVERTER_HOME: str(tmp_path / "converter-home"),
    }
    service_default_cwd = tmp_path / "service-default"
    service_default_cwd.mkdir()
    launcher = ManagedProcessLauncher(
        default_cwd=service_default_cwd,
        inherited_names=(INHERITED_TOKEN, CONVERTER_HOME, "MISSING_INHERITED_KEY"),
        environment_source=inheritance_source,
    )

    submitter_overrides = {
        "DOC_FORMAT": "pdf",
        INHERITED_TOKEN: "override-v1",
    }
    approval = launcher.prepare(env=submitter_overrides)

    assert approval.cwd == service_default_cwd
    assert dict(approval.env) == {
        INHERITED_TOKEN: "override-v1",
        CONVERTER_HOME: str(tmp_path / "converter-home"),
        "DOC_FORMAT": "pdf",
    }

    # The submitter keeps mutating its override dictionary and the inheritance
    # source changes while the approved copy is waiting to be delivered.
    inheritance_source[INHERITED_TOKEN] = "source-v2"
    inheritance_source[CONVERTER_HOME] = str(tmp_path / "converter-home-new")
    submitter_overrides["DOC_FORMAT"] = "docx"
    submitter_overrides["LATE_ADDITION"] = "added-late"
    new_default_cwd = tmp_path / "service-default-2"
    new_default_cwd.mkdir()
    launcher.default_cwd = new_default_cwd

    assert approval.cwd == service_default_cwd
    assert approval.env[INHERITED_TOKEN] == "override-v1"
    assert approval.env[CONVERTER_HOME] == str(tmp_path / "converter-home")
    assert approval.env["DOC_FORMAT"] == "pdf"
    assert "LATE_ADDITION" not in approval.env

    # Service setting changes affect requests prepared afterwards.
    later_approval = launcher.prepare(env={"DOC_FORMAT": "docx"})
    assert later_approval.cwd == new_default_cwd
    assert later_approval.env[INHERITED_TOKEN] == "source-v2"
    assert later_approval.env[CONVERTER_HOME] == str(tmp_path / "converter-home-new")
    assert later_approval.env["DOC_FORMAT"] == "docx"
    assert dict(later_approval.env) != dict(approval.env)

    with pytest.raises(TypeError):
        approval.env["DOC_FORMAT"] = "docx"  # type: ignore[index]


async def test_run_approved_process_records_launch_parameters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(INHERITED_TOKEN, "source-v1")
    monkeypatch.setenv(CONVERTER_HOME, str(tmp_path / "home"))
    monkeypatch.setenv(PARENT_SECRET, "must-not-be-inherited")
    service_cwd = (tmp_path / "archive-root").resolve()
    service_cwd.mkdir()
    script_path, ledger_path = install_converter_double(tmp_path)

    launcher = ManagedProcessLauncher(
        default_cwd=service_cwd,
        inherited_names=(INHERITED_TOKEN, CONVERTER_HOME),
    )
    approval = launcher.prepare(env={"DOC_FORMAT": "pdf", "CONVERSION_ID": "job-001"})

    # Caller-supplied launch parameters must yield to the approved copy.
    result = await launcher.run_process(
        approval,
        converter_command(script_path, ledger_path),
        cwd=tmp_path / "unapproved-cwd",
        env={"EVIL_OVERRIDE": "must-not-reach-backend"},
    )

    assert result.returncode == 0
    assert result.stdout is not None
    assert b"conversion finished for pdf" in result.stdout
    records = read_ledger(ledger_path)
    assert len(records) == 1

    backend_record = records[0]
    assert Path(backend_record["cwd"]).resolve() == service_cwd
    for name, value in approval.env.items():
        assert backend_record["env"][name] == value

    assert PARENT_SECRET not in backend_record["env"]
    assert "EVIL_OVERRIDE" not in backend_record["env"]


async def test_blocked_first_delivery_keeps_approved_parameters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(INHERITED_TOKEN, "inherit-v1")
    service_cwd = (tmp_path / "archive-default").resolve()
    service_cwd.mkdir()
    script_path, ledger_path = install_converter_double(tmp_path)
    release_barrier = tmp_path / "release-first-delivery"

    launcher = ManagedProcessLauncher(
        default_cwd=service_cwd,
        inherited_names=(INHERITED_TOKEN,),
    )
    submitter_overrides = {"DOC_FORMAT": "pdf", "DELIVERY": "first"}
    first_approval = launcher.prepare(env=submitter_overrides)

    outcomes: dict[str, Any] = {}

    async def deliver_first() -> None:
        try:
            outcomes["first_result"] = await launcher.run_process(
                first_approval,
                converter_command(
                    script_path, ledger_path, barrier_path=release_barrier
                ),
            )
        except Exception as exc:
            outcomes["first_error"] = exc

    async with create_task_group() as task_group:
        task_group.start_soon(deliver_first)
        records = await wait_for_ledger_records(ledger_path, 1)
        blocked_record = records[0]
        assert blocked_record["env"][INHERITED_TOKEN] == "inherit-v1"
        assert blocked_record["env"]["DOC_FORMAT"] == "pdf"
        assert blocked_record["env"]["DELIVERY"] == "first"

        # While the first delivery is blocked, change both the inheritance
        # source and the override dictionary the submitter is still using, and
        # move the service default directory.
        monkeypatch.setenv(INHERITED_TOKEN, "inherit-v2")
        submitter_overrides["DOC_FORMAT"] = "docx"
        submitter_overrides["DELIVERY"] = "first-mutated"
        submitter_overrides["UNPLANNED"] = "added-during-wait"
        new_service_cwd = (tmp_path / "archive-new-default").resolve()
        new_service_cwd.mkdir()
        launcher.default_cwd = new_service_cwd

        release_barrier.write_text("release", encoding="utf-8")

    assert "first_error" not in outcomes, outcomes.get("first_error")
    assert outcomes["first_result"].returncode == 0

    # Reconcile against what the backend actually received.
    records = read_ledger(ledger_path)
    assert len(records) == 1
    backend_record = records[0]
    assert Path(backend_record["cwd"]).resolve() == service_cwd
    assert Path(backend_record["cwd"]).resolve() != new_service_cwd
    assert backend_record["env"][INHERITED_TOKEN] == "inherit-v1"
    assert backend_record["env"]["DOC_FORMAT"] == "pdf"
    assert backend_record["env"]["DELIVERY"] == "first"
    assert "UNPLANNED" not in backend_record["env"]

    # The changed service settings are visible to the next request.
    later_approval = launcher.prepare(env={"DOC_FORMAT": "docx"})
    assert later_approval.cwd == new_service_cwd
    assert later_approval.env[INHERITED_TOKEN] == "inherit-v2"


async def test_second_approval_via_open_process_revoked_before_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(INHERITED_TOKEN, "inherit-v1")
    shared_cwd = (tmp_path / "archive-shared").resolve()
    shared_cwd.mkdir()
    script_path, ledger_path = install_converter_double(tmp_path)
    first_barrier = tmp_path / "release-first-delivery"

    launcher = ManagedProcessLauncher(
        default_cwd=shared_cwd,
        inherited_names=(INHERITED_TOKEN,),
    )
    first_overrides = {"DOC_FORMAT": "pdf", "DELIVERY": "first"}
    first_approval = launcher.prepare(env=first_overrides)
    second_approval = launcher.prepare(env={"DOC_FORMAT": "docx", "DELIVERY": "second"})

    outcomes: dict[str, Any] = {}

    async def deliver_first() -> None:
        try:
            outcomes["first_result"] = await launcher.run_process(
                first_approval,
                converter_command(script_path, ledger_path, barrier_path=first_barrier),
            )
        except Exception as exc:
            outcomes["first_error"] = exc

    async def deliver_second_via_open_process() -> None:
        try:
            process = await launcher.open_process(
                second_approval,
                converter_command(script_path, ledger_path),
            )
            async with process:
                await process.wait()

            outcomes["second_launched"] = True
        except Exception as exc:
            outcomes["second_error"] = exc

    async with create_task_group() as task_group:
        task_group.start_soon(deliver_first)
        await wait_for_ledger_records(ledger_path, 1)

        # While the first delivery is blocked, mutate the inheritance source
        # and the override dictionary the first submitter is still holding.
        monkeypatch.setenv(INHERITED_TOKEN, "inherit-v2")
        first_overrides["DOC_FORMAT"] = "docx"
        first_overrides["DELIVERY"] = "first-mutated"
        first_overrides["UNPLANNED"] = "added-during-wait"

        # The second approval goes through the other public entry and queues
        # behind the blocked first delivery's launch slot.
        task_group.start_soon(deliver_second_via_open_process)
        await wait_until(lambda: launcher.queued_launches == 1)

        # Revoke one of the two same-directory approvals before the second
        # reaches the backend.
        second_approval.revoke()

        first_barrier.write_text("release", encoding="utf-8")

    assert "first_error" not in outcomes, outcomes.get("first_error")
    assert outcomes["first_result"].returncode == 0
    assert isinstance(outcomes.get("second_error"), ProcessApprovalRevoked)
    assert "second_launched" not in outcomes
    assert first_approval.revoked is False
    assert second_approval.revoked is True

    # Only the non-revoked first delivery reached the backend: one launch, with
    # the first approval's frozen directory and environment despite the wait.
    records = read_ledger(ledger_path)
    assert len(records) == 1
    backend_record = records[0]
    assert Path(backend_record["cwd"]).resolve() == shared_cwd
    assert backend_record["env"]["DELIVERY"] == "first"
    assert backend_record["env"]["DOC_FORMAT"] == "pdf"
    assert backend_record["env"][INHERITED_TOKEN] == "inherit-v1"
    assert "UNPLANNED" not in backend_record["env"]


async def test_same_cwd_different_approved_environments_do_not_cross(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(INHERITED_TOKEN, "inherit-A")
    shared_cwd = (tmp_path / "same-directory").resolve()
    shared_cwd.mkdir()
    script_path, ledger_path = install_converter_double(tmp_path)

    launcher = ManagedProcessLauncher(
        default_cwd=shared_cwd,
        inherited_names=(INHERITED_TOKEN,),
    )
    approval_a = launcher.prepare(env={"DOC_FORMAT": "pdf", "DELIVERY": "request-A"})

    # The inheritance source changes before the second, same-directory request.
    monkeypatch.setenv(INHERITED_TOKEN, "inherit-B")
    approval_b = launcher.prepare(env={"DOC_FORMAT": "docx", "DELIVERY": "request-B"})

    # Request A uses the one-shot public entry.
    result_a = await launcher.run_process(
        approval_a, converter_command(script_path, ledger_path)
    )
    assert result_a.returncode == 0

    # Request B uses the streaming public entry.
    process_b = await launcher.open_process(
        approval_b, converter_command(script_path, ledger_path)
    )
    async with process_b:
        assert await process_b.wait() == 0

    records = read_ledger(ledger_path)
    assert len(records) == 2
    records_by_delivery = {record["env"]["DELIVERY"]: record for record in records}
    assert set(records_by_delivery) == {"request-A", "request-B"}

    record_a = records_by_delivery["request-A"]
    record_b = records_by_delivery["request-B"]
    assert Path(record_a["cwd"]).resolve() == shared_cwd
    assert Path(record_b["cwd"]).resolve() == shared_cwd

    # Each backend record must carry exactly its own approved environment; the
    # two same-directory approvals must not be swapped or merged.
    assert (
        record_a["env"]["DOC_FORMAT"],
        record_a["env"][INHERITED_TOKEN],
    ) == ("pdf", "inherit-A")
    assert (
        record_b["env"]["DOC_FORMAT"],
        record_b["env"][INHERITED_TOKEN],
    ) == ("docx", "inherit-B")

    assert approval_a.env["DOC_FORMAT"] == "pdf"
    assert approval_a.env[INHERITED_TOKEN] == "inherit-A"
    assert approval_b.env["DOC_FORMAT"] == "docx"
    assert approval_b.env[INHERITED_TOKEN] == "inherit-B"


async def test_frozen_approval_parameters_work_directly_with_both_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(INHERITED_TOKEN, "direct-v1")
    service_cwd = (tmp_path / "direct-approval-cwd").resolve()
    service_cwd.mkdir()
    script_path, ledger_path = install_converter_double(tmp_path)

    launcher = ManagedProcessLauncher(
        default_cwd=service_cwd,
        inherited_names=(INHERITED_TOKEN,),
    )
    approval = launcher.prepare(env={"DOC_FORMAT": "pdf", "DELIVERY": "direct"})

    # The frozen approval copy is consumable directly by the original public
    # one-shot entry.
    one_shot_result = await run_process(
        converter_command(script_path, ledger_path),
        cwd=approval.cwd,
        env=dict(approval.env),
    )
    assert one_shot_result.returncode == 0

    # And by the original streaming entry, with no wrapper in between.
    async with await open_process(
        converter_command(script_path, ledger_path),
        cwd=approval.cwd,
        env=dict(approval.env),
    ) as process:
        assert await process.wait() == 0

    records = read_ledger(ledger_path)
    assert len(records) == 2
    for record in records:
        assert Path(record["cwd"]).resolve() == service_cwd
        assert record["env"][INHERITED_TOKEN] == "direct-v1"
        assert record["env"]["DOC_FORMAT"] == "pdf"
        assert record["env"]["DELIVERY"] == "direct"


async def test_bare_subprocess_entries_still_inherit_full_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(FULL_INHERIT_PROBE, "full-inheritance-value")
    dump_script = tmp_path / "environment_dump.py"
    dump_script.write_text(ENV_DUMP_DOUBLE, encoding="utf-8")

    one_shot_output = tmp_path / "env-one-shot.json"
    one_shot_result = await run_process(
        [sys.executable, str(dump_script), str(one_shot_output)],
        cwd=tmp_path,
    )
    assert one_shot_result.returncode == 0
    one_shot_dump = json.loads(one_shot_output.read_text(encoding="utf-8"))
    assert one_shot_dump["env"][FULL_INHERIT_PROBE] == "full-inheritance-value"
    assert "PATH" in one_shot_dump["env"]
    assert Path(one_shot_dump["cwd"]).resolve() == tmp_path.resolve()

    streaming_output = tmp_path / "env-streaming.json"
    async with await open_process(
        [sys.executable, str(dump_script), str(streaming_output)],
        cwd=tmp_path,
    ) as process:
        assert await process.wait() == 0

    streaming_dump = json.loads(streaming_output.read_text(encoding="utf-8"))
    assert streaming_dump["env"][FULL_INHERIT_PROBE] == "full-inheritance-value"
    assert "PATH" in streaming_dump["env"]
    assert Path(streaming_dump["cwd"]).resolve() == tmp_path.resolve()


async def test_revoked_approval_is_refused_by_both_public_entries() -> None:
    launcher = ManagedProcessLauncher()
    approval = launcher.prepare(env={"DOC_FORMAT": "pdf"})
    approval.revoke()

    assert approval.revoked is True
    command = [sys.executable, "-c", "raise SystemExit(0)"]
    with pytest.raises(ProcessApprovalRevoked):
        await launcher.run_process(approval, command)

    with pytest.raises(ProcessApprovalRevoked):
        await launcher.open_process(approval, command)

    assert launcher.queued_launches == 0
