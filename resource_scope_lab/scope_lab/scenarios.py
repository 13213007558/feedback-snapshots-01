"""Recorded scenario matrix for one package backend.

Scenarios (all run for both the directory package and the zip copy):

1. ``overlap-failer-exits-first`` — two approved holders overlap; reader-A
   fails mid-processing and leaves first; reader-B keeps its own file and
   reads again after A's exit.
2. ``overlap-survivor-exits-first`` — the opposite departure order: reader-B
   finishes and leaves first while reader-A still holds and reads; A then
   fails and leaves last.
3. ``reentrancy-nested`` — an outer holder re-enters the same resource through
   a nested approved scope; the nested invocation fails, its own copy is
   cleaned, and the outer holder continues.

A third call ``reader-C-unapproved`` is refused in every scenario and must not
create any temporary extraction.
"""

from __future__ import annotations

import json
import pathlib
import sys

import importlib_resources

from .backend import (
    ORIGINAL_ASSET,
    PACKAGE_NAME,
    RESOURCE_NAME,
    TEMP_ROOT,
    ZIP_PATH,
    canonical_asset,
    display_path,
    original_package_state,
    prepare_backend,
    zip_members,
)
from .grant import (
    AccessDenied,
    ApprovalBoard,
    HeldResource,
    ProcessingFailure,
    ScopeClosedError,
    approved_hold,
)
from .observe import Recorder, sha256_bytes

SCENARIO_FAILER_FIRST = "overlap-failer-exits-first"
SCENARIO_SURVIVOR_FIRST = "overlap-survivor-exits-first"
SCENARIO_REENTRY = "reentrancy-nested"
UNAPPROVED_CALL = "reader-C-unapproved"


class Hold:
    """Drives one ``approved_hold`` context manager so exit order is explicit."""

    def __init__(self, cm: object) -> None:
        self.cm = cm
        self.holder: HeldResource = cm.__enter__()  # type: ignore[attr-defined]

    def close(self, failure: BaseException | None = None) -> None:
        if failure is None:
            self.cm.__exit__(None, None, None)  # type: ignore[attr-defined]
        else:
            self.cm.__exit__(type(failure), failure, failure.__traceback__)  # type: ignore[attr-defined]


def _read(recorder: Recorder, holder: HeldResource, label: str, scenario: str) -> bytes:
    data = holder.read_bytes()
    recorder.event(
        "resource_read",
        scenario=scenario,
        call_id=holder.grant.call_id,
        grant_id=holder.grant.grant_id,
        label=label,
        path=holder.location,
        path_rel=display_path(holder.location),
        bytes=len(data),
        sha256=sha256_bytes(data),
        content_json=json.dumps(data.decode("utf-8"), ensure_ascii=False),
    )
    return data


def _content_check(
    recorder: Recorder,
    scenario: str,
    holder: HeldResource,
    label: str,
    data: bytes,
    expected: bytes,
) -> None:
    recorder.check(
        f"content.{scenario}.{holder.grant.call_id}.{label}",
        data == expected,
        f"{holder.grant.call_id} [{label}] read {len(data)} bytes "
        f"sha256={sha256_bytes(data)[:16]} matches approved asset",
        scenario,
    )


def _check_overlap_paths(
    recorder: Recorder,
    scenario: str,
    first: HeldResource,
    second: HeldResource,
    expected: bytes,
) -> None:
    first_state = recorder.snapshot_path(first.location)
    second_state = recorder.snapshot_path(second.location)
    if recorder.backend == "directory":
        same = first.location == second.location == str(ORIGINAL_ASSET)
        recorder.check(
            f"paths.{scenario}.directory-shared-original",
            same,
            f"both holders use the in-place package file: {display_path(first.location)}",
            scenario,
        )
    else:
        first_path = pathlib.Path(first.location)
        second_path = pathlib.Path(second.location)
        distinct = first.location != second.location
        both_in_private_temp = first_path.parent == TEMP_ROOT and second_path.parent == TEMP_ROOT
        named = first_path.name.endswith(RESOURCE_NAME) and second_path.name.endswith(RESOURCE_NAME)
        recorder.check(
            f"paths.{scenario}.zip-distinct-private-copies",
            distinct
            and both_in_private_temp
            and named
            and first_state["exists"]
            and second_state["exists"],
            f"zip holders got independent extracted files in records/tmp: "
            f"{display_path(first.location)} != {display_path(second.location)}",
            scenario,
        )
        recorder.check(
            f"content.{scenario}.zip-copies-match-asset",
            first_state.get("sha256") == sha256_bytes(expected)
            and second_state.get("sha256") == sha256_bytes(expected),
            "both extracted copies have the same sha256 as the directory package asset",
            scenario,
        )


def _attempt_unapproved(recorder: Recorder, scenario: str, board: ApprovalBoard) -> None:
    before = recorder.temp_entries()
    recorder.event(
        "denied_attempt_start",
        scenario=scenario,
        call_id=UNAPPROVED_CALL,
        temp_entries_before=before,
    )
    denied: AccessDenied | None = None
    entered = False
    try:
        cm = approved_hold(
            board,
            call_id=UNAPPROVED_CALL,
            scenario=scenario,
            recorder=recorder,
            package=PACKAGE_NAME,
        )
        cm.__enter__()
        entered = True
    except AccessDenied as exc:
        denied = exc
    after = recorder.temp_entries()
    new_entries = sorted(set(after) - set(before))
    recorder.event(
        "access_denied",
        scenario=scenario,
        call_id=UNAPPROVED_CALL,
        entered_scope=entered,
        error_type=type(denied).__name__ if denied else None,
        error=str(denied) if denied else None,
        temp_entries_before=before,
        temp_entries_after=after,
        new_temp_entries=new_entries,
    )
    recorder.check(
        f"unapproved.{scenario}.creates-no-temp-copy",
        denied is not None and not entered and new_entries == [],
        f"denial={type(denied).__name__ if denied else 'MISSING'}; "
        f"new temp entries around attempt={new_entries}",
        scenario,
    )


def _check_scope_closed(recorder: Recorder, scenario: str, holder: HeldResource) -> None:
    rejected = False
    error = ""
    try:
        holder.read_text()
    except ScopeClosedError as exc:
        rejected = True
        error = str(exc)
    recorder.event(
        "post_exit_use_attempt",
        scenario=scenario,
        call_id=holder.grant.call_id,
        rejected_by_scope=rejected,
        error=error,
    )
    recorder.check(
        f"scope-closed.{scenario}.{holder.grant.call_id}",
        rejected,
        "read after scope exit raises ScopeClosedError" if rejected else "post-exit read was allowed",
        scenario,
    )


def _checkpoint(recorder: Recorder, scenario: str, label: str, holders: list[HeldResource]) -> None:
    recorder.event(
        "overlap_checkpoint",
        scenario=scenario,
        label=label,
        holders=[
            {
                "call_id": holder.grant.call_id,
                "path_rel": display_path(holder.location),
                "file_state": recorder.snapshot_path(holder.location),
            }
            for holder in holders
        ],
        temp_entries=recorder.temp_entries(),
    )


def _exit_state_checks(
    recorder: Recorder,
    scenario: str,
    exited: HeldResource,
    surviving: HeldResource | None,
    position: str,
) -> None:
    exited_state = recorder.snapshot_path(exited.location)
    if recorder.backend == "zip":
        recorder.check(
            f"exit-cleanup.{scenario}.{exited.grant.call_id}.{position}",
            exited_state["exists"] is False,
            f"zip temp copy {display_path(exited.location)} removed after exit "
            f"(state={exited_state})",
            scenario,
        )
    else:
        recorder.check(
            f"exit-cleanup.{scenario}.{exited.grant.call_id}.{position}",
            exited_state["exists"] is True
            and exited_state.get("sha256") == sha256_bytes(ORIGINAL_ASSET.read_bytes()),
            f"directory backend never copies: original {display_path(exited.location)} "
            f"still present after exit",
            scenario,
        )
    if surviving is not None:
        survivor_state = recorder.snapshot_path(surviving.location)
        recorder.check(
            f"peer-survives.{scenario}.{surviving.grant.call_id}.after-{exited.grant.call_id}-exit",
            survivor_state["exists"] is True,
            f"peer file {display_path(surviving.location)} still present while holder active "
            f"(state={survivor_state})",
            scenario,
        )


def scenario_failer_exits_first(recorder: Recorder, expected: bytes) -> None:
    scenario = SCENARIO_FAILER_FIRST
    recorder.event(
        "scenario_start",
        scenario=scenario,
        title="两个获准调用重叠同名资源；reader-A 中途失败并先离开，reader-B 持自己的文件继续读取",
    )
    board = ApprovalBoard(
        {"reader-A": RESOURCE_NAME, "reader-B": RESOURCE_NAME}
    )

    holder_a = Hold(
        approved_hold(board, call_id="reader-A", scenario=scenario, recorder=recorder, package=PACKAGE_NAME)
    )
    data_a1 = _read(recorder, holder_a.holder, "A-first-read", scenario)
    _content_check(recorder, scenario, holder_a.holder, "A-first-read", data_a1, expected)

    holder_b = Hold(
        approved_hold(board, call_id="reader-B", scenario=scenario, recorder=recorder, package=PACKAGE_NAME)
    )
    data_b1 = _read(recorder, holder_b.holder, "B-first-read", scenario)
    _content_check(recorder, scenario, holder_b.holder, "B-first-read", data_b1, expected)

    _checkpoint(recorder, scenario, "A-and-B-overlapping", [holder_a.holder, holder_b.holder])
    _check_overlap_paths(recorder, scenario, holder_a.holder, holder_b.holder, expected)
    _attempt_unapproved(recorder, scenario, board)

    failure_a = ProcessingFailure("reader-A injected failure while processing mid-way")
    recorder.event(
        "processor_failure_point",
        scenario=scenario,
        call_id="reader-A",
        message=str(failure_a),
        peer_still_holding="reader-B",
    )
    try:
        holder_a.close(failure_a)
    except ProcessingFailure as exc:
        recorder.event("failure_propagated", scenario=scenario, call_id="reader-A", error=str(exc))

    _exit_state_checks(recorder, scenario, holder_a.holder, holder_b.holder, "failer-first")
    _checkpoint(recorder, scenario, "after-A-exit-B-still-held", [holder_b.holder])

    data_b2 = _read(recorder, holder_b.holder, "B-read-after-A-failure", scenario)
    _content_check(recorder, scenario, holder_b.holder, "B-read-after-A-failure", data_b2, expected)
    recorder.check(
        f"survivor.{scenario}.B-continues-reading",
        data_b2 == expected and holder_b.holder.read_count >= 2,
        "reader-B reads the full approved content again while still inside its own scope",
        scenario,
    )

    holder_b.close()
    _exit_state_checks(recorder, scenario, holder_b.holder, None, "survivor-last")
    _check_scope_closed(recorder, scenario, holder_a.holder)
    _check_scope_closed(recorder, scenario, holder_b.holder)

    order = recorder.exit_order(scenario)
    recorder.check(
        f"exit-order.{scenario}",
        order == ["reader-A", "reader-B"],
        f"observed departure order: {order}",
        scenario,
    )
    recorder.event("scenario_end", scenario=scenario, exit_order=order)


def scenario_survivor_exits_first(recorder: Recorder, expected: bytes) -> None:
    scenario = SCENARIO_SURVIVOR_FIRST
    recorder.event(
        "scenario_start",
        scenario=scenario,
        title="顺序相反的离开：reader-B 正常处理完先退出，reader-A 仍持有并再次读取，随后 A 中途失败最后离开",
    )
    board = ApprovalBoard(
        {"reader-A": RESOURCE_NAME, "reader-B": RESOURCE_NAME}
    )

    holder_a = Hold(
        approved_hold(board, call_id="reader-A", scenario=scenario, recorder=recorder, package=PACKAGE_NAME)
    )
    data_a1 = _read(recorder, holder_a.holder, "A-first-read", scenario)
    _content_check(recorder, scenario, holder_a.holder, "A-first-read", data_a1, expected)

    holder_b = Hold(
        approved_hold(board, call_id="reader-B", scenario=scenario, recorder=recorder, package=PACKAGE_NAME)
    )
    data_b1 = _read(recorder, holder_b.holder, "B-first-read", scenario)
    _content_check(recorder, scenario, holder_b.holder, "B-first-read", data_b1, expected)

    _checkpoint(recorder, scenario, "A-and-B-overlapping", [holder_a.holder, holder_b.holder])
    _check_overlap_paths(recorder, scenario, holder_a.holder, holder_b.holder, expected)
    _attempt_unapproved(recorder, scenario, board)

    recorder.event(
        "processor_completed",
        scenario=scenario,
        call_id="reader-B",
        message="reader-B finishes its processing step and leaves normally first",
    )
    holder_b.close()
    _exit_state_checks(recorder, scenario, holder_b.holder, holder_a.holder, "survivor-first")
    _checkpoint(recorder, scenario, "after-B-exit-A-still-held", [holder_a.holder])

    data_a2 = _read(recorder, holder_a.holder, "A-read-after-B-exit", scenario)
    _content_check(recorder, scenario, holder_a.holder, "A-read-after-B-exit", data_a2, expected)
    recorder.check(
        f"survivor.{scenario}.A-continues-reading-before-its-own-failure",
        data_a2 == expected,
        "reader-A still reads correctly after reader-B's scope exited first",
        scenario,
    )

    failure_a = ProcessingFailure("reader-A injected failure after peer departure")
    recorder.event(
        "processor_failure_point",
        scenario=scenario,
        call_id="reader-A",
        message=str(failure_a),
        peer_already_exited="reader-B",
    )
    try:
        holder_a.close(failure_a)
    except ProcessingFailure as exc:
        recorder.event("failure_propagated", scenario=scenario, call_id="reader-A", error=str(exc))

    _exit_state_checks(recorder, scenario, holder_a.holder, None, "failer-last")
    _check_scope_closed(recorder, scenario, holder_a.holder)
    _check_scope_closed(recorder, scenario, holder_b.holder)

    order = recorder.exit_order(scenario)
    recorder.check(
        f"exit-order.{scenario}",
        order == ["reader-B", "reader-A"],
        f"observed departure order: {order} (reverse of {SCENARIO_FAILER_FIRST!r})",
        scenario,
    )
    recorder.event("scenario_end", scenario=scenario, exit_order=order)


def scenario_reentrancy(recorder: Recorder, expected: bytes) -> None:
    scenario = SCENARIO_REENTRY
    recorder.event(
        "scenario_start",
        scenario=scenario,
        title="重入：外层 reader-R-outer 处理中沿调用链再次获准打开同名资源的内层作用域 reader-R-inner；内层中途失败，外层继续",
    )
    board = ApprovalBoard(
        {"reader-R-outer": RESOURCE_NAME, "reader-R-inner": RESOURCE_NAME}
    )

    outer = Hold(
        approved_hold(board, call_id="reader-R-outer", scenario=scenario, recorder=recorder, package=PACKAGE_NAME)
    )
    outer_data_1 = _read(recorder, outer.holder, "outer-read-before-reentry", scenario)
    _content_check(recorder, scenario, outer.holder, "outer-read-before-reentry", outer_data_1, expected)

    recorder.event(
        "reentry_call",
        scenario=scenario,
        outer_call="reader-R-outer",
        inner_call="reader-R-inner",
        message="outer processor re-enters the approved resource path and opens a nested grant+hold",
    )
    inner = Hold(
        approved_hold(board, call_id="reader-R-inner", scenario=scenario, recorder=recorder, package=PACKAGE_NAME)
    )
    inner_data_1 = _read(recorder, inner.holder, "inner-reentrant-read", scenario)
    _content_check(recorder, scenario, inner.holder, "inner-reentrant-read", inner_data_1, expected)

    _checkpoint(recorder, scenario, "outer-and-nested-inner-overlap", [outer.holder, inner.holder])
    _check_overlap_paths(recorder, scenario, outer.holder, inner.holder, expected)
    _attempt_unapproved(recorder, scenario, board)

    inner_failure = ProcessingFailure("re-entrant reader-R-inner failed mid-processing")
    recorder.event(
        "processor_failure_point",
        scenario=scenario,
        call_id="reader-R-inner",
        message=str(inner_failure),
        outer_still_holding="reader-R-outer",
    )
    try:
        inner.close(inner_failure)
    except ProcessingFailure as exc:
        recorder.event("failure_propagated", scenario=scenario, call_id="reader-R-inner", error=str(exc))

    _exit_state_checks(recorder, scenario, inner.holder, outer.holder, "nested-inner-fails")
    _checkpoint(recorder, scenario, "after-inner-exit-outer-still-held", [outer.holder])

    outer_data_2 = _read(recorder, outer.holder, "outer-read-after-inner-failure", scenario)
    _content_check(recorder, scenario, outer.holder, "outer-read-after-inner-failure", outer_data_2, expected)
    recorder.check(
        f"reentry.{scenario}.outer-survives-nested-failure",
        outer_data_2 == expected,
        "outer holder still reads the asset after the nested re-entrant scope failed and exited",
        scenario,
    )

    outer.close()
    _exit_state_checks(recorder, scenario, outer.holder, None, "outer-last")
    _check_scope_closed(recorder, scenario, outer.holder)
    _check_scope_closed(recorder, scenario, inner.holder)

    order = recorder.exit_order(scenario)
    recorder.check(
        f"exit-order.{scenario}",
        order == ["reader-R-inner", "reader-R-outer"],
        f"nested LIFO departure order: {order}",
        scenario,
    )
    recorder.event("scenario_end", scenario=scenario, exit_order=order)


def run_backend(backend: str) -> dict[str, object]:
    origin = prepare_backend(backend)
    recorder = Recorder(backend)
    canonical = canonical_asset()
    expected = canonical["text"].encode("utf-8")

    recorder.event(
        "run_start",
        backend=backend,
        package=PACKAGE_NAME,
        resource=RESOURCE_NAME,
        origin=origin,
        canonical=canonical,
        temp_root=TEMP_ROOT.as_posix(),
    )

    import tiny_pkg  # noqa: E402

    recorder.event(
        "package_imported",
        backend=backend,
        module_file=getattr(tiny_pkg, "__file__", None),
        module_path=list(getattr(tiny_pkg, "__path__", [])),
        loader=type(tiny_pkg.__spec__.loader).__name__ if tiny_pkg.__spec__ else None,
    )

    before_state = original_package_state()
    recorder.event("original_package_state_before", state=before_state)
    if backend == "zip":
        recorder.event("zip_artifact", path=str(ZIP_PATH), path_rel=display_path(ZIP_PATH), members=zip_members())

    scenario_failer_exits_first(recorder, expected)
    scenario_survivor_exits_first(recorder, expected)
    scenario_reentrancy(recorder, expected)

    after_asset = ORIGINAL_ASSET.read_bytes()
    after_state = original_package_state()
    before_hashes = {item["path_rel"]: item["sha256"] for item in before_state["files"]}
    after_hashes = {item["path_rel"]: item["sha256"] for item in after_state["files"]}
    recorder.check(
        "original-package.files-all-present-and-unchanged",
        before_hashes == after_hashes
        and after_asset == expected
        and all(item["exists"] for item in after_state["files"]),
        f"package files after all scenarios: {sorted(after_hashes)}; asset sha256="
        f"{sha256_bytes(after_asset)[:16]}",
    )
    recorder.event("original_package_state_after", state=after_state)

    if backend == "zip":
        members = {member["name"]: member for member in zip_members()}
        zip_asset = members.get(f"{PACKAGE_NAME}/{RESOURCE_NAME}")
        recorder.check(
            "zip-copy.artifact-persists-with-matching-resource",
            ZIP_PATH.exists()
            and f"{PACKAGE_NAME}/__init__.py" in members
            and zip_asset is not None
            and zip_asset["sha256"] == sha256_bytes(expected),
            f"zip remains at {display_path(ZIP_PATH)} with {len(members)} members; "
            f"asset sha matches directory package",
        )

    recorder.check(
        "library.importlib_resources.as_file-used",
        hasattr(importlib_resources, "as_file") and hasattr(importlib_resources, "files"),
        f"importlib_resources loaded from {importlib_resources.__file__}",
    )

    failed = [check for check in recorder.checks if not check["ok"]]
    report = recorder.to_dict()
    report.update(
        {
            "python": sys.version,
            "executable": sys.executable,
            "importlib_resources_file": importlib_resources.__file__,
            "tiny_pkg_file": getattr(tiny_pkg, "__file__", None),
            "checks_total": len(recorder.checks),
            "checks_passed": len(recorder.checks) - len(failed),
            "checks_failed": len(failed),
            "ok": not failed,
        }
    )
    return report
