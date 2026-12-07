############################################################################
#
# Copyright (c) 2026 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE
#
############################################################################
"""Acceptance walkthrough for transaction extension field ownership.

This module is both the executable demonstration requested by the task
and the shared scenario used by
``test_extension_ownership.py``.  It walks through:

1. A normal commit with *two* in-memory data managers: one archiver that
   persists the approved markers it receives through
   ``Transaction.archivableExtension`` and one ordinary ledger manager.
   The application, the archiver and the ledger each declare and write
   their own marker names; an old-style raw dictionary entry is also
   present.  A before-commit hook reads the markers and writes a new
   approved marker through the ownership API.
2. The comparison between the approved queryable markers
   (``approvedExtensionMarkers``), the decision table for every marker,
   and the payload actually archived by the archiver.
3. A second transaction whose before-commit hook performs a legacy
   dictionary takeover of a name already declared by the archiver.  The
   rejection propagates out of ``commit()``; the transaction is aborted
   and nothing is archived.

Run it directly::

    python -m transaction.tests.extension_ownership_scenario
"""

import os
import sys

# Allow direct execution as a file (``python path/to/this_module.py``)
# against the source tree even when the package is not installed.
if not __package__:
    _SRC_DIR = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    )
    if _SRC_DIR not in sys.path:
        sys.path.insert(0, _SRC_DIR)

from transaction import TransactionManager
from transaction._transaction import Status
from transaction.interfaces import ExtensionFieldConflict
from transaction.interfaces import ExtensionOwnershipError


OWNER_APPLICATION = "application"
OWNER_ARCHIVE = "archive-dm"
OWNER_LEDGER = "ledger-dm"

APP_TRACE = "app.trace_id"
APP_TENANT = "app.tenant"
APP_UI_HINT = "app.ui_hint"
ARCHIVE_CHECKSUM = "archive.checksum"
LEDGER_SEQUENCE = "ledger.sequence"
LEGACY_CHANNEL = "legacy.channel"
HOOK_MARKER = "app.hook_seen"
HOOK_AFTER_READ = "app.hook_after_read"

TRACE_VALUE = "trace-20261207-0001"
TENANT_VALUE = "acme-corp"
UI_HINT_VALUE = "local-only-ui-state"
CHECKSUM_VALUE = "sha256:9f86d081884c7d659a2feaa0c55ad015"
LEDGER_SEQ_VALUE = 42
LEGACY_VALUE = "old-style-dict-entry"
TAMPER_VALUE = "TAMPERED-BY-PRECOMMIT-HOOK"


class MarkerDataManager:
    """A minimal in-memory data manager implementing the 2PC protocol.

    When *archive_log* is a list, the manager acts as the archiver: in
    its ``commit`` phase it asks the transaction for the ownership-aware
    approved projection and stores a snapshot in the log at
    ``tpc_finish``.
    """

    def __init__(self, name, sort_key, archive_log=None):
        self.name = name
        self._sort_key = sort_key
        self.archive_log = archive_log
        self.phase = None
        self.calls = []
        self.state = 0
        self.delta = 0
        self.commit_count = 0
        self.abort_count = 0
        self._payload = None
        self._queried = None
        self._all_markers = None

    def sortKey(self):
        return self._sort_key

    def join(self, transaction):
        transaction.join(self)

    def change(self, amount=1):
        self.delta += amount

    def tpc_begin(self, transaction):
        self.calls.append("tpc_begin")
        self.phase = "tpc_begin"

    def commit(self, transaction):
        self.calls.append("commit")
        self.phase = "commit"
        if self.archive_log is not None:
            # The archiver's contract: it may only observe the approved,
            # ownership-classified markers, never the unrestricted dict.
            self._all_markers = [
                {
                    "name": marker.name,
                    "value": marker.value,
                    "owner": marker.owner,
                    "archivable": marker.archivable,
                    "source": marker.source,
                }
                for marker in transaction.queryExtensionMarkers()
            ]
            self._queried = [
                {
                    "name": marker.name,
                    "value": marker.value,
                    "owner": marker.owner,
                }
                for marker in transaction.approvedExtensionMarkers()
            ]
            self._payload = transaction.archivableExtension()

    def tpc_vote(self, transaction):
        self.calls.append("tpc_vote")
        self.phase = "tpc_vote"
        self.state += self.delta

    def tpc_finish(self, transaction):
        self.calls.append("tpc_finish")
        self.phase = None
        self.commit_count += 1
        if self.archive_log is not None:
            self.archive_log.append(
                {
                    "manager": self.name,
                    "all_markers": list(self._all_markers or []),
                    "queried_markers": list(self._queried or []),
                    "archived_markers": dict(self._payload or {}),
                }
            )
        self.delta = 0
        self._payload = None
        self._queried = None
        self._all_markers = None

    def tpc_abort(self, transaction):
        self.calls.append("tpc_abort")
        if self.phase == "tpc_vote":
            self.state -= self.delta
        self.phase = None
        self.delta = 0
        self._payload = None
        self._queried = None
        self._all_markers = None
        self.abort_count += 1

    def abort(self, transaction):
        self.calls.append("abort")
        if self.phase == "tpc_vote":
            self.state -= self.delta
        self.phase = None
        self.delta = 0
        self._payload = None
        self._queried = None
        self._all_markers = None
        self.abort_count += 1


def _declare_standard_markers(txn):
    """Declare and write the shared marker set of the demonstration."""
    # Application markers: two approved for the archive, one local-only.
    txn.declareExtensionField(
        APP_TRACE, OWNER_APPLICATION, archivable=True
    )
    txn.setExtendedInfo(APP_TRACE, TRACE_VALUE, owner=OWNER_APPLICATION)
    txn.declareExtensionField(
        APP_TENANT, OWNER_APPLICATION, archivable=True
    )
    txn.setExtendedInfo(APP_TENANT, TENANT_VALUE, owner=OWNER_APPLICATION)
    txn.declareExtensionField(
        APP_UI_HINT, OWNER_APPLICATION, archivable=False
    )
    txn.setExtendedInfo(
        APP_UI_HINT, UI_HINT_VALUE, owner=OWNER_APPLICATION
    )

    # The archiver data manager declares its own checksum marker, which
    # is approved to travel with the archive record.
    txn.declareExtensionField(
        ARCHIVE_CHECKSUM, OWNER_ARCHIVE, archivable=True
    )
    txn.setExtendedInfo(
        ARCHIVE_CHECKSUM, CHECKSUM_VALUE, owner=OWNER_ARCHIVE
    )

    # The second (ledger) data manager writes an internal marker through
    # its owner-scoped dictionary view; it is not archivable.
    txn.declareExtensionField(
        LEDGER_SEQUENCE, OWNER_LEDGER, archivable=False
    )
    txn.extensionView(OWNER_LEDGER)[LEDGER_SEQUENCE] = LEDGER_SEQ_VALUE

    # A legacy dictionary entry written the old way, with no declaration.
    txn.extension[LEGACY_CHANNEL] = LEGACY_VALUE


def run_successful_commit():
    """Scenario 1: normal commit with two in-memory data managers."""
    archive_log = []
    manager = TransactionManager(explicit=True)
    txn = manager.begin()

    archiver = MarkerDataManager(
        "archive-dm", "10-archive", archive_log=archive_log
    )
    ledger = MarkerDataManager("ledger-dm", "20-ledger")
    archiver.join(txn)
    ledger.join(txn)
    archiver.change(7)
    ledger.change(3)

    _declare_standard_markers(txn)

    hook_events = []

    def pre_commit_hook(transaction):
        # The hook reads extension fields through the query/get API.
        hook_events.append(
            ("read", APP_TRACE, transaction.getExtendedInfo(APP_TRACE))
        )
        all_markers = transaction.queryExtensionMarkers()
        hook_events.append(("query_all_count", len(all_markers)))

        # The hook then writes a new approved marker through the
        # ownership-aware API (declaration + attributed write).
        transaction.declareExtensionField(
            HOOK_MARKER, OWNER_APPLICATION, archivable=True
        )
        hook_value = "hook-observed-%d" % len(all_markers)
        transaction.setExtendedInfo(
            HOOK_MARKER, hook_value, owner=OWNER_APPLICATION
        )
        hook_events.append(
            (
                "write",
                HOOK_MARKER,
                transaction.getExtendedInfo(HOOK_MARKER),
            )
        )

    txn.addBeforeCommitHook(pre_commit_hook, args=(txn,))

    manager.commit()

    record = archive_log[0]
    queried = {
        item["name"]: item["value"] for item in record["queried_markers"]
    }
    archived = dict(record["archived_markers"])
    all_markers = record["all_markers"]
    excluded = [
        item
        for item in all_markers
        if item["name"] not in archived
    ]

    return {
        "section": "normal-commit",
        "archive_log": archive_log,
        "record": record,
        "hook_events": hook_events,
        "queried_approved": queried,
        "archived": archived,
        "approved_matches_archive": queried == archived,
        "excluded_markers": excluded,
        "all_markers": all_markers,
        "archiver_calls": list(archiver.calls),
        "ledger_calls": list(ledger.calls),
        "archiver_state": archiver.state,
        "ledger_state": ledger.state,
        "archiver_commit_count": archiver.commit_count,
        "ledger_commit_count": ledger.commit_count,
        "archiver_abort_count": archiver.abort_count,
        "ledger_abort_count": ledger.abort_count,
    }


def run_rejected_commit():
    """Scenario 2: pre-commit hook legacy takeover is rejected."""
    archive_log = []
    manager = TransactionManager(explicit=True)
    txn = manager.begin()

    archiver = MarkerDataManager(
        "archive-dm", "10-archive", archive_log=archive_log
    )
    ledger = MarkerDataManager("ledger-dm", "20-ledger")
    archiver.join(txn)
    ledger.join(txn)
    archiver.change(5)
    ledger.change(9)

    _declare_standard_markers(txn)

    hook_events = []

    def rogue_pre_commit_hook(transaction):
        hook_events.append(
            ("read", APP_TRACE, transaction.getExtendedInfo(APP_TRACE))
        )
        # A legitimate hook write through the ownership API first.
        transaction.declareExtensionField(
            HOOK_AFTER_READ, OWNER_APPLICATION, archivable=True
        )
        transaction.setExtendedInfo(
            HOOK_AFTER_READ, "hook-legitimate-write",
            owner=OWNER_APPLICATION,
        )
        hook_events.append(("legit_write", HOOK_AFTER_READ, "ok"))

        # The forbidden move: the hook uses the old unrestricted
        # dictionary entry to overwrite a name already declared by the
        # archiver party.  This must be rejected at the entry point, so
        # the unapproved value never reaches the archiver.
        transaction.extension[ARCHIVE_CHECKSUM] = TAMPER_VALUE
        hook_events.append(("legacy_takeover_attempt", ARCHIVE_CHECKSUM))

    txn.addBeforeCommitHook(rogue_pre_commit_hook, args=(txn,))

    commit_error = None
    try:
        manager.commit()
    except ExtensionOwnershipError as exc:
        commit_error = exc

    status_after_rejection = txn.status
    hooks_remaining = len(txn._before_commit)
    checksum_after_denial = txn.getExtendedInfo(ARCHIVE_CHECKSUM)
    tamper_blocked = checksum_after_denial == CHECKSUM_VALUE

    # The rejected commit never entered the two-phase protocol; the
    # application follows up with an explicit abort to release resources.
    abort_error = None
    try:
        manager.abort()
    except Exception as exc:  # pragma: no cover - defensive reporting
        abort_error = exc

    return {
        "section": "rejected-commit",
        "commit_error": commit_error,
        "commit_error_type": (
            type(commit_error).__name__ if commit_error is not None else None
        ),
        "commit_error_message": (
            str(commit_error) if commit_error is not None else ""
        ),
        "is_ownership_error": isinstance(
            commit_error, ExtensionOwnershipError
        ),
        "status_after_rejected_commit": status_after_rejection,
        "expected_status_before_abort": Status.ACTIVE,
        "before_commit_hooks_remaining": hooks_remaining,
        "checksum_after_denial": checksum_after_denial,
        "tamper_blocked": tamper_blocked,
        "abort_error": abort_error,
        "archive_log": archive_log,
        "archive_empty": archive_log == [],
        "hook_events": hook_events,
        "archiver_calls": list(archiver.calls),
        "ledger_calls": list(ledger.calls),
        "archiver_state": archiver.state,
        "ledger_state": ledger.state,
        "archiver_delta": archiver.delta,
        "ledger_delta": ledger.delta,
        "archiver_abort_count": archiver.abort_count,
        "ledger_abort_count": ledger.abort_count,
    }


def run_declaration_conflict_check():
    """The declaration-level takeover is rejected as well."""
    txn = TransactionManager(explicit=True).begin()
    txn.declareExtensionField(APP_TRACE, OWNER_APPLICATION, archivable=True)
    error = None
    try:
        txn.declareExtensionField(
            APP_TRACE, OWNER_ARCHIVE, archivable=True
        )
    except ExtensionFieldConflict as exc:
        error = exc
    owner_after = txn.extensionFieldInfo(APP_TRACE).owner
    return {
        "raised_type": type(error).__name__ if error is not None else None,
        "message": str(error) if error is not None else "",
        "owner_after_conflict": owner_after,
    }


def run_full_scenario():
    """Run all three parts and assert the requested observable conditions."""
    success = run_successful_commit()
    rejection = run_rejected_commit()
    conflict = run_declaration_conflict_check()

    expected_archived = {
        APP_TRACE: TRACE_VALUE,
        APP_TENANT: TENANT_VALUE,
        ARCHIVE_CHECKSUM: CHECKSUM_VALUE,
        HOOK_MARKER: "hook-observed-6",
    }

    assert success["approved_matches_archive"], (
        "approved queryable markers do not match the archived payload"
    )
    assert success["archived"] == expected_archived, success["archived"]
    assert success["queried_approved"] == expected_archived
    excluded_names = {item["name"] for item in success["excluded_markers"]}
    assert excluded_names == {APP_UI_HINT, LEDGER_SEQUENCE, LEGACY_CHANNEL}, (
        excluded_names
    )
    assert all(
        item["archivable"] is False for item in success["excluded_markers"]
    )
    assert success["archiver_state"] == 7
    assert success["ledger_state"] == 3
    assert success["archiver_commit_count"] == 1
    assert success["ledger_commit_count"] == 1
    assert success["archiver_calls"] == [
        "tpc_begin",
        "commit",
        "tpc_vote",
        "tpc_finish",
    ]
    assert success["ledger_calls"] == [
        "tpc_begin",
        "commit",
        "tpc_vote",
        "tpc_finish",
    ]
    assert ("read", APP_TRACE, TRACE_VALUE) in success["hook_events"]

    assert rejection["is_ownership_error"], rejection["commit_error"]
    assert rejection["commit_error_type"] == "ExtensionOwnershipError"
    assert ARCHIVE_CHECKSUM in rejection["commit_error_message"]
    assert rejection["status_after_rejected_commit"] == Status.ACTIVE
    assert rejection["before_commit_hooks_remaining"] == 0
    assert rejection["tamper_blocked"] is True
    assert rejection["checksum_after_denial"] == CHECKSUM_VALUE
    assert rejection["abort_error"] is None
    assert rejection["archive_empty"] is True
    assert rejection["archiver_abort_count"] == 1
    assert rejection["ledger_abort_count"] == 1
    assert rejection["archiver_state"] == 0
    assert rejection["ledger_state"] == 0
    assert rejection["archiver_delta"] == 0
    assert rejection["ledger_delta"] == 0

    assert conflict["raised_type"] == "ExtensionFieldConflict"
    assert conflict["owner_after_conflict"] == OWNER_APPLICATION

    return {
        "successful_commit": success,
        "rejected_commit": rejection,
        "declaration_conflict": conflict,
    }


def _format_marker_table(markers):
    lines = []
    header = "    %-20s %-14s %-10s %-18s %s" % (
        "name",
        "owner",
        "archivable",
        "source",
        "value",
    )
    lines.append(header)
    for marker in markers:
        owner = marker["owner"] if marker["owner"] is not None else "<none>"
        value = repr(marker["value"])
        if len(value) > 28:
            value = value[:25] + "..."
        lines.append(
            "    %-20s %-14s %-10s %-18s %s"
            % (
                marker["name"],
                owner,
                str(marker["archivable"]),
                marker["source"],
                value,
            )
        )
    return "\n".join(lines)


def render_report(report):
    success = report["successful_commit"]
    rejection = report["rejected_commit"]
    conflict = report["declaration_conflict"]
    out = []
    out.append("=" * 78)
    out.append("事务扩展字段所有权 — 验收场景")
    out.append("=" * 78)

    out.append("")
    out.append("场景一：两个内存数据管理器（archive-dm / ledger-dm）普通提交")
    out.append("-" * 78)
    out.append("提交阶段归档方看到的全部标记决策表（queryExtensionMarkers）：")
    out.append(_format_marker_table(success["all_markers"]))
    out.append("")
    out.append("获准的可查询标记（approvedExtensionMarkers，归档方查询结果）：")
    for name, value in sorted(success["queried_approved"].items()):
        out.append("    * %-20s = %r" % (name, value))
    out.append("")
    out.append("真正交给存档方的内容（archive 记录 archived_markers）：")
    for name, value in sorted(success["archived"].items()):
        out.append("    - %-20s = %r" % (name, value))
    out.append("")
    out.append(
        "对照结果：获准查询集合 == 实际存档内容 -> %s"
        % success["approved_matches_archive"]
    )
    out.append("未进入存档的字段（本地/旧式未认领，默认不归档）：")
    for item in success["excluded_markers"]:
        owner = item["owner"] if item["owner"] is not None else "<none>"
        out.append(
            "    x %-20s owner=%-14s source=%-14s value=%r"
            % (item["name"], owner, item["source"], item["value"])
        )
    out.append("")
    out.append(
        "两阶段提交调用：archive -> %s" % " -> ".join(success["archiver_calls"])
    )
    out.append(
        "                 ledger  -> %s" % " -> ".join(success["ledger_calls"])
    )
    out.append(
        "提交后内存状态：archive.state=%s（change=7），ledger.state=%s（change=3）"
        % (success["archiver_state"], success["ledger_state"])
    )
    out.append("提交前钩子事件：")
    for event in success["hook_events"]:
        out.append("    - %r" % (event,))

    out.append("")
    out.append("场景二：提交前钩子读写 + 旧式字典接管同名字段被拒")
    out.append("-" * 78)
    for event in rejection["hook_events"]:
        out.append("钩子事件：%r" % (event,))
    out.append("")
    out.append("拒绝类型：%s" % rejection["commit_error_type"])
    out.append("拒绝信息：%s" % rejection["commit_error_message"])
    out.append(
        "拒绝后事务状态：%s（钩子阶段失败，尚未进入两阶段提交）"
        % rejection["status_after_rejected_commit"]
    )
    out.append(
        "钩子注册已消费清空：剩余 before-commit 钩子数 = %s"
        % rejection["before_commit_hooks_remaining"]
    )
    out.append(
        "被接管字段原值保持：%r（篡改被挡在写入口）-> %s"
        % (
            rejection["checksum_after_denial"],
            rejection["tamper_blocked"],
        )
    )
    out.append(
        "随后显式 abort 成功：%s；存档记录数 = %s"
        % (rejection["abort_error"] is None, len(rejection["archive_log"]))
    )
    out.append(
        "资源回滚：archive.abort_count=%s state=%s delta=%s；"
        "ledger.abort_count=%s state=%s delta=%s"
        % (
            rejection["archiver_abort_count"],
            rejection["archiver_state"],
            rejection["archiver_delta"],
            rejection["ledger_abort_count"],
            rejection["ledger_state"],
            rejection["ledger_delta"],
        )
    )
    out.append(
        "归档方调用序列（未进入 2PC，仅收到 abort）：archive=%s；ledger=%s"
        % (
            " -> ".join(rejection["archiver_calls"]),
            " -> ".join(rejection["ledger_calls"]),
        )
    )

    out.append("")
    out.append("附加核对：声明层接管（另一方 declare 同名）")
    out.append("-" * 78)
    out.append("抛出：%s" % conflict["raised_type"])
    out.append("信息：%s" % conflict["message"])
    out.append("冲突后名字所有者仍为：%s" % conflict["owner_after_conflict"])

    out.append("")
    out.append("=" * 78)
    out.append("全部对照断言通过：批准标记与存档一致；旧式入口无法接管；")
    out.append("拒绝导致提交失败、事务回滚且存档为空。")
    out.append("=" * 78)
    return "\n".join(out)


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:  # pragma: no cover
            pass
    report = run_full_scenario()
    print(render_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
