############################################################################
#
# Copyright (c) 2026 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE
#
############################################################################
"""Tests for transaction extension field ownership.

Covers the ownership registry and enforcing extension dictionary, the
public ``ITransaction`` query/export API, every legacy dictionary write
entry, and the end-to-end two-data-manager acceptance scenario.
"""

import contextlib
import copy
import io
import json
import pickle
import unittest

from zope.interface.verify import verifyObject

from transaction import Transaction
from transaction._extension import ExtensionMarker
from transaction._extension import OwnedExtensionDict
from transaction._transaction import Status
from transaction.interfaces import ExtensionFieldConflict
from transaction.interfaces import ExtensionOwnershipError
from transaction.interfaces import ITransaction
from transaction.interfaces import TransactionError
from transaction.interfaces import TransactionFailedError
from transaction.tests import extension_ownership_scenario as scenario
from transaction.tests.extension_ownership_scenario import MarkerDataManager


class ExtensionOwnershipTests(unittest.TestCase):

    def _make(self):
        return Transaction()

    def test_extension_is_enforcing_dict_and_legacy_alias(self):
        txn = self._make()
        self.assertIsInstance(txn.extension, OwnedExtensionDict)
        self.assertEqual(txn.extension, {})
        self.assertIs(txn._extension, txn.extension)
        verifyObject(ITransaction, txn)

    def test_legacy_dict_entry_is_unclaimed_and_not_archivable(self):
        txn = self._make()
        txn.extension["legacy"] = "v"
        self.assertEqual(txn.extension["legacy"], "v")
        markers = txn.queryExtensionMarkers()
        self.assertEqual(len(markers), 1)
        marker = markers[0]
        self.assertIsInstance(marker, ExtensionMarker)
        self.assertEqual(
            (
                marker.name,
                marker.value,
                marker.owner,
                marker.archivable,
                marker.source,
            ),
            ("legacy", "v", None, False, "legacy-dict"),
        )
        self.assertEqual(txn.approvedExtensionMarkers(), [])
        self.assertEqual(txn.archivableExtension(), {})
        info = txn.extensionFieldInfo("legacy")
        self.assertIsNone(info.owner)
        self.assertFalse(info.archivable)
        self.assertIsNone(txn.extensionFieldInfo("missing"))

    def test_declare_and_attributed_write(self):
        txn = self._make()
        field = txn.declareExtensionField("a", "app", archivable=True)
        self.assertEqual(field.name, "a")
        self.assertEqual(field.owner, "app")
        self.assertTrue(field.archivable)
        txn.setExtendedInfo("a", 1, owner="app")
        self.assertEqual(txn.getExtendedInfo("a"), 1)
        self.assertIsNone(txn.getExtendedInfo("missing"))
        self.assertEqual(
            txn.getExtendedInfo("missing", "default"), "default"
        )
        approved = txn.approvedExtensionMarkers()
        self.assertEqual([marker.name for marker in approved], ["a"])
        self.assertEqual(approved[0].value, 1)
        self.assertEqual(txn.archivableExtension(), {"a": 1})

    def test_declare_defaults_non_archivable_and_query_filters(self):
        txn = self._make()
        txn.declareExtensionField("a", "app")
        txn.setExtendedInfo("a", 1, owner="app")
        self.assertEqual(txn.archivableExtension(), {})
        self.assertEqual(
            [m.name for m in txn.queryExtensionMarkers(archivable=False)],
            ["a"],
        )
        self.assertEqual(
            [m.name for m in txn.queryExtensionMarkers(owner="app")],
            ["a"],
        )
        self.assertEqual(txn.queryExtensionMarkers(owner="other"), [])
        self.assertEqual(
            txn.queryExtensionMarkers(owner="app", archivable=True), []
        )

    def test_declare_conflict_rejected_and_owner_unchanged(self):
        txn = self._make()
        txn.declareExtensionField("a", "app", archivable=True)
        with self.assertRaises(ExtensionFieldConflict):
            txn.declareExtensionField("a", "archive", archivable=True)
        self.assertEqual(txn.extensionFieldInfo("a").owner, "app")
        # Same owner re-declaration is idempotent and updates policy.
        txn.declareExtensionField("a", "app", archivable=False)
        self.assertFalse(txn.extensionFieldInfo("a").archivable)
        txn.declareExtensionField("a", "app", archivable=True)
        self.assertTrue(txn.extensionFieldInfo("a").archivable)

    def test_attributed_write_requires_matching_declared_owner(self):
        txn = self._make()
        txn.declareExtensionField("a", "app")
        txn.setExtendedInfo("a", "ok", owner="app")
        with self.assertRaises(ExtensionOwnershipError):
            txn.setExtendedInfo("a", "bad", owner="archive")
        self.assertEqual(txn.extension["a"], "ok")
        with self.assertRaises(ExtensionOwnershipError):
            txn.setExtendedInfo("missing", 1, owner="app")

    def test_legacy_dict_write_to_declared_name_rejected(self):
        txn = self._make()
        txn.declareExtensionField("a", "app", archivable=True)
        txn.setExtendedInfo("a", "ok", owner="app")
        with self.assertRaises(ExtensionOwnershipError):
            txn.extension["a"] = "hack"
        self.assertEqual(txn.extension["a"], "ok")
        with self.assertRaises(ExtensionOwnershipError):
            txn.extension.update({"a": "hack2"})
        # setdefault on an existing key is a read-only no-op...
        self.assertEqual(txn.extension.setdefault("a", "hack3"), "ok")
        # ...but a legacy setdefault that would insert into a declared but
        # not yet valued name is adjudicated and rejected.
        txn.declareExtensionField("b", "app", archivable=True)
        with self.assertRaises(ExtensionOwnershipError):
            txn.extension.setdefault("b", "hack4")
        self.assertNotIn("b", txn.extension)
        self.assertEqual(txn.extension["a"], "ok")

    def test_legacy_delete_of_declared_name_rejected(self):
        txn = self._make()
        txn.declareExtensionField("a", "app")
        txn.setExtendedInfo("a", 1, owner="app")
        with self.assertRaises(ExtensionOwnershipError):
            del txn.extension["a"]
        self.assertIn("a", txn.extension)

    def test_owner_view_attributes_and_enforces_writes(self):
        txn = self._make()
        txn.declareExtensionField("a", "app")
        view = txn.extensionView("app")
        view["a"] = "v"
        self.assertEqual(view["a"], "v")
        self.assertEqual(len(view), 1)
        self.assertIn("a", view)
        self.assertEqual(list(view), ["a"])
        wrong_view = txn.extensionView("other")
        with self.assertRaises(ExtensionOwnershipError):
            wrong_view["a"] = "x"
        with self.assertRaises(ExtensionOwnershipError):
            del wrong_view["a"]
        del view["a"]
        self.assertNotIn("a", txn.extension)

    def test_bulk_extension_replacement_adjudicated(self):
        txn = self._make()
        # The legacy ``_extension = {...}`` entry keeps working and the
        # supplied entries are brought into the ownership decision.
        txn._extension = dict(baz="spam")
        txn.setExtendedInfo("frob", "qux")
        self.assertEqual(
            txn.extension, {"baz": "spam", "frob": "qux"}
        )
        self.assertEqual(
            txn.extensionFieldInfo("baz").source, "legacy-dict"
        )

        txn.declareExtensionField("owned", "app", archivable=True)
        txn.setExtendedInfo("owned", "keep", owner="app")
        before = dict(txn.extension)
        with self.assertRaises(ExtensionOwnershipError):
            txn._extension = {"owned": "takeover", "new": 1}
        # The failed bulk assignment leaves the previous mapping intact.
        self.assertEqual(dict(txn.extension), before)

        # Direct assignment of the public ``extension`` attribute is
        # governed by the same coercion.
        txn.extension = {"direct": "x"}
        self.assertIsInstance(txn.extension, OwnedExtensionDict)
        self.assertEqual(txn.extension["direct"], "x")

    def test_declaration_adopts_existing_legacy_entry(self):
        txn = self._make()
        txn.extension["legacy.a"] = 1
        field = txn.declareExtensionField(
            "legacy.a", "app", archivable=True
        )
        self.assertEqual(field.source, "declared+legacy")
        self.assertEqual(txn.archivableExtension(), {"legacy.a": 1})
        with self.assertRaises(ExtensionOwnershipError):
            txn.extension["legacy.a"] = 2
        txn.setExtendedInfo("legacy.a", 2, owner="app")
        self.assertEqual(txn.archivableExtension(), {"legacy.a": 2})

    def test_archivable_projection_is_an_independent_snapshot(self):
        txn = self._make()
        txn.declareExtensionField("a", "app", archivable=True)
        txn.setExtendedInfo("a", {"n": 1}, owner="app")
        payload = txn.archivableExtension()
        txn.setExtendedInfo("a", {"n": 2}, owner="app")
        self.assertEqual(payload, {"a": {"n": 1}})

    def test_extension_dict_json_pickle_and_copy_compatible(self):
        txn = self._make()
        txn.extension["legacy"] = "v"
        txn.declareExtensionField("a", "app", archivable=True)
        txn.setExtendedInfo("a", [1, 2], owner="app")

        self.assertEqual(
            json.loads(json.dumps(txn.extension)),
            {"legacy": "v", "a": [1, 2]},
        )

        restored = pickle.loads(pickle.dumps(txn.extension))
        self.assertEqual(dict(restored), dict(txn.extension))
        self.assertEqual(
            restored._ownership_registry.get("a").owner, "app"
        )
        with self.assertRaises(ExtensionOwnershipError):
            restored["a"] = "hack"

        cloned = copy.deepcopy(txn.extension)
        self.assertEqual(dict(cloned), dict(txn.extension))
        self.assertEqual(
            cloned._ownership_registry.get("a").owner, "app"
        )
        copied = copy.copy(txn.extension)
        self.assertEqual(dict(copied), dict(txn.extension))
        self.assertIs(
            copied._ownership_registry, txn._extension_ownership
        )

    def test_public_exception_exports_and_hierarchy(self):
        import transaction

        self.assertIs(
            transaction.ExtensionOwnershipError, ExtensionOwnershipError
        )
        self.assertIs(
            transaction.ExtensionFieldConflict, ExtensionFieldConflict
        )
        self.assertTrue(
            issubclass(ExtensionOwnershipError, TransactionError)
        )
        self.assertTrue(
            issubclass(ExtensionFieldConflict, ExtensionOwnershipError)
        )

    def test_registry_introspection_and_record_helpers(self):
        from transaction._extension import ExtensionField
        from transaction._extension import ExtensionOwnershipRegistry

        registry = ExtensionOwnershipRegistry()
        record = registry.declare("a", "app", archivable=True)
        registry.declare("b", "app", archivable=False)
        registry.note_legacy_write("legacy")

        self.assertEqual(registry.names(), ["a", "b"])
        self.assertEqual(
            [item.name for item in registry.records()], ["a", "b"]
        )
        self.assertTrue(registry.is_archivable("a"))
        self.assertFalse(registry.is_archivable("b"))
        self.assertFalse(registry.is_archivable("missing"))
        self.assertEqual(
            registry.classify("a"), ("app", True, "declared")
        )
        self.assertEqual(
            registry.classify("legacy"), (None, False, "legacy-dict")
        )
        # Unknown keys fall back to the unclaimed legacy classification.
        self.assertEqual(
            registry.classify("unseen"), (None, False, "legacy-dict")
        )

        marker = record.marker("value")
        self.assertIsInstance(marker, ExtensionMarker)
        self.assertEqual(
            marker,
            ExtensionMarker("a", "value", "app", True, "declared"),
        )
        self.assertIn("ExtensionField", repr(record))
        self.assertEqual(record, ExtensionField("a", "app", True))
        self.assertNotEqual(record, object())

    def test_dict_construction_update_setdefault_and_legacy_delete(self):
        from transaction._extension import ExtensionOwnershipRegistry

        registry = ExtensionOwnershipRegistry()
        mapping = OwnedExtensionDict(registry, {"x": 1}, y=2)
        self.assertEqual(dict(mapping), {"x": 1, "y": 2})

        mapping.update([("z", 3)])
        mapping.update({"w": 4})
        self.assertEqual(
            dict(mapping), {"x": 1, "y": 2, "z": 3, "w": 4}
        )
        with self.assertRaises(TypeError):
            mapping.update({"a": 1}, {"b": 2})

        self.assertEqual(mapping.setdefault("new", 5), 5)
        self.assertEqual(mapping["new"], 5)
        self.assertEqual(mapping.setdefault("x", 99), 1)

        del mapping["x"]
        self.assertNotIn("x", mapping)
        self.assertIn("x", registry._legacy_names)

        view_repr = repr(Transaction().extensionView("app"))
        self.assertIn("app", view_repr)


class AcceptanceScenarioTests(unittest.TestCase):

    def test_full_acceptance_scenario(self):
        report = scenario.run_full_scenario()  # asserts invariants itself
        success = report["successful_commit"]
        rejection = report["rejected_commit"]
        conflict = report["declaration_conflict"]

        self.assertTrue(success["approved_matches_archive"])
        self.assertEqual(
            set(success["archived"]),
            {
                scenario.APP_TRACE,
                scenario.APP_TENANT,
                scenario.ARCHIVE_CHECKSUM,
                scenario.HOOK_MARKER,
            },
        )
        self.assertEqual(
            success["archived"],
            {
                scenario.APP_TRACE: scenario.TRACE_VALUE,
                scenario.APP_TENANT: scenario.TENANT_VALUE,
                scenario.ARCHIVE_CHECKSUM: scenario.CHECKSUM_VALUE,
                scenario.HOOK_MARKER: "hook-observed-6",
            },
        )
        self.assertEqual(
            {item["name"] for item in success["excluded_markers"]},
            {
                scenario.APP_UI_HINT,
                scenario.LEDGER_SEQUENCE,
                scenario.LEGACY_CHANNEL,
            },
        )
        self.assertEqual(success["archiver_state"], 7)
        self.assertEqual(success["ledger_state"], 3)
        self.assertEqual(
            success["archiver_calls"],
            ["tpc_begin", "commit", "tpc_vote", "tpc_finish"],
        )

        self.assertTrue(rejection["is_ownership_error"])
        self.assertEqual(
            rejection["commit_error_type"], "ExtensionOwnershipError"
        )
        self.assertIn(
            scenario.ARCHIVE_CHECKSUM, rejection["commit_error_message"]
        )
        self.assertEqual(
            rejection["status_after_rejected_commit"], Status.ACTIVE
        )
        self.assertEqual(rejection["before_commit_hooks_remaining"], 0)
        self.assertTrue(rejection["tamper_blocked"])
        self.assertEqual(
            rejection["checksum_after_denial"], scenario.CHECKSUM_VALUE
        )
        self.assertIsNone(rejection["abort_error"])
        self.assertTrue(rejection["archive_empty"])
        self.assertEqual(rejection["archiver_abort_count"], 1)
        self.assertEqual(rejection["ledger_abort_count"], 1)
        self.assertEqual(rejection["archiver_state"], 0)
        self.assertEqual(rejection["ledger_state"], 0)

        self.assertEqual(
            conflict["raised_type"], "ExtensionFieldConflict"
        )
        self.assertEqual(
            conflict["owner_after_conflict"], scenario.OWNER_APPLICATION
        )

    def test_scenario_main_prints_comparison_report(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            return_code = scenario.main()
        self.assertEqual(return_code, 0)
        text = buffer.getvalue()
        self.assertIn("获准的可查询标记", text)
        self.assertIn("真正交给存档方的内容", text)
        self.assertIn("ExtensionOwnershipError", text)
        self.assertIn("ExtensionFieldConflict", text)
        self.assertIn("全部对照断言通过", text)


class CommitFailureOutcomeTests(unittest.TestCase):

    def test_vote_rejection_marks_commit_failed_and_cleans_resources(self):
        from transaction._manager import TransactionManager

        class RejectingArchiveDM(MarkerDataManager):

            def tpc_vote(self, transaction):
                self.calls.append("tpc_vote")
                self.phase = "tpc_vote"
                self.state += self.delta
                raise ExtensionOwnershipError(
                    "archiver votes no: unapproved marker in payload"
                )

        manager = TransactionManager(explicit=True)
        txn = manager.begin()
        good = MarkerDataManager("ledger-dm", "1-good")
        bad = RejectingArchiveDM("archive-dm", "2-bad")
        good.join(txn)
        bad.join(txn)
        good.change(2)
        bad.change(4)
        txn.declareExtensionField("x", "app", archivable=False)
        txn.setExtendedInfo("x", 1, owner="app")

        with self.assertRaises(ExtensionOwnershipError):
            manager.commit()
        self.assertEqual(txn.status, Status.COMMITFAILED)

        # A transaction that suffered a commit failure cannot be reused.
        with self.assertRaises(TransactionFailedError):
            txn.commit()

        # Two-phase cleanup ran: the voted good manager gets tpc_abort;
        # the voting manager is aborted and then tpc-aborted.
        self.assertIn("tpc_abort", good.calls)
        self.assertIn("abort", bad.calls)
        self.assertIn("tpc_abort", bad.calls)
        self.assertEqual(good.state, 0)
        self.assertEqual(bad.state, 0)

        # The expected follow-up is an explicit abort, which frees the
        # transaction from its manager.
        txn.abort()
        self.assertIsNone(manager._txn)
