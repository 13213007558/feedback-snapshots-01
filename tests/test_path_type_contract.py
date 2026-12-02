"""Tests for the path-scoped string contract of the config service.

These tests exercise the same scenarios as ``scripts/verify_contract.py``:
anchor aliases shared across paths with different contracts, plain dates
keeping SafeLoader rules, explicit strings being preserved, explicit-tag
conflicts being rejected, multi-document independence and absence of global
resolver mutation.  Runnable with ``python -m unittest`` or pytest.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402
from yaml import SafeLoader  # noqa: E402
from yaml.composer import ComposerError  # noqa: E402

import config_contract as cc  # noqa: E402

CONFIGS = ROOT / "configs"


class ContractConventionTests(unittest.TestCase):
    def test_default_contract_paths_are_explicit(self) -> None:
        self.assertEqual(
            tuple(c.path for c in cc.DEFAULT_CONTRACTS),
            ("release.date_code", "deployments[].date_code"),
        )
        self.assertTrue(all(c.expected is str for c in cc.DEFAULT_CONTRACTS))

    def test_path_pattern_matching_and_canonical_rendering(self) -> None:
        contract = cc.DEFAULT_CONTRACTS[1]
        self.assertTrue(contract.matches(("deployments", 0, "date_code")))
        self.assertTrue(contract.matches(("deployments", 9, "date_code")))
        self.assertFalse(contract.matches(("deployments", "api", "date_code")))
        self.assertEqual(
            cc.parse_path_pattern("deployments[*].date_code"), contract.tokens
        )
        self.assertEqual(
            cc.canonical_path(("deployments", 3, "date_code")),
            "deployments[3].date_code",
        )


class SingleDocumentScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = (CONFIGS / "release_single.yaml").read_text(encoding="utf-8")
        cls.report = cc.validate(cls.text, source_name="release_single.yaml")
        cls.data = cls.report.documents[0].data

    def test_anchor_scalar_keeps_date_type_at_default_path(self) -> None:
        release = self.data["release"]
        self.assertIsInstance(release["date"], dt.date)
        self.assertNotIsInstance(release["date"], dt.datetime)
        self.assertEqual(release["date"], dt.date(2026, 12, 3))

    def test_same_anchor_object_at_contracted_path_is_flagged(self) -> None:
        release = self.data["release"]
        self.assertIs(release["date_code"], release["date"])
        self.assertNotIsInstance(release["date_code"], str)
        paths = [v.path for v in self.report.documents[0].violations]
        self.assertEqual(paths, ["release.date_code", "deployments[1].date_code"])
        first = self.report.documents[0].violations[0]
        self.assertEqual(first.expected, "str")
        self.assertEqual(first.actual, "datetime.date")
        self.assertEqual(first.yaml_tag, "tag:yaml.org,2002:timestamp")
        self.assertEqual((first.line, first.column), (7, 9))

    def test_explicit_strings_and_other_dates_are_preserved(self) -> None:
        release = self.data["release"]
        self.assertEqual(release["version"], "2026.12.03")
        self.assertIsInstance(release["version"], str)
        self.assertEqual(release["revision"], "20261203")
        self.assertIsInstance(release["revision"], str)
        self.assertIsInstance(release["issued_at"], dt.datetime)
        self.assertIsNotNone(release["issued_at"].tzinfo)
        self.assertEqual(self.data["deployments"][0]["date_code"], "2026-12-03")
        self.assertIsInstance(self.data["deployments"][0]["date_code"], str)
        self.assertIsInstance(self.data["deployments"][1]["date_code"], dt.date)

    def test_strict_load_raises_with_all_paths(self) -> None:
        with self.assertRaises(cc.ContractTypeError) as ctx:
            cc.load(self.text, source_name="release_single.yaml")
        self.assertEqual(
            [v.path for v in ctx.exception.violations],
            ["release.date_code", "deployments[1].date_code"],
        )


class SharedDateStylePairTests(unittest.TestCase):
    def test_explicit_quoted_string_config_is_accepted(self) -> None:
        data = cc.load_file(CONFIGS / "case_string.yaml")
        self.assertIsInstance(data["release"]["date"], dt.date)
        self.assertEqual(data["release"]["date_code"], "2026-12-03")
        self.assertIsInstance(data["release"]["date_code"], str)
        self.assertIsInstance(data["deployments"][0]["date_code"], str)

    def test_explicit_timestamp_conflict_is_rejected_at_path(self) -> None:
        text = (CONFIGS / "case_conflict.yaml").read_text(encoding="utf-8")
        report = cc.validate(text, source_name="case_conflict.yaml")
        self.assertEqual(len(report.violations()), 1)
        violation = report.violations()[0]
        self.assertEqual(violation.path, "release.date_code")
        self.assertEqual((violation.expected, violation.actual), ("str", "datetime.date"))
        self.assertEqual(violation.yaml_tag, "tag:yaml.org,2002:timestamp")
        self.assertEqual((violation.line, violation.column), (7, 14))
        self.assertEqual(report.documents[0].data["release"]["date_code"], dt.date(2026, 12, 3))
        with self.assertRaises(cc.ContractTypeError):
            cc.load_file(CONFIGS / "case_conflict.yaml")
        # Contract-free safe loading still works and keeps the date type.
        plain = yaml.safe_load(text)
        self.assertIsInstance(plain["release"]["date_code"], dt.date)


class MultiDocumentScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = (CONFIGS / "release_stream.yaml").read_text(encoding="utf-8")
        cls.report = cc.validate(cls.text, source_name="release_stream.yaml")

    def test_four_documents_are_independent(self) -> None:
        self.assertEqual(len(self.report.documents), 4)
        self.assertEqual(
            [doc.ok for doc in self.report.documents],
            [False, True, False, False],
        )
        self.assertEqual(
            [(v.document, v.path) for v in self.report.violations()],
            [(0, "release.date_code"), (2, "release.date_code"), (3, "release.date_code")],
        )

    def test_cross_path_anchor_contracts_per_path(self) -> None:
        doc0 = self.report.documents[0].data
        self.assertIs(doc0["release"]["date_code"], doc0["release"]["date"])
        self.assertEqual(doc0["release"]["date"], dt.date(2026, 12, 3))
        self.assertEqual(self.report.documents[0].violations[0].path, "release.date_code")

    def test_all_string_document_passes(self) -> None:
        doc1 = self.report.documents[1]
        self.assertTrue(doc1.ok)
        self.assertIsInstance(doc1.data["release"]["date"], dt.date)
        self.assertEqual(doc1.data["release"]["date_code"], "2026-12-03")
        self.assertIsInstance(doc1.data["release"]["date_code"], str)
        self.assertEqual(doc1.data["deployments"][1]["date_code"], "20261203-rc1")

    def test_explicit_conflict_document_location(self) -> None:
        doc2 = self.report.documents[2]
        self.assertEqual(len(doc2.violations), 1)
        self.assertEqual((doc2.violations[0].line, doc2.violations[0].column), (30, 14))
        self.assertIsInstance(doc2.data["release"]["date_code"], dt.date)
        self.assertIsInstance(doc2.data["deployments"][0]["date_code"], str)

    def test_anchor_name_reuse_does_not_leak_between_documents(self) -> None:
        doc3 = self.report.documents[3].data
        self.assertEqual(doc3["release"]["date"], dt.date(2027, 6, 1))
        self.assertIs(doc3["release"]["date_code"], doc3["release"]["date"])

    def test_strict_load_all_aggregates_and_single_entry_rejects_stream(self) -> None:
        with self.assertRaises(cc.ContractTypeError) as ctx:
            cc.load_all(self.text)
        self.assertEqual({v.document for v in ctx.exception.violations}, {0, 2, 3})
        self.assertIsNotNone(ctx.exception.report)
        with self.assertRaises(ComposerError):
            cc.load(self.text)

    def test_fully_valid_stream_loads_all(self) -> None:
        stream = (
            '---\nrelease:\n  date_code: "2026-12-03"\n'
            '---\nrelease:\n  date_code: !!str 2026-12-03\n'
        )
        self.assertEqual(
            cc.load_all(stream),
            [{"release": {"date_code": "2026-12-03"}},
             {"release": {"date_code": "2026-12-03"}}],
        )

    def test_empty_stream_semantics_match_safe_load(self) -> None:
        self.assertIsNone(cc.load(""))
        self.assertEqual(cc.load_all(""), [])
        self.assertEqual(cc.validate("").documents, [])


class GlobalResolutionTests(unittest.TestCase):
    def test_contract_calls_do_not_mutate_global_tables(self) -> None:
        resolvers_before = copy.deepcopy(SafeLoader.yaml_implicit_resolvers)
        constructors_before = dict(SafeLoader.yaml_constructors)
        resolver_dict = SafeLoader.yaml_implicit_resolvers
        constructor_dict = SafeLoader.yaml_constructors

        cc.load_file(CONFIGS / "case_string.yaml")
        with self.assertRaises(cc.ContractTypeError):
            cc.load_file(CONFIGS / "case_conflict.yaml")
        list(yaml.safe_load_all((CONFIGS / "release_stream.yaml").read_text(encoding="utf-8")))

        self.assertEqual(SafeLoader.yaml_implicit_resolvers, resolvers_before)
        self.assertEqual(dict(SafeLoader.yaml_constructors), constructors_before)
        self.assertIs(SafeLoader.yaml_implicit_resolvers, resolver_dict)
        self.assertIs(SafeLoader.yaml_constructors, constructor_dict)
        probe = yaml.safe_load("d: 2026-12-03\nq: \"2026-12-03\"\n")
        self.assertIsInstance(probe["d"], dt.date)
        self.assertIsInstance(probe["q"], str)

    def test_custom_contract_is_path_scoped(self) -> None:
        contracts = (cc.PathTypeContract("release.count", int),)
        report = cc.validate("release:\n  count: 3\n", contracts=contracts)
        self.assertTrue(report.ok)
        bad = cc.validate("release:\n  count: \"3\"\n", contracts=contracts)
        self.assertFalse(bad.ok)
        self.assertEqual(bad.violations()[0].path, "release.count")
        self.assertEqual((bad.violations()[0].expected, bad.violations()[0].actual),
                         ("int", "str"))


class CliTests(unittest.TestCase):
    def _run_cli(self, *args: str, json_output: bool = False) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        cmd = [sys.executable, "-m", "config_contract", "check", *args]
        if json_output:
            cmd.append("--json")
        return subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)

    def test_cli_gate_exit_codes_and_json(self) -> None:
        ok = self._run_cli(str(CONFIGS / "case_string.yaml"))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        bad = self._run_cli(str(CONFIGS / "case_conflict.yaml"), json_output=True)
        self.assertEqual(bad.returncode, 1)
        payload = json.loads(bad.stdout)
        violation = payload[0]["documents"][0]["violations"][0]
        self.assertEqual(violation["path"], "release.date_code")
        self.assertEqual(violation["actual"], "datetime.date")
        self.assertEqual(violation["line"], 7)

    def test_cli_set_of_files_reports_document_index(self) -> None:
        result = self._run_cli(
            str(CONFIGS / "case_string.yaml"),
            str(CONFIGS / "release_stream.yaml"),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("release_stream.yaml#document[0]", result.stdout)
        self.assertIn("release_stream.yaml#document[1]", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
