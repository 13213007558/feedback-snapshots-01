# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for delivery-usage labeling and usage-policy candidate selection."""

import json
import sys
import unittest
from pathlib import Path

import securesystemslib.formats

from in_toto import runlib
from in_toto.models.layout import Layout, Step
from in_toto.models.link import USAGE_DRILL, USAGE_FORMAL, Link
from in_toto.models.metadata import Metadata, Metablock
from in_toto.usage_policy import (
    UsagePolicy,
    build_archive,
    evaluate_candidate,
    main as usage_policy_main,
    select_for_step,
    stage_selected,
)
from in_toto.verifylib import in_toto_verify
from tests.common import SignerStore, TmpDirMixin


def _signed_link_file(path, *, name="release", usage=None, signer=None,
                     return_value=0, command=None):
    """Create a signed Metablock containing a Link and dump it to path."""
    link = Link(
        name=name,
        materials={},
        products={},
        byproducts={"stdout": "", "stderr": "", "return-value": return_value},
        command=command or [sys.executable, "-c", "pass"],
        environment={},
        usage=usage,
    )
    metadata = Metablock(signed=link)
    if signer is not None:
        metadata.create_signature(signer)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    metadata.dump(str(path))
    return path


class TestLinkUsageField(unittest.TestCase):
    """The optional usage field is validated and stays backward compatible."""

    def test_usage_defaults_to_none_and_round_trips(self):
        link = Link(name="step", materials={}, products={}, byproducts={},
                    command=[])
        self.assertIsNone(link.usage)

        legacy_data = {
            "_type": "link",
            "name": "step",
            "materials": {},
            "products": {},
            "byproducts": {},
            "command": [],
            "environment": {},
        }
        self.assertIsNone(Link.read(legacy_data).usage)

        tagged = Link(name="step", materials={}, products={}, byproducts={},
                      command=[], usage=USAGE_FORMAL)
        self.assertEqual(tagged.usage, "formal")

        tagged_data = dict(legacy_data, usage=USAGE_DRILL)
        self.assertEqual(Link.read(tagged_data).usage, USAGE_DRILL)

    def test_invalid_usage_rejected(self):
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            Link(name="step", materials={}, products={}, byproducts={},
                 command=[], usage="bad label!")

    def test_unset_usage_keeps_legacy_signable_bytes(self):
        """Signable bytes for usage=None equal the pre-usage field set."""
        legacy_dict = {
            "_type": "link",
            "name": "release",
            "materials": {},
            "products": {},
            "byproducts": {},
            "command": ["echo", "ok"],
            "environment": {},
        }
        link = Link(**legacy_dict)
        expected = securesystemslib.formats.encode_canonical(
            legacy_dict
        ).encode("UTF-8")
        self.assertEqual(link.signable_bytes, expected)

        # A genuine legacy file (no usage key) signed with the ed25519 test
        # key must still verify through the current metadata entry point.
        signature = SignerStore.ed25519.sign(expected)
        legacy_metadata = Metablock.from_dict(
            {"signatures": [signature.to_dict()], "signed": legacy_dict}
        )
        legacy_metadata.verify_signature(SignerStore.ed25519_pub)


class TestGenerationStampsUsage(TmpDirMixin, unittest.TestCase):
    """Generation stage isolates mock drills from formal runs."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def test_in_toto_mock_defaults_to_drill_usage(self):
        metadata = runlib.in_toto_mock(
            "mock-step", [sys.executable, "-c", "print('drill')"]
        )
        link = metadata.get_payload()
        self.assertEqual(link.usage, USAGE_DRILL)
        self.assertTrue(Path("mock-step.link").exists())

        loaded = Metadata.load("mock-step.link")
        self.assertEqual(loaded.get_payload().usage, USAGE_DRILL)

    def test_in_toto_run_accepts_formal_usage(self):
        metadata = runlib.in_toto_run(
            "formal-step",
            None,
            None,
            [sys.executable, "-c", "pass"],
            usage=USAGE_FORMAL,
        )
        self.assertEqual(metadata.get_payload().usage, USAGE_FORMAL)

    def test_in_toto_run_rejects_bad_usage(self):
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            runlib.in_toto_run(
                "bad-step", None, None,
                [sys.executable, "-c", "pass"], usage="not a label",
            )


class TestUsagePolicySelection(TmpDirMixin, unittest.TestCase):
    """Archive order independent selection with an explicit policy."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()
        cls.func_signer = SignerStore.ed25519
        cls.func_pub = SignerStore.ed25519_pub
        cls.legacy_signer = SignerStore.rsa
        cls.func_keyid = cls.func_pub["keyid"]

        cls.layout = Layout(
            steps=[
                Step(
                    name="release",
                    pubkeys=[cls.func_keyid],
                    threshold=1,
                    expected_command=[],
                    expected_materials=[],
                    expected_products=[],
                )
            ],
            inspect=[],
            keys={cls.func_keyid: cls.func_pub},
        )

        sources = Path("sources")
        cls.formal = _signed_link_file(
            sources / "formal.link", usage=USAGE_FORMAL,
            signer=cls.func_signer,
        )
        cls.drill_a = _signed_link_file(
            sources / "drill-a.link", usage=USAGE_DRILL,
            signer=cls.func_signer,
        )
        cls.drill_b = _signed_link_file(
            sources / "drill-b.link", usage=USAGE_DRILL,
            signer=cls.func_signer,
        )
        # Old record: no usage field and signed by an unregistered key.
        cls.legacy = _signed_link_file(
            sources / "legacy.link", usage=None, signer=cls.legacy_signer
        )
        legacy_data = json.loads(cls.legacy.read_text(encoding="utf-8"))
        legacy_data["signed"].pop("usage", None)
        cls.legacy.write_text(
            json.dumps(legacy_data, sort_keys=True), encoding="utf-8"
        )

        cls.entries = [
            {"record_id": "formal", "role": "formal", "source": cls.formal},
            {"record_id": "drill-a", "role": "drill-a", "source": cls.drill_a},
            {"record_id": "drill-b", "role": "drill-b", "source": cls.drill_b},
            {"record_id": "legacy", "role": "legacy", "source": cls.legacy},
        ]
        cls.order_gen = ["formal", "drill-a", "drill-b", "legacy"]
        cls.order_rev = ["legacy", "drill-b", "drill-a", "formal"]
        build_archive("archive-gen", cls.entries, cls.order_gen)
        build_archive("archive-rev", cls.entries, cls.order_rev)

        layout_metadata = Metablock(signed=cls.layout)
        layout_metadata.create_signature(cls.func_signer)
        cls.layout_path = Path("test-layout.layout")
        layout_metadata.dump(str(cls.layout_path))

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def _decision(self, archive):
        return select_for_step(
            archive, "release", policy=UsagePolicy(), layout=self.layout
        )

    def test_selects_only_formal_in_both_orders(self):
        gen = self._decision("archive-gen")
        rev = self._decision("archive-rev")

        self.assertEqual(len(gen.candidates), 4)
        self.assertEqual(len(rev.candidates), 4)
        self.assertEqual(
            [c.archived_name.split("__")[1] for c in gen.selected], ["formal"]
        )
        self.assertEqual(
            [c.archived_name.split("__")[1] for c in rev.selected], ["formal"]
        )
        self.assertEqual(gen.selected[0].sha256, rev.selected[0].sha256)

        by_id_gen = {
            c.archived_name.split("__")[1]: c for c in gen.candidates
        }
        formal = by_id_gen["formal"]
        self.assertTrue(formal.accepted)
        self.assertEqual(formal.signature_verified_keyid, self.func_keyid)
        self.assertTrue(formal.source_registered)

        for drill_id in ("drill-a", "drill-b"):
            evaluation = by_id_gen[drill_id]
            self.assertFalse(evaluation.accepted)
            self.assertEqual(evaluation.usage, USAGE_DRILL)
            # Drills are validly signed by the registered key; usage is the
            # discriminator, not cryptographic trust.
            self.assertEqual(
                evaluation.signature_verified_keyid, self.func_keyid
            )
            self.assertTrue(evaluation.source_registered)
            self.assertTrue(
                any("outside allowed usages" in reason
                    for reason in evaluation.reasons)
            )

        legacy = by_id_gen["legacy"]
        self.assertFalse(legacy.accepted)
        self.assertIsNone(legacy.usage)
        self.assertFalse(legacy.source_registered)
        self.assertTrue(any("no usage field" in r for r in legacy.reasons))

    def test_stage_selected_is_consumable_by_real_verifier(self):
        decision = self._decision("archive-gen")
        staged = stage_selected(decision, "staged")
        canonical = Path("staged") / f"release.{self.func_keyid[:8]}.link"
        self.assertEqual(staged, [str(canonical)])
        self.assertTrue(canonical.exists())

        # Run the actual verifier library entry against the staged link.
        layout_metadata = Metadata.load(str(self.layout_path))
        summary = in_toto_verify(
            layout_metadata,
            {self.func_keyid: self.func_pub},
            link_dir_path="staged",
            persist_inspection_links=False,
        )
        self.assertEqual(summary.name, "")

    def test_allow_untagged_without_trust_check_selects_legacy(self):
        policy = UsagePolicy.create(
            allowed_usages=(USAGE_FORMAL,),
            allow_untagged=True,
            verify_signatures=False,
        )
        evaluation = evaluate_candidate(
            self.legacy,
            step_name="release",
            policy=policy,
            layout=None,
        )
        self.assertTrue(evaluation.accepted)

    def test_cli_select_entry_point(self):
        rc = usage_policy_main(
            [
                "select",
                "--archive",
                "archive-rev",
                "--step",
                "release",
                "--layout",
                str(self.layout_path),
                "--allowed-usage",
                "formal",
            ]
        )
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
