# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import pytest

from packaging.errors import ExceptionGroup
from packaging.metadata import InvalidMetadata, Metadata
from packaging.mirror import (
    MetadataState,
    MirrorArtifact,
    MirrorTarget,
    RejectionReason,
    _format_metadata_error,
    cpython_mirror_tag_order,
    rank_mirror_candidates,
)
from packaging.specifiers import SpecifierSet
from packaging.tags import Tag
from packaging.version import Version

LINUX_PLATFORMS = ("manylinux_2_17_x86_64", "manylinux2014_x86_64", "linux_x86_64")

TOP_GIL = "mirrordemo-2.0.0-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
TOP_THREADED = (
    "mirrordemo-2.1.0-cp313-cp313t-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
)
PURE = "mirrordemo-1.9.0-py3-none-any.whl"
ABI3_PENDING = "mirrordemo-1.7.0-cp313-abi3-manylinux_2_17_x86_64.whl"


def metadata(
    name: str = "mirrordemo",
    version: str = "1.0.0",
    requires_python: str | None = None,
    *,
    metadata_version: str = "2.4",
) -> Metadata:
    lines = [
        f"Metadata-Version: {metadata_version}",
        f"Name: {name}",
        f"Version: {version}",
    ]
    if requires_python is not None:
        lines.append(f"Requires-Python: {requires_python}")
    lines.append("")
    return Metadata.from_email("\n".join(lines))


def regular_target() -> MirrorTarget:
    return MirrorTarget.for_cpython("regular-3.13", "3.13", platforms=LINUX_PLATFORMS)


def threaded_target() -> MirrorTarget:
    return MirrorTarget.for_cpython(
        "threaded-3.13", "3.13", free_threaded=True, platforms=LINUX_PLATFORMS
    )


class TestCpythonMirrorTagOrder:
    def test_regular_order_is_specific_first_and_pure_last(self) -> None:
        tags = cpython_mirror_tag_order((3, 13), platforms=LINUX_PLATFORMS)
        assert tags[0] == Tag("cp313", "cp313", "manylinux_2_17_x86_64")
        assert tags[1] == Tag("cp313", "cp313", "manylinux2014_x86_64")
        assert Tag("cp313", "abi3", "manylinux_2_17_x86_64") in tags
        assert Tag("cp313", "abi3t", "manylinux_2_17_x86_64") not in tags
        assert Tag("py3", "none", "any") in tags
        assert tags[-1] == Tag("py30", "none", "any")
        # Deduplicated and ordered.
        assert len(tags) == len(set(tags))

    def test_free_threaded_order_uses_threaded_abi_and_abi3t(self) -> None:
        tags = cpython_mirror_tag_order(
            (3, 13), free_threaded=True, platforms=LINUX_PLATFORMS
        )
        assert tags[0] == Tag("cp313", "cp313t", "manylinux_2_17_x86_64")
        assert Tag("cp313", "cp313", "manylinux_2_17_x86_64") not in tags
        assert Tag("cp313", "abi3t", "manylinux_2_17_x86_64") in tags
        assert Tag("cp313", "abi3", "manylinux_2_17_x86_64") not in tags
        assert Tag("cp312", "abi3t", "manylinux_2_17_x86_64") in tags
        assert Tag("py3", "none", "any") in tags

    @pytest.mark.parametrize(
        "version",
        [Version("3.13"), "3.13", (3, 13), [3, 13]],
        ids=["Version", "str", "tuple", "list"],
    )
    def test_version_descriptor_coercion(
        self, version: Version | str | tuple[int, ...] | list[int]
    ) -> None:
        target = MirrorTarget.for_cpython("t", version, platforms=["linux_x86_64"])
        assert target.python_version == Version("3.13")
        assert target.tag_order[0] == "cp313-cp313-linux_x86_64"

    def test_default_platforms_follow_host(self) -> None:
        tags = cpython_mirror_tag_order("3.12")
        assert tags
        assert all(isinstance(tag, Tag) for tag in tags)
        assert tags[0].interpreter == "cp312"

    def test_explicit_tag_order_accepts_strings_and_tags(self) -> None:
        target = MirrorTarget.for_cpython(
            "custom",
            Version("3.13"),
            tag_order=("py3-none-any", Tag("cp313", "cp313", "linux_x86_64")),
        )
        rank_map = target.tag_rank_map()
        assert rank_map[Tag("py3", "none", "any")] == 0
        assert rank_map[Tag("cp313", "cp313", "linux_x86_64")] == 1

    def test_direct_constructor_stringifies_tag_entries(self) -> None:
        target = MirrorTarget(
            "custom",
            Version("3.13"),
            (Tag("py3", "none", "any"),),  # type: ignore[arg-type]
        )
        assert target.tag_order == ("py3-none-any",)

    def test_compressed_tag_order_entry_expands_to_shared_rank(self) -> None:
        target = MirrorTarget(
            "compressed",
            Version("3.13"),
            ("cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64",),
        )
        rank_map = target.tag_rank_map()
        assert rank_map[Tag("cp313", "cp313", "manylinux_2_17_x86_64")] == 0
        assert rank_map[Tag("cp313", "cp313", "manylinux2014_x86_64")] == 0

    def test_duplicate_target_tags_keep_first_rank(self) -> None:
        target = MirrorTarget(
            "dup",
            Version("3.13"),
            ("py3-none-any", "py3-none-any"),
        )
        assert target.tag_rank_map()[Tag("py3", "none", "any")] == 0


class TestMetadataStates:
    def test_unconstrained_valid_metadata_is_eligible(self) -> None:
        ordering = rank_mirror_candidates(
            regular_target(),
            [MirrorArtifact("pure", PURE, metadata())],
        )
        candidate = ordering.first
        assert candidate is not None
        assert candidate.eligible
        assert candidate.metadata_state is MetadataState.UNCONSTRAINED
        assert candidate.requires_python is None
        assert candidate.python_compatible is True
        assert candidate.reasons == ()

    def test_pending_metadata_is_distinct_rejection(self) -> None:
        ordering = rank_mirror_candidates(
            regular_target(),
            [MirrorArtifact("pending", ABI3_PENDING, None)],
        )
        assert ordering.ranked == ()
        candidate = ordering.rejected[0]
        assert candidate.metadata_state is MetadataState.PENDING
        assert candidate.python_compatible is None
        assert candidate.reasons == (RejectionReason.METADATA_PENDING,)
        assert candidate.tag_rank == 3

    def test_confirmed_incompatible_requires_python(self) -> None:
        ordering = rank_mirror_candidates(
            regular_target(),
            [MirrorArtifact("narrow", TOP_GIL, metadata(requires_python="==3.12.*"))],
        )
        candidate = ordering.rejected[0]
        assert candidate.metadata_state is MetadataState.CONSTRAINED
        assert candidate.requires_python == SpecifierSet("==3.12.*")
        assert candidate.python_compatible is False
        assert candidate.reasons == (RejectionReason.REQUIRES_PYTHON_INCOMPATIBLE,)
        assert candidate.tag_rank == 0
        assert "==3.12.*" in candidate.detail
        assert "3.13" in candidate.detail

    @pytest.mark.parametrize(
        "constraint",
        [">=3.13", ">=3.12,<3.14", "~=3.13", "==3.13.*"],
    )
    def test_compatible_constraints_accept_target(self, constraint: str) -> None:
        ordering = rank_mirror_candidates(
            regular_target(),
            [MirrorArtifact("ok", TOP_GIL, metadata(requires_python=constraint))],
        )
        assert ordering.first is not None
        assert ordering.first.artifact_id == "ok"

    def test_raw_email_bytes_and_specifier_inputs(self) -> None:
        raw = (
            b"Metadata-Version: 2.4\nName: demo\nVersion: 1.0\n"
            b"Requires-Python: >=3.13\n\n"
        )
        ordering = rank_mirror_candidates(
            regular_target(),
            [
                MirrorArtifact("raw-bytes", TOP_GIL, raw),
                MirrorArtifact(
                    "raw-str",
                    TOP_GIL,
                    "Metadata-Version: 2.4\nName: demo\nVersion: 1.0\n",
                ),
                MirrorArtifact("spec-set", PURE, SpecifierSet(">=3.10")),
            ],
        )
        ids = {candidate.artifact_id for candidate in ordering.ranked}
        assert ids == {"raw-bytes", "raw-str", "spec-set"}
        by_id = {c.artifact_id: c for c in ordering.ranked}
        assert by_id["raw-bytes"].requires_python == SpecifierSet(">=3.13")
        assert by_id["raw-str"].metadata_state is MetadataState.UNCONSTRAINED
        assert by_id["spec-set"].metadata_state is MetadataState.CONSTRAINED

    def test_invalid_email_metadata_is_recognizable(self) -> None:
        ordering = rank_mirror_candidates(
            regular_target(),
            [
                MirrorArtifact(
                    "bad-meta",
                    PURE,
                    "Metadata-Version: 99\nName: x\nVersion: not-a-version\n",
                )
            ],
        )
        candidate = ordering.rejected[0]
        assert candidate.metadata_state is MetadataState.INVALID
        assert candidate.reasons == (RejectionReason.METADATA_INVALID,)
        assert "InvalidMetadata" in candidate.detail

    def test_invalid_specifier_inside_metadata_instance(self) -> None:
        raw = {
            "metadata_version": "2.4",
            "name": "demo",
            "version": "1.0",
            "requires_python": "not a valid specifier!!",
        }
        broken = Metadata.from_raw(raw, validate=False)  # type: ignore[arg-type]
        ordering = rank_mirror_candidates(
            regular_target(), [MirrorArtifact("broken", PURE, broken)]
        )
        candidate = ordering.rejected[0]
        assert candidate.metadata_state is MetadataState.INVALID
        assert candidate.reasons == (RejectionReason.METADATA_INVALID,)

    def test_unsupported_metadata_type_raises_type_error(self) -> None:
        with pytest.raises(TypeError, match="metadata must be None"):
            rank_mirror_candidates(
                regular_target(),
                [MirrorArtifact("weird", PURE, object())],  # type: ignore[arg-type]
            )

    def test_error_formatter_flattens_exception_group(self) -> None:
        group = ExceptionGroup(
            "bad",
            [InvalidMetadata("Requires-Python", "nope"), ValueError("other")],
        )
        formatted = _format_metadata_error(group)
        assert "InvalidMetadata" in formatted
        assert "ValueError" in formatted


class TestTagSelection:
    def test_filename_tags_are_the_real_tags(self) -> None:
        ordering = rank_mirror_candidates(
            regular_target(),
            [MirrorArtifact("a", TOP_GIL, metadata(requires_python=">=3.13"))],
        )
        candidate = ordering.first
        assert candidate is not None
        assert candidate.tags == frozenset(
            [
                Tag("cp313", "cp313", "manylinux_2_17_x86_64"),
                Tag("cp313", "cp313", "manylinux2014_x86_64"),
            ]
        )
        assert candidate.tag_rank == 0
        assert candidate.matched_tag == Tag("cp313", "cp313", "manylinux_2_17_x86_64")
        assert len(candidate.matched_tags) == 2

    def test_tag_mismatch_rejects_even_with_good_metadata(self) -> None:
        ordering = rank_mirror_candidates(
            threaded_target(),
            [MirrorArtifact("gil-wheel", TOP_GIL, metadata(requires_python=">=3.13"))],
        )
        assert ordering.ranked == ()
        candidate = ordering.rejected[0]
        assert candidate.reasons == (RejectionReason.TAG_NOT_COMPATIBLE,)
        assert candidate.tag_rank is None
        assert candidate.matched_tag is None

    def test_free_threaded_wheel_matches_threaded_order(self) -> None:
        ordering = rank_mirror_candidates(
            threaded_target(),
            [
                MirrorArtifact(
                    "t-wheel", TOP_THREADED, metadata(requires_python=">=3.13")
                )
            ],
        )
        candidate = ordering.first
        assert candidate is not None
        assert candidate.tag_rank == 0
        assert candidate.matched_tag == Tag("cp313", "cp313t", "manylinux_2_17_x86_64")

    def test_provided_node_order_overrides_builtin_preference(self) -> None:
        # The node list, not any hard-coded tag priority, decides the order.
        target = MirrorTarget(
            "inverted",
            Version("3.13"),
            ("py3-none-any", "cp313-cp313-linux_x86_64"),
        )
        artifacts = [
            MirrorArtifact("pure", PURE, metadata()),
            MirrorArtifact(
                "binary",
                "b-1.0-cp313-cp313-linux_x86_64.whl",
                metadata(requires_python=">=3.13"),
            ),
        ]
        ordering = rank_mirror_candidates(target, artifacts)
        assert [c.artifact_id for c in ordering.ranked] == ["pure", "binary"]
        assert ordering.ranked[0].tag_rank == 0
        assert ordering.ranked[1].tag_rank == 1

        # Reversing the node preference reverses the candidate order.
        target_reversed = MirrorTarget(
            "normal",
            Version("3.13"),
            ("cp313-cp313-linux_x86_64", "py3-none-any"),
        )
        reversed_ordering = rank_mirror_candidates(target_reversed, artifacts)
        assert [c.artifact_id for c in reversed_ordering.ranked] == [
            "binary",
            "pure",
        ]

    def test_invalid_filename_is_recorded_not_raised(self) -> None:
        ordering = rank_mirror_candidates(
            regular_target(),
            [MirrorArtifact("bad-name", "not-a-wheel.whl", metadata())],
        )
        candidate = ordering.rejected[0]
        assert RejectionReason.INVALID_WHEEL_FILENAME in candidate.reasons
        assert candidate.name is None
        assert candidate.version is None
        assert "invalid wheel filename" in candidate.detail

    def test_non_whl_filename_records_invalid_filename(self) -> None:
        ordering = rank_mirror_candidates(
            regular_target(),
            [MirrorArtifact("src", "demo-1.0.tar.gz", metadata())],
        )
        candidate = ordering.rejected[0]
        assert candidate.reasons[0] is RejectionReason.INVALID_WHEEL_FILENAME


class TestSameNameDifferentBuilds:
    def test_same_filename_judged_per_artifact_metadata(self) -> None:
        narrow = MirrorArtifact(
            "build-narrow", TOP_GIL, metadata(requires_python="==3.12.*")
        )
        fixed = MirrorArtifact(
            "build-fixed", TOP_GIL, metadata(requires_python=">=3.13")
        )
        ordering = rank_mirror_candidates(regular_target(), [narrow, fixed])

        assert [c.artifact_id for c in ordering.ranked] == ["build-fixed"]
        assert ordering.first is not None
        assert ordering.first.artifact_id == "build-fixed"
        narrow_verdict = ordering.get("build-narrow")
        assert narrow_verdict.eligible is False
        assert narrow_verdict.reasons == (RejectionReason.REQUIRES_PYTHON_INCOMPATIBLE,)
        assert narrow_verdict.tag_rank == 0  # tag preference still computed
        fixed_verdict = ordering.get("build-fixed")
        assert fixed_verdict.position == 0
        assert fixed_verdict.tag_rank == 0

    def test_get_unknown_artifact_raises_keyerror(self) -> None:
        ordering = rank_mirror_candidates(
            regular_target(), [MirrorArtifact("a", PURE, metadata())]
        )
        with pytest.raises(KeyError):
            ordering.get("missing")

    def test_all_rejected_first_is_none(self) -> None:
        ordering = rank_mirror_candidates(
            regular_target(),
            [MirrorArtifact("pending", ABI3_PENDING, None)],
        )
        assert ordering.first is None
        assert len(ordering.verdicts()) == 1


class TestOrderIndependence:
    @pytest.fixture
    def catalog(self) -> list[MirrorArtifact]:
        return [
            MirrorArtifact("pending", ABI3_PENDING, None),
            MirrorArtifact("pure", PURE, metadata("mirrordemo", "1.9.0")),
            MirrorArtifact("narrow", TOP_GIL, metadata(requires_python="==3.12.*")),
            MirrorArtifact("fixed", TOP_GIL, metadata(requires_python=">=3.13")),
            MirrorArtifact(
                "threaded",
                TOP_THREADED,
                metadata("mirrordemo", "2.1.0", ">=3.13"),
            ),
        ]

    @pytest.mark.parametrize("target_name", ["regular", "threaded"])
    def test_permutations_produce_identical_conclusions(
        self, catalog: list[MirrorArtifact], target_name: str
    ) -> None:
        target = regular_target() if target_name == "regular" else threaded_target()
        baseline = rank_mirror_candidates(target, catalog)
        baseline_signature = [
            (c.artifact_id, c.position, c.tag_rank, c.eligible)
            for c in baseline.verdicts()
        ]

        rotated = [*catalog[2:], *catalog[:2]]
        by_artifact_id = sorted(catalog, key=lambda artifact: artifact.artifact_id)
        permutations = [
            list(reversed(catalog)),
            rotated,
            by_artifact_id,
        ]
        for permutation in permutations:
            ordering = rank_mirror_candidates(target, permutation)
            signature = [
                (c.artifact_id, c.position, c.tag_rank, c.eligible)
                for c in ordering.verdicts()
            ]
            assert signature == baseline_signature

    def test_tie_break_is_deterministic_by_filename_and_id(self) -> None:
        artifacts = [
            MirrorArtifact("z-build", "zeta-1.0-py3-none-any.whl", metadata()),
            MirrorArtifact("a-build", "alpha-1.0-py3-none-any.whl", metadata()),
            MirrorArtifact("m-build", "middle-1.0-py3-none-any.whl", metadata()),
        ]
        ordering = rank_mirror_candidates(regular_target(), artifacts)
        # All share tag rank 89; filename order decides the tie.
        assert [c.filename for c in ordering.ranked] == [
            "alpha-1.0-py3-none-any.whl",
            "middle-1.0-py3-none-any.whl",
            "zeta-1.0-py3-none-any.whl",
        ]


class TestDrillScenario:
    """The acceptance drill arrangement, encoded as a regression test."""

    def test_two_targets_have_expected_first_choices_and_reasons(self) -> None:
        artifacts = [
            MirrorArtifact("pending-abi3", ABI3_PENDING, None),
            MirrorArtifact("pure-fallback", PURE, metadata("mirrordemo", "1.9.0")),
            MirrorArtifact("top-narrow", TOP_GIL, metadata(requires_python="==3.12.*")),
            MirrorArtifact(
                "top-same-name-fixed", TOP_GIL, metadata(requires_python=">=3.13")
            ),
        ]

        regular = rank_mirror_candidates(regular_target(), artifacts)
        assert regular.first is not None
        assert regular.first.artifact_id == "top-same-name-fixed"
        assert [c.artifact_id for c in regular.ranked] == [
            "top-same-name-fixed",
            "pure-fallback",
        ]
        narrow = regular.get("top-narrow")
        assert narrow.reasons == (RejectionReason.REQUIRES_PYTHON_INCOMPATIBLE,)
        assert narrow.tag_rank == 0

        threaded = rank_mirror_candidates(threaded_target(), artifacts)
        assert threaded.first is not None
        assert threaded.first.artifact_id == "pure-fallback"
        gil_pair = {c.artifact_id: c for c in threaded.rejected}
        assert gil_pair["top-same-name-fixed"].reasons == (
            RejectionReason.TAG_NOT_COMPATIBLE,
        )
        assert gil_pair["top-narrow"].reasons == (
            RejectionReason.TAG_NOT_COMPATIBLE,
            RejectionReason.REQUIRES_PYTHON_INCOMPATIBLE,
        )
        assert gil_pair["pending-abi3"].reasons == (
            RejectionReason.TAG_NOT_COMPATIBLE,
            RejectionReason.METADATA_PENDING,
        )

    def test_order_swap_replays_both_targets(self) -> None:
        artifacts = [
            MirrorArtifact("pending-abi3", ABI3_PENDING, None),
            MirrorArtifact("pure-fallback", PURE, metadata("mirrordemo", "1.9.0")),
            MirrorArtifact("top-narrow", TOP_GIL, metadata(requires_python="==3.12.*")),
            MirrorArtifact(
                "top-same-name-fixed", TOP_GIL, metadata(requires_python=">=3.13")
            ),
        ]
        for target in (regular_target(), threaded_target()):
            forward = rank_mirror_candidates(target, artifacts)
            backward = rank_mirror_candidates(target, list(reversed(artifacts)))
            assert [c.artifact_id for c in forward.ranked] == [
                c.artifact_id for c in backward.ranked
            ]
            assert [(c.artifact_id, c.reasons) for c in forward.rejected] == [
                (c.artifact_id, c.reasons) for c in backward.rejected
            ]
