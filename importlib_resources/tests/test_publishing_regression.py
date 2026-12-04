"""
Two-generation regression for template publishing preview/confirm/read.

The release flow previews package resources first; a work order is confirmed;
only then does a separate publish job read the finished resource. The new
package generation exposes a ``Traversable`` (``importlib_resources.files``
native path), while an old plugin may still supply materials through the
compatibility ``ResourceReader`` interface. Both can list the exact same
resource name, so the confirmation must be bound to the bytes actually read
and re-checked at publish time.

These tests run the same shared scenario matrix against both reader
generations and prove that:

* a same-name reader swap with different content is rejected at publish
  (name-only and listing-only decisions would wrongly release it);
* a replaced reader instance backed by the same registered content is
  published (an instance-identity decision would wrongly reject it);
* every read goes through the real ``importlib_resources.files`` entry point,
  and the work-order confirmation, file opens and publish result are captured
  in the trace, including the legacy ``ResourceReader.open_resource`` call.

The *_gate_is_fooled / *_gate_rejects tests are executable mutation
specimens: they wire the naive name, listing and identity policies into the
same flow and show exactly the wrong decision each would make, while the
parametrized core tests pin the correct content-fingerprint behaviour.

Run with the repository virtualenv:

    .venv/bin/python -m pytest \\
        importlib_resources/tests/test_publishing_regression.py -v
"""

from __future__ import annotations

import pathlib
import sys

import pytest

import importlib_resources as ir

from . import _publishing as pub

MISMATCH_ORDER = "WO-PUBLISH-MISMATCH-0001"
MATCH_ORDER = "WO-PUBLISH-MATCH-0002"
NAIVE_NAME_ORDER = "WO-NAIVE-NAME-0003"
NAIVE_IDENTITY_ORDER = "WO-NAIVE-IDENTITY-0004"
NAIVE_LISTING_ORDER = "WO-NAIVE-LISTING-0005"

GENERATION_IDS = list(pub.GENERATIONS)


def _assert_generation_open_evidence(
    generation: str,
    preview_open: pub.OpenEvent,
    publish_open: pub.OpenEvent,
    trace: pub.ReleaseTrace,
) -> None:
    """Assert the read actually took the expected generation-specific path."""
    assert preview_open.entry_point == "importlib_resources.files"
    assert publish_open.entry_point == "importlib_resources.files"

    if generation == pub.GENERATION_RESOURCE_READER:
        # The legacy double is adapted by CompatibilityFiles into ChildPath,
        # whose open() dispatches to ResourceReader.open_resource.
        assert publish_open.traversable_type == "ChildPath"
        compat_calls = [
            call
            for call in trace.reader_calls
            if call.method == "ResourceReader.open_resource"
        ]
        assert len(compat_calls) == 2
        assert all(call.resource == pub.RESOURCE_NAME for call in compat_calls)
        preview_call, publish_call = compat_calls
        assert preview_call.reader_token == preview_open.reader_token
        assert publish_call.reader_token == publish_open.reader_token
        assert preview_call.reader_token != publish_call.reader_token
    else:
        # The native TraversableResources double serves an observed on-disk
        # Traversable handle; open() delegates to the real filesystem file.
        assert publish_open.traversable_type == "ObservedTraversable"
        traversable_calls = [
            call for call in trace.reader_calls if call.method == "Traversable.open"
        ]
        assert len(traversable_calls) == 2
        preview_call, publish_call = traversable_calls
        assert preview_call.reader_token == preview_open.reader_token
        assert publish_call.reader_token == publish_open.reader_token
        assert preview_call.reader_token != publish_call.reader_token

    for event in (preview_open, publish_open):
        assert event.opened_path is not None
        assert pathlib.Path(event.opened_path).name == pub.RESOURCE_NAME
        assert pathlib.Path(event.opened_path).is_file()


@pytest.mark.parametrize("generation", pub.GENERATIONS, ids=GENERATION_IDS)
def test_swapped_reader_same_name_different_content_is_blocked(
    tmp_path: pathlib.Path, generation: str
) -> None:
    """Preview A is confirmed; the same loader then serves same-name reader B."""
    world = pub.build_mismatch_world(tmp_path, generation)
    release_dir = tmp_path / "release"

    cycle = pub.run_release_cycle(
        world,
        order_id=MISMATCH_ORDER,
        artifact_dir=release_dir,
        after_confirm=lambda _order: world.swap_to_alternate(),
    )

    trace = world.trace
    preview_open, publish_open = trace.opens

    # The local double previews a normal template through the real entry.
    assert preview_open.phase == "preview"
    assert preview_open.fingerprint == pub.Fingerprint.of(pub.PREVIEW_TEMPLATE)
    assert preview_open.generation == generation

    # The work-order confirmation captures the name, listing and content bound.
    (confirmation,) = trace.confirmations
    assert confirmation.order_id == MISMATCH_ORDER
    assert confirmation.confirmer == "release-owner"
    assert confirmation.resource == pub.RESOURCE_NAME
    assert confirmation.displayed_name == pub.RESOURCE_NAME
    assert confirmation.listed_names == ("__init__.py", pub.RESOURCE_NAME)
    assert confirmation.fingerprint == preview_open.fingerprint

    # After confirmation the SAME loader returns another reader: the resource
    # name and package listing are unchanged, but the bytes differ.
    assert publish_open.phase == "publish"
    assert publish_open.resource == pub.RESOURCE_NAME
    assert publish_open.fingerprint == pub.Fingerprint.of(pub.SWAPPED_TEMPLATE)
    assert publish_open.fingerprint != confirmation.fingerprint
    assert confirmation.displayed_name == publish_open.resource
    assert set(confirmation.listed_names) == {"__init__.py", pub.RESOURCE_NAME}

    # The correct integration fails closed: no artifact is published.
    assert cycle.result.status == pub.STATUS_REJECTED
    assert cycle.result.reason is not None
    assert "content-fingerprint-mismatch" in cycle.result.reason
    assert cycle.result.artifact is None
    assert not (release_dir / pub.RESOURCE_NAME).exists()

    # The publish result is captured with expected vs observed fingerprints.
    (publish_event,) = trace.publications
    assert publish_event.status == pub.STATUS_REJECTED
    assert publish_event.reason == cycle.result.reason
    assert publish_event.expected == confirmation.fingerprint
    assert publish_event.observed == publish_open.fingerprint
    assert publish_event.artifact_path is None
    assert publish_event.open_sequence == publish_open.sequence

    # The hand-off ledger records both file opens and exactly one confirmation.
    assert [event.phase for event in trace.opens] == ["preview", "publish"]
    assert len(trace.confirmations) == 1
    assert len(trace.publications) == 1

    _assert_generation_open_evidence(generation, preview_open, publish_open, trace)


@pytest.mark.parametrize("generation", pub.GENERATIONS, ids=GENERATION_IDS)
def test_replaced_reader_instance_same_registered_content_publishes(
    tmp_path: pathlib.Path, generation: str
) -> None:
    """A new reader instance over the same registered source is the happy path."""
    world = pub.build_instance_swap_world(tmp_path, generation)
    release_dir = tmp_path / "release"
    preview_token = world.loader.active_reader.publishing_token

    cycle = pub.run_release_cycle(
        world,
        order_id=MATCH_ORDER,
        artifact_dir=release_dir,
        after_confirm=lambda _order: world.replace_reader_instance(),
    )

    trace = world.trace
    preview_open, publish_open = trace.opens

    # Both reads see the registered source content, despite the reader swap.
    expected_fingerprint = pub.Fingerprint.of(pub.PREVIEW_TEMPLATE)
    assert preview_open.fingerprint == expected_fingerprint
    assert publish_open.fingerprint == expected_fingerprint
    assert preview_open.reader_token != publish_open.reader_token
    assert preview_open.reader_token == preview_token
    assert publish_open.reader_token == world.loader.active_reader.publishing_token

    # Content agreement is sufficient: the release job publishes the artifact.
    assert cycle.result.status == pub.STATUS_PUBLISHED
    assert cycle.result.reason is None
    assert cycle.result.artifact == release_dir / pub.RESOURCE_NAME
    assert cycle.result.artifact.read_bytes() == pub.PREVIEW_TEMPLATE

    (confirmation,) = trace.confirmations
    (publish_event,) = trace.publications
    assert confirmation.fingerprint == expected_fingerprint
    assert publish_event.status == pub.STATUS_PUBLISHED
    assert publish_event.expected == expected_fingerprint
    assert publish_event.observed == expected_fingerprint
    assert publish_event.artifact_path == str(release_dir / pub.RESOURCE_NAME)
    assert (
        pathlib.Path(publish_event.artifact_path).read_bytes() == pub.PREVIEW_TEMPLATE
    )

    _assert_generation_open_evidence(generation, preview_open, publish_open, trace)


@pytest.mark.parametrize("generation", pub.GENERATIONS, ids=GENERATION_IDS)
def test_name_only_gate_is_fooled_by_same_name_swapped_reader(
    tmp_path: pathlib.Path, generation: str
) -> None:
    """Mutation specimen: deciding on the preview name alone releases B."""
    world = pub.build_mismatch_world(tmp_path, generation)
    cycle = pub.run_release_cycle(
        world,
        order_id=NAIVE_NAME_ORDER,
        artifact_dir=tmp_path / "release-name-only",
        gate=pub.NameOnlyGate(),
        after_confirm=lambda _order: world.swap_to_alternate(),
    )

    # The naive name comparison sees the identical displayed name and approves.
    assert cycle.result.status == pub.STATUS_PUBLISHED
    assert cycle.result.artifact is not None
    assert cycle.result.artifact.read_bytes() == pub.SWAPPED_TEMPLATE

    # The captured content evidence proves the confirmed resource had changed.
    assert cycle.order.confirmation.displayed_name == pub.RESOURCE_NAME
    assert cycle.order.confirmation.fingerprint != cycle.result.observed.fingerprint
    assert cycle.result.observed.fingerprint == pub.Fingerprint.of(pub.SWAPPED_TEMPLATE)


@pytest.mark.parametrize("generation", pub.GENERATIONS, ids=GENERATION_IDS)
def test_listing_only_gate_is_fooled_by_identical_manifest(
    tmp_path: pathlib.Path, generation: str
) -> None:
    """Mutation specimen: comparing only the preview listing releases B."""
    world = pub.build_mismatch_world(tmp_path, generation)
    cycle = pub.run_release_cycle(
        world,
        order_id=NAIVE_LISTING_ORDER,
        artifact_dir=tmp_path / "release-listing-only",
        gate=pub.ListingOnlyGate(),
        after_confirm=lambda _order: world.swap_to_alternate(),
    )

    assert cycle.order.confirmation.listed_names == cycle.result.observed.listed_names
    assert cycle.result.status == pub.STATUS_PUBLISHED
    assert cycle.result.artifact is not None
    assert cycle.result.artifact.read_bytes() == pub.SWAPPED_TEMPLATE
    assert cycle.order.confirmation.fingerprint != cycle.result.observed.fingerprint


@pytest.mark.parametrize("generation", pub.GENERATIONS, ids=GENERATION_IDS)
def test_identity_only_gate_rejects_instance_replacement_with_same_content(
    tmp_path: pathlib.Path, generation: str
) -> None:
    """Mutation specimen: deciding on reader instance identity alone rejects OK."""
    world = pub.build_instance_swap_world(tmp_path, generation)
    cycle = pub.run_release_cycle(
        world,
        order_id=NAIVE_IDENTITY_ORDER,
        artifact_dir=tmp_path / "release-identity-only",
        gate=pub.ReaderIdentityGate(),
        after_confirm=lambda _order: world.replace_reader_instance(),
    )

    # The naive identity comparison sees a new reader object and rejects.
    assert cycle.result.status == pub.STATUS_REJECTED
    assert cycle.result.reason == "reader-instance-changed"
    assert cycle.result.artifact is None

    # Yet the bytes actually read are exactly the confirmed registered content.
    assert cycle.order.confirmation.fingerprint == cycle.result.observed.fingerprint
    assert cycle.order.confirmation.reader_token != cycle.result.observed.reader_token


def test_mismatch_fixture_packages_share_names_and_listings(
    tmp_path: pathlib.Path,
) -> None:
    """Guard the fixtures themselves: colliding names, divergent content."""
    for generation in pub.GENERATIONS:
        world = pub.build_mismatch_world(tmp_path, generation)
        assert world.preview_root is not None
        assert world.alternate_root is not None
        preview_files = sorted(entry.name for entry in world.preview_root.iterdir())
        alternate_files = sorted(entry.name for entry in world.alternate_root.iterdir())
        assert preview_files == alternate_files == ["__init__.py", pub.RESOURCE_NAME]
        preview_bytes = (world.preview_root / pub.RESOURCE_NAME).read_bytes()
        alternate_bytes = (world.alternate_root / pub.RESOURCE_NAME).read_bytes()
        assert preview_bytes == pub.PREVIEW_TEMPLATE
        assert alternate_bytes == pub.SWAPPED_TEMPLATE
        assert pub.Fingerprint.of(preview_bytes) != pub.Fingerprint.of(alternate_bytes)


def test_real_imported_disk_package_is_read_through_public_entry(
    tmp_path: pathlib.Path,
) -> None:
    """The ordinary on-disk package path also serves the normal template."""
    with pub.real_disk_package(tmp_path) as (module, package_dir):
        assert module.__name__ in sys.modules
        root = ir.files(module)
        handle = root.joinpath(pub.RESOURCE_NAME)
        with handle.open("rb") as stream:
            data = stream.read()
            assert stream.name == str(package_dir / pub.RESOURCE_NAME)
        assert data == pub.PREVIEW_TEMPLATE
        assert handle.read_bytes() == pub.PREVIEW_TEMPLATE
        assert pathlib.Path(package_dir / pub.RESOURCE_NAME).is_file()
