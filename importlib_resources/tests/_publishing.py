"""
Local publishing-integration harness for the two-generation reader regression.

The template release hand-off modelled here has three observable stages:

1. **Preview** - the release tool lists the package resources and opens the
   template through the public :func:`importlib_resources.files` entry point.
   The preview receipt binds the work to a content fingerprint of the bytes
   that were actually opened, not to the displayed name or the reader object.
2. **Confirmation** - a work order (工单) is signed off against that receipt.
3. **Publish** - a later job re-opens the same resource through the same entry
   point and releases the artifact only when the freshly read fingerprint
   equals the one confirmed on the work order.

The same flow runs against both reader generations:

* :class:`DiskTraversableReader` implements ``TraversableResources`` and serves
  a real on-disk tree through ``files()`` - the new ``Traversable`` package
  path.
* :class:`LegacyResourceReader` implements only the compatibility
  :class:`importlib_resources.abc.ResourceReader` interface - the old plugin
  path, reached through the library's ``CompatibilityFiles`` adapter, which
  calls ``ResourceReader.open_resource``.

Every source is a temporary directory tree. The doubles are wired through a
synthetic package spec exactly like the repository's own custom-loader tests,
so every read traverses the real ``importlib_resources`` resource entry rather
than calling the doubles directly.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import importlib
import itertools
import pathlib
import sys
import types
import uuid
from collections.abc import Callable, Iterator
from importlib.machinery import ModuleSpec
from typing import Protocol

import importlib_resources as ir
from importlib_resources import abc

RESOURCE_NAME = "template.txt"
PACKAGE_NAME = "pub_template_release_double"

PREVIEW_TEMPLATE = (
    b"# template\n"
    b"name: release-template\n"
    b"revision: preview-approved\n"
    b"body: the normal template seen at preview time\n"
)
SWAPPED_TEMPLATE = (
    b"# template\n"
    b"name: release-template\n"
    b"revision: reader-swapped-unapproved\n"
    b"body: a different reader serving the same resource name\n"
)

GENERATION_TRAVERSABLE = "traversable"
GENERATION_RESOURCE_READER = "resource_reader"
GENERATIONS = (GENERATION_TRAVERSABLE, GENERATION_RESOURCE_READER)

STATUS_PUBLISHED = "published"
STATUS_REJECTED = "rejected"


@dataclasses.dataclass(frozen=True)
class Fingerprint:
    """Content identity of the bytes actually read from a resource."""

    sha256: str
    size: int

    @classmethod
    def of(cls, data: bytes) -> Fingerprint:
        return cls(hashlib.sha256(data).hexdigest(), len(data))


@dataclasses.dataclass(frozen=True)
class ReaderCall:
    """One low-level reader/handle invocation observed during a read."""

    generation: str
    reader_token: str
    method: str
    resource: str | None
    sequence: int


@dataclasses.dataclass(frozen=True)
class OpenEvent:
    """Capture of one file open performed through the resource entry."""

    sequence: int
    phase: str
    resource: str
    listed_names: tuple[str, ...]
    entry_point: str
    traversable_type: str
    handle_identity: int
    opened_path: str | None
    generation: str
    reader_token: str | None
    fingerprint: Fingerprint
    data: bytes


@dataclasses.dataclass(frozen=True)
class ConfirmationEvent:
    """Capture of the work-order confirmation (工单确认)."""

    sequence: int
    order_id: str
    resource: str
    displayed_name: str
    listed_names: tuple[str, ...]
    generation: str
    reader_token: str | None
    opened_path: str | None
    fingerprint: Fingerprint
    confirmer: str


@dataclasses.dataclass(frozen=True)
class PublishEvent:
    """Capture of the final publish decision (发布结果)."""

    sequence: int
    order_id: str
    resource: str
    status: str
    reason: str | None
    expected: Fingerprint
    observed: Fingerprint | None
    artifact_path: str | None
    open_sequence: int | None


class ReleaseTrace:
    """Append-only ledger of opens, confirmations, publishes and reader calls."""

    def __init__(self) -> None:
        self.opens: list[OpenEvent] = []
        self.confirmations: list[ConfirmationEvent] = []
        self.publications: list[PublishEvent] = []
        self.reader_calls: list[ReaderCall] = []
        self._sequence = itertools.count(1)

    def next_sequence(self) -> int:
        return next(self._sequence)


@dataclasses.dataclass(frozen=True)
class GateDecision:
    allowed: bool
    reason: str


class ConsistencyGate(Protocol):
    """Decides whether the confirmed resource matches the publish read."""

    name: str

    def decide(
        self, confirmation: ConfirmationEvent, observed: OpenEvent
    ) -> GateDecision: ...


class ContentFingerprintGate:
    """The correct gate: compare the bytes actually opened and read."""

    name = "content-fingerprint"

    def decide(
        self, confirmation: ConfirmationEvent, observed: OpenEvent
    ) -> GateDecision:
        if confirmation.fingerprint == observed.fingerprint:
            return GateDecision(True, "confirmed-fingerprint-matches-read")
        return GateDecision(
            False,
            "content-fingerprint-mismatch "
            f"confirmed={confirmation.fingerprint.sha256[:12]} "
            f"observed={observed.fingerprint.sha256[:12]}",
        )


class NameOnlyGate:
    """Naive mutant: decide from the displayed resource name only."""

    name = "preview-name-only"

    def decide(
        self, confirmation: ConfirmationEvent, observed: OpenEvent
    ) -> GateDecision:
        if observed.resource == confirmation.displayed_name:
            return GateDecision(True, "displayed-name-matches")
        return GateDecision(False, "displayed-name-mismatch")


class ListingOnlyGate:
    """Naive mutant: decide from the package listing / manifest only."""

    name = "preview-listing-only"

    def decide(
        self, confirmation: ConfirmationEvent, observed: OpenEvent
    ) -> GateDecision:
        if confirmation.listed_names == observed.listed_names:
            return GateDecision(True, "resource-listing-matches")
        return GateDecision(False, "resource-listing-mismatch")


class ReaderIdentityGate:
    """Naive mutant: decide from reader-instance identity only."""

    name = "reader-instance-identity"

    def decide(
        self, confirmation: ConfirmationEvent, observed: OpenEvent
    ) -> GateDecision:
        if (
            confirmation.reader_token is not None
            and observed.reader_token is not None
            and confirmation.reader_token == observed.reader_token
        ):
            return GateDecision(True, "same-reader-instance")
        return GateDecision(False, "reader-instance-changed")


class ObservedTraversable(abc.Traversable):
    """On-disk Traversable delegate that attributes opens to a reader token."""

    def __init__(
        self,
        path: pathlib.Path,
        reader_token: str,
        trace: ReleaseTrace,
        generation: str = GENERATION_TRAVERSABLE,
    ) -> None:
        self._path = path
        self.publishing_token = reader_token
        self._trace = trace
        self._generation = generation

    @property
    def name(self) -> str:
        return self._path.name

    def is_dir(self) -> bool:
        return self._path.is_dir()

    def is_file(self) -> bool:
        return self._path.is_file()

    def iterdir(self) -> Iterator[abc.Traversable]:
        for child in self._path.iterdir():
            yield ObservedTraversable(
                child, self.publishing_token, self._trace, self._generation
            )

    def joinpath(self, *descendants: str) -> abc.Traversable:
        return ObservedTraversable(
            self._path.joinpath(*descendants),
            self.publishing_token,
            self._trace,
            self._generation,
        )

    def open(self, mode: str = "r", *args: object, **kwargs: object):
        self._trace.reader_calls.append(
            ReaderCall(
                generation=self._generation,
                reader_token=self.publishing_token,
                method="Traversable.open",
                resource=self.name,
                sequence=self._trace.next_sequence(),
            )
        )
        return self._path.open(mode, *args, **kwargs)  # type: ignore[arg-type]


class DiskTraversableReader(abc.TraversableResources):
    """New-generation double: a reader that natively provides ``files()``."""

    generation = GENERATION_TRAVERSABLE

    def __init__(self, root: pathlib.Path, token: str, trace: ReleaseTrace) -> None:
        self.root = root
        self.publishing_token = token
        self._trace = trace

    def files(self) -> abc.Traversable:
        return ObservedTraversable(self.root, self.publishing_token, self._trace)


class LegacyResourceReader(abc.ResourceReader):
    """Old-plugin double implementing only the legacy ResourceReader API."""

    generation = GENERATION_RESOURCE_READER

    def __init__(self, root: pathlib.Path, token: str, trace: ReleaseTrace) -> None:
        self.root = pathlib.Path(root)
        self.publishing_token = token
        self._trace = trace

    def open_resource(self, resource: str):
        self._trace.reader_calls.append(
            ReaderCall(
                generation=self.generation,
                reader_token=self.publishing_token,
                method="ResourceReader.open_resource",
                resource=resource,
                sequence=self._trace.next_sequence(),
            )
        )
        return (self.root / resource).open("rb")

    def resource_path(self, resource: str) -> str:
        return str(self.root / resource)

    def is_resource(self, path: str) -> bool:
        return (self.root / path).is_file()

    def contents(self) -> list[str]:
        return sorted(entry.name for entry in self.root.iterdir())


class SwappableLoader:
    """Loader double exposing one active reader that can be swapped or replaced."""

    def __init__(
        self,
        generation: str,
        trace: ReleaseTrace,
        root: pathlib.Path,
        token_prefix: str,
    ) -> None:
        self.generation = generation
        self.trace = trace
        self._root = pathlib.Path(root)
        self._token_prefix = token_prefix
        self._instance_count = 0
        self.active_reader = self._new_reader()

    def _new_reader(self):
        self._instance_count += 1
        token = f"{self._token_prefix}-reader-{self._instance_count}"
        if self.generation == GENERATION_TRAVERSABLE:
            return DiskTraversableReader(self._root, token, self.trace)
        return LegacyResourceReader(self._root, token, self.trace)

    def get_resource_reader(self, name: str):
        return self.active_reader

    def switch_source(self, root: pathlib.Path):
        """Return a fresh reader backed by a different source tree."""
        self._root = pathlib.Path(root)
        self.active_reader = self._new_reader()
        return self.active_reader

    def replace_instance(self):
        """Return a fresh reader instance backed by the same source tree."""
        self.active_reader = self._new_reader()
        return self.active_reader


def write_template_tree(root: pathlib.Path, content: bytes) -> pathlib.Path:
    """Create a minimal package tree containing ``__init__.py`` and the template."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "__init__.py").write_bytes(b"")
    (root / RESOURCE_NAME).write_bytes(content)
    return root


def make_synthetic_package(
    loader: SwappableLoader, name: str = PACKAGE_NAME
) -> types.ModuleType:
    """Build a module with a real ModuleSpec wired to the double loader."""
    package = types.ModuleType(name)
    package.__spec__ = ModuleSpec(
        name,
        loader,
        origin="pub-template-release-double://not-on-disk",
        is_package=True,
    )
    package.__loader__ = loader
    return package


@dataclasses.dataclass
class TemplateWorld:
    """All state and doubles for one parametrized regression scenario."""

    generation: str
    package: types.ModuleType
    loader: SwappableLoader
    trace: ReleaseTrace
    resource: str = RESOURCE_NAME
    preview_root: pathlib.Path | None = None
    alternate_root: pathlib.Path | None = None
    registered_root: pathlib.Path | None = None
    preview_content: bytes = PREVIEW_TEMPLATE
    alternate_content: bytes | None = None
    registered_content: bytes | None = None

    def swap_to_alternate(self) -> None:
        if self.alternate_root is None:
            raise RuntimeError("world has no alternate source tree")
        self.loader.switch_source(self.alternate_root)

    def replace_reader_instance(self) -> None:
        self.loader.replace_instance()


def build_mismatch_world(tmp_path: pathlib.Path, generation: str) -> TemplateWorld:
    """Same loader previews template A, then serves a same-name reader with B."""
    base = pathlib.Path(tmp_path) / f"mismatch-{generation}"
    preview_root = write_template_tree(base / "source-preview", PREVIEW_TEMPLATE)
    alternate_root = write_template_tree(base / "source-alternate", SWAPPED_TEMPLATE)
    trace = ReleaseTrace()
    loader = SwappableLoader(generation, trace, preview_root, f"mismatch-{generation}")
    return TemplateWorld(
        generation=generation,
        package=make_synthetic_package(loader),
        loader=loader,
        trace=trace,
        preview_root=preview_root,
        alternate_root=alternate_root,
        alternate_content=SWAPPED_TEMPLATE,
    )


def build_instance_swap_world(tmp_path: pathlib.Path, generation: str) -> TemplateWorld:
    """Reader instance is replaced, but the registered source content is unchanged."""
    base = pathlib.Path(tmp_path) / f"instance-swap-{generation}"
    registered_root = write_template_tree(base / "source-registered", PREVIEW_TEMPLATE)
    trace = ReleaseTrace()
    loader = SwappableLoader(
        generation, trace, registered_root, f"instance-swap-{generation}"
    )
    return TemplateWorld(
        generation=generation,
        package=make_synthetic_package(loader),
        loader=loader,
        trace=trace,
        registered_root=registered_root,
        registered_content=PREVIEW_TEMPLATE,
    )


@contextlib.contextmanager
def real_disk_package(
    tmp_path: pathlib.Path, content: bytes = PREVIEW_TEMPLATE
) -> Iterator[tuple[types.ModuleType, pathlib.Path]]:
    """Build and import a genuine on-disk package on ``sys.path``."""
    package_name = f"pub_real_template_{uuid.uuid4().hex[:10]}"
    package_dir = write_template_tree(pathlib.Path(tmp_path) / package_name, content)
    tmp_path_str = str(tmp_path)
    sys.path.insert(0, tmp_path_str)
    try:
        module = importlib.import_module(package_name)
        yield module, package_dir
    finally:
        sys.modules.pop(package_name, None)
        with contextlib.suppress(ValueError):
            sys.path.remove(tmp_path_str)


@dataclasses.dataclass(frozen=True)
class PreviewReceipt:
    resource: str
    displayed_name: str
    listed_names: tuple[str, ...]
    generation: str
    reader_token: str | None
    opened_path: str | None
    fingerprint: Fingerprint
    data: bytes
    open_sequence: int


@dataclasses.dataclass(frozen=True)
class WorkOrder:
    order_id: str
    receipt: PreviewReceipt
    confirmation: ConfirmationEvent


@dataclasses.dataclass(frozen=True)
class PublishResult:
    status: str
    reason: str | None
    event: PublishEvent
    observed: OpenEvent
    artifact: pathlib.Path | None


def _reader_token_of(handle: object) -> str | None:
    token = getattr(handle, "publishing_token", None)
    if token:
        return token
    adapter_reader = getattr(handle, "_reader", None)
    return getattr(adapter_reader, "publishing_token", None)


def _stream_path(stream: object) -> str | None:
    name = getattr(stream, "name", None)
    return name if isinstance(name, str) else None


class TemplateReleasePipeline:
    """Preview, confirm and publish flow with a pluggable consistency gate."""

    def __init__(
        self,
        trace: ReleaseTrace | None = None,
        gate: ConsistencyGate | None = None,
    ) -> None:
        self.trace = trace or ReleaseTrace()
        self.gate: ConsistencyGate = gate or ContentFingerprintGate()

    def preview(
        self,
        package: types.ModuleType,
        resource: str = RESOURCE_NAME,
        *,
        generation: str,
    ) -> PreviewReceipt:
        opened = self._read_resource(
            package, resource, phase="preview", generation=generation
        )
        return PreviewReceipt(
            resource=resource,
            displayed_name=resource,
            listed_names=opened.listed_names,
            generation=generation,
            reader_token=opened.reader_token,
            opened_path=opened.opened_path,
            fingerprint=opened.fingerprint,
            data=opened.data,
            open_sequence=opened.sequence,
        )

    def confirm(
        self,
        order_id: str,
        receipt: PreviewReceipt,
        *,
        confirmer: str = "release-owner",
    ) -> WorkOrder:
        confirmation = ConfirmationEvent(
            sequence=self.trace.next_sequence(),
            order_id=order_id,
            resource=receipt.resource,
            displayed_name=receipt.displayed_name,
            listed_names=receipt.listed_names,
            generation=receipt.generation,
            reader_token=receipt.reader_token,
            opened_path=receipt.opened_path,
            fingerprint=receipt.fingerprint,
            confirmer=confirmer,
        )
        self.trace.confirmations.append(confirmation)
        return WorkOrder(order_id=order_id, receipt=receipt, confirmation=confirmation)

    def publish(
        self,
        order: WorkOrder,
        package: types.ModuleType,
        *,
        artifact_dir: pathlib.Path,
    ) -> PublishResult:
        receipt = order.receipt
        opened = self._read_resource(
            package, receipt.resource, phase="publish", generation=receipt.generation
        )
        decision = self.gate.decide(order.confirmation, opened)

        artifact: pathlib.Path | None = None
        reason: str | None = None
        if decision.allowed:
            artifact = pathlib.Path(artifact_dir) / receipt.resource
            artifact.parent.mkdir(parents=True, exist_ok=True)
            artifact.write_bytes(opened.data)
        else:
            reason = decision.reason

        status = STATUS_PUBLISHED if decision.allowed else STATUS_REJECTED
        event = PublishEvent(
            sequence=self.trace.next_sequence(),
            order_id=order.order_id,
            resource=receipt.resource,
            status=status,
            reason=reason,
            expected=order.confirmation.fingerprint,
            observed=opened.fingerprint,
            artifact_path=str(artifact) if artifact is not None else None,
            open_sequence=opened.sequence,
        )
        self.trace.publications.append(event)
        return PublishResult(
            status=status,
            reason=reason,
            event=event,
            observed=opened,
            artifact=artifact,
        )

    def _read_resource(
        self,
        package: types.ModuleType,
        resource: str,
        *,
        phase: str,
        generation: str,
    ) -> OpenEvent:
        root = ir.files(package)
        listed_names = tuple(sorted(child.name for child in root.iterdir()))
        handle = root.joinpath(resource)
        reader_token = _reader_token_of(handle)
        handle_type = type(handle).__name__
        with handle.open("rb") as stream:  # type: ignore[union-attr]
            data = stream.read()
            opened_path = _stream_path(stream)
        event = OpenEvent(
            sequence=self.trace.next_sequence(),
            phase=phase,
            resource=resource,
            listed_names=listed_names,
            entry_point="importlib_resources.files",
            traversable_type=handle_type,
            handle_identity=id(handle),
            opened_path=opened_path,
            generation=generation,
            reader_token=reader_token,
            fingerprint=Fingerprint.of(data),
            data=data,
        )
        self.trace.opens.append(event)
        return event


@dataclasses.dataclass(frozen=True)
class CycleResult:
    trace: ReleaseTrace
    receipt: PreviewReceipt
    order: WorkOrder
    result: PublishResult


def run_release_cycle(
    world: TemplateWorld,
    *,
    order_id: str,
    artifact_dir: pathlib.Path,
    gate: ConsistencyGate | None = None,
    after_confirm: Callable[[WorkOrder], None] | None = None,
) -> CycleResult:
    """Run preview + confirmation, apply the hand-off change, then publish.

    Preview/confirmation and publish run as separate pipeline instances,
    mirroring the two jobs in the release hand-off; they share one trace.
    """
    trace = world.trace
    preview_job = TemplateReleasePipeline(trace=trace, gate=gate)
    receipt = preview_job.preview(
        world.package, world.resource, generation=world.generation
    )
    order = preview_job.confirm(order_id, receipt)
    if after_confirm is not None:
        after_confirm(order)
    publish_job = TemplateReleasePipeline(trace=trace, gate=gate)
    result = publish_job.publish(order, world.package, artifact_dir=artifact_dir)
    return CycleResult(trace=trace, receipt=receipt, order=order, result=result)
