# Cache handoff contract for incremental feed collection.
#
# Copyright 2026 the feedparser contributors
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# * Redistributions of source code must retain the above copyright notice,
#   this list of conditions and the following disclaimer.
# * Redistributions in binary form must reproduce the above copyright notice,
#   this list of conditions and the following disclaimer in the documentation
#   and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS 'AS IS'
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
# LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
# CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

"""Explicit cache handoff contract for incremental feed collection.

A scheduler polls a subscription and hands feedparser the validators saved
from the previous successful full fetch (``ETag`` and/or
``Last-Modified``). Two failures make the naive ``parse() -> replace store
with entries`` loop unsafe:

* The server answers ``304 Not Modified`` with **no body**, so feedparser
  returns ``status == 304`` and an empty ``entries`` list. If the application
  still retains the parsed snapshot for that validator, the old entries are
  still provably current and the display generation must stay unchanged.
* The application may have reclaimed that parsed snapshot (cache eviction),
  or the source may have migrated behind a redirect to a new URL that echoes
  the *same* validator value. A bare ``304`` then cannot restore content, and
  the empty result must never overwrite the collection database. The caller
  receives a machine-readable reason and a concrete next step: an ordinary
  unconditional supplementary read.

The contract below is a pure decision boundary plus a small reference
orchestrator. The decision always produces a :class:`HandoffResult` whose
``outcome`` is one of:

``fresh``
    A full representation was downloaded and parsed. A new content
    generation was committed to the repository and evidence cache; the
    display side should render ``result.entries`` at ``result.generation``.

``reused``
    A ``304`` was answered and the retained parsed snapshot matches the
    confirmed validator. The original entries remain provably usable; the
    generation is unchanged and no supplementary read is needed.

``refetch_required``
    The conditional response cannot be turned into displayable content
    (the retained evidence was reclaimed, or the validator identity does
    not match). ``result.entries`` is ``None``: the caller must keep the
    last committed collection contents and execute
    ``result.next_step`` (a supplementary unconditional read). The
    collection repository is never written for this outcome.

``failed``
    The transport or parser failed before a status was available. The
    repository is untouched; ``next_step`` describes a retry.

Validators are scoped to the URL that issued them. After a full fetch the
bound validator is re-anchored to the final URL (``href``, following
redirects). When the migrated URL issues the same validator value the
result records the ``marker_value_reused_at_new_origin`` event and still
advances the content generation, because the evidence was re-acquired through
the new origin.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Protocol, runtime_checkable

from .api import parse as _default_parse
from .http import conditional_headers

# Outcome kinds returned by the handoff contract.
FRESH = "fresh"
REUSED = "reused"
REFETCH_REQUIRED = "refetch_required"
FAILED = "failed"

# Machine-readable reason codes carried by HandoffResult.reason.
REASON_FULL_FETCH = "full_fetch"
REASON_REDIRECTED_FULL_FETCH = "redirected_full_fetch"
REASON_NOT_MODIFIED_RETAINED = "not_modified_evidence_retained"
REASON_NOT_MODIFIED_EVIDENCE_MISSING = "not_modified_evidence_reclaimed"
REASON_NOT_MODIFIED_MARKER_MISMATCH = "not_modified_marker_mismatch"
REASON_SUPPLEMENT_STILL_NOT_MODIFIED = "supplement_still_not_modified"
REASON_TRANSPORT_ERROR = "transport_error"

# Next-step actions handed to the caller.
ACTION_NONE = "none"
ACTION_SUPPLEMENTARY_READ = "supplementary_read"
ACTION_RETRY = "retry"

# Events recorded on HandoffResult.events for observability.
EVENT_REDIRECT_FOLLOWED = "redirect_followed"
EVENT_MARKER_REBOUND = "marker_value_reused_at_new_origin"
EVENT_CANONICAL_REANCHORED = "canonical_url_reanchored"
EVENT_EVIDENCE_EVICTED = "evidence_evicted"


@dataclass(frozen=True)
class Validator:
    """An HTTP caching validator and the URL that issued/confirmed it.

    ``origin_url`` is the representation URL the marker is scoped to. It is
    ``None`` only for validators supplied by a scheduler that never recorded
    the issuing URL.
    """

    etag: str | None = None
    last_modified: str | None = None
    origin_url: str | None = None

    def conditional_headers(self) -> dict[str, str]:
        """Return the conditional request headers for this validator."""
        return conditional_headers(self.etag, self.last_modified)

    def matches_marker(self, other: "Validator") -> bool:
        """Whether ``other`` confirms the same validator value.

        Either validator component matching is sufficient, mirroring HTTP
        caching practice where a client may send both validators.
        """
        if self.etag and other.etag and self.etag == other.etag:
            return True
        if self.last_modified and other.last_modified:
            return self.last_modified == other.last_modified
        return False


@dataclass(frozen=True)
class AttemptRecord:
    """One HTTP attempt as seen by the contract.

    ``headers`` are the conditional headers the contract asked feedparser to
    send; the transport test additionally records the exact wire headers.
    """

    sequence: int
    url: str
    headers: dict[str, str]
    kind: str
    status: int | None = None
    final_url: str | None = None
    redirected: bool = False


@dataclass(frozen=True)
class NextStep:
    """The next action the caller should take.

    For :data:`REFETCH_REQUIRED` this is an unconditional supplementary read:
    ``headers`` is intentionally empty so no ``If-None-Match`` or
    ``If-Modified-Since`` is sent.
    """

    action: str
    reason: str
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    instruction: str = ""


@dataclass(frozen=True)
class Commit:
    """A durable write to the collection repository."""

    source_id: str
    generation: int
    entry_ids: tuple[str, ...]
    final_url: str | None
    validator: Validator | None


@dataclass(frozen=True)
class CollectionView:
    """The last committed contents of one source in the collection store."""

    source_id: str
    generation: int
    entries: tuple[dict[str, Any], ...] = ()
    commit: Commit | None = None


@dataclass(frozen=True)
class ContentSnapshot:
    """The retained parsed result for one content generation.

    This is the "old parse result" the application may reclaim. It is the
    evidence that lets a ``304`` keep the original entries on display.
    """

    source_id: str
    generation: int
    validator: Validator
    entries: tuple[dict[str, Any], ...]
    feed: dict[str, Any]
    entry_ids: tuple[str, ...]


@dataclass
class SourceState:
    """The contract's per-source handoff memory."""

    source_id: str
    url: str
    validator: Validator | None = None
    generation: int = 0
    canonical_url: str | None = None


@dataclass
class HandoffResult:
    """The contract result delivered to the scheduler/display layer.

    ``entries`` is the display payload for ``fresh`` and ``reused`` outcomes
    and ``None`` for ``refetch_required``/``failed`` so callers can never
    mistake an empty ``304`` payload for content.
    """

    outcome: str
    source_id: str
    generation: int
    reason: str
    message: str
    request_headers: dict[str, str]
    url: str
    entries: list[dict[str, Any]] | None = None
    http_status: int | None = None
    final_url: str | None = None
    validator: Validator | None = None
    next_step: NextStep | None = None
    attempts: list[AttemptRecord] = field(default_factory=list)
    events: list[str] = field(default_factory=list)
    commit: Commit | None = None
    supplemented: bool = False
    supplement_count: int = 0


@runtime_checkable
class EntryRepository(Protocol):
    """Durable collection database: entries keyed by logical source."""

    def load(self, source_id: str) -> CollectionView: ...

    def commit(
        self,
        source_id: str,
        entries: list[dict[str, Any]],
        generation: int,
        *,
        final_url: str | None,
        validator: Validator | None,
    ) -> Commit: ...


@runtime_checkable
class EvidenceCache(Protocol):
    """Retained parsed snapshots (the cache the application may reclaim)."""

    def get(self, source_id: str, validator: Validator) -> ContentSnapshot | None: ...

    def put(self, snapshot: ContentSnapshot) -> None: ...

    def evict(
        self,
        *,
        source_id: str | None = None,
        etag: str | None = None,
        last_modified: str | None = None,
    ) -> int: ...


class InMemoryEntryRepository:
    """A tiny in-memory collection store with a write log for verification."""

    def __init__(self) -> None:
        self._collections: dict[str, CollectionView] = {}
        self.commits: list[Commit] = []

    def load(self, source_id: str) -> CollectionView:
        return self._collections.get(
            source_id,
            CollectionView(source_id=source_id, generation=0),
        )

    def commit(
        self,
        source_id: str,
        entries: list[dict[str, Any]],
        generation: int,
        *,
        final_url: str | None,
        validator: Validator | None,
    ) -> Commit:
        entry_ids = tuple(entry_identity(entry) for entry in entries)
        commit = Commit(
            source_id=source_id,
            generation=generation,
            entry_ids=entry_ids,
            final_url=final_url,
            validator=validator,
        )
        self.commits.append(commit)
        self._collections[source_id] = CollectionView(
            source_id=source_id,
            generation=generation,
            entries=tuple(entries),
            commit=commit,
        )
        return commit


class InMemoryEvidenceCache:
    """Retains the latest parsed snapshot per source, indexable by marker."""

    def __init__(self) -> None:
        self._snapshots: dict[str, ContentSnapshot] = {}
        self.eviction_log: list[str] = []

    def get(self, source_id: str, validator: Validator) -> ContentSnapshot | None:
        snapshot = self._snapshots.get(source_id)
        if snapshot is None:
            return None
        if validator.matches_marker(snapshot.validator):
            return snapshot
        return None

    def put(self, snapshot: ContentSnapshot) -> None:
        self._snapshots[snapshot.source_id] = snapshot

    def evict(
        self,
        *,
        source_id: str | None = None,
        etag: str | None = None,
        last_modified: str | None = None,
    ) -> int:
        removed = 0
        for current_source_id in list(self._snapshots):
            snapshot = self._snapshots[current_source_id]
            matched = (
                source_id == current_source_id
                or (etag is not None and snapshot.validator.etag == etag)
                or (
                    last_modified is not None
                    and snapshot.validator.last_modified == last_modified
                )
            )
            if matched:
                del self._snapshots[current_source_id]
                removed += 1
                marker = snapshot.validator.etag or snapshot.validator.last_modified
                self.eviction_log.append(f"evicted:{current_source_id}:{marker}")
        return removed

    def size(self) -> int:
        return len(self._snapshots)


def entry_identity(entry: dict[str, Any]) -> str:
    """Return the public, body-independent identity of a feed entry.

    Prefers the Atom/RSS guid-like ``id``, then the entry link, then the
    title, so generation checks can follow the same entries across a
    redirect.
    """
    identity = entry.get("id") or entry.get("link") or entry.get("title") or ""
    return str(identity)


FeedFetcher = Callable[..., Any]


def _feedparser_fetcher(
    url: str,
    *,
    etag: str | None = None,
    modified: str | None = None,
) -> Any:
    """Default transport: the real feedparser URL parsing path."""
    return _default_parse(url, etag=etag, modified=modified)


class IncrementalCollector:
    """Reference implementation of the cache handoff contract.

    Typical caller-driven usage::

        collector = IncrementalCollector()
        first = collector.poll("news", "https://example.test/feed.xml")
        # first.outcome == "fresh"; render first.entries at first.generation

        second = collector.poll("news")  # sends the saved ETag/Last-Modified
        if second.outcome == "reused":
            render second.entries at second.generation
        elif second.outcome == "refetch_required":
            # The caller owns the next step; execute it explicitly:
            third = collector.supplementary_read("news")
            render third.entries at third.generation

    Set ``auto_supplement=True`` on :meth:`poll` to let the collector perform
    the supplementary read immediately after a ``304`` with missing evidence;
    the returned result then describes the re-acquired full content.
    """

    def __init__(
        self,
        repository: EntryRepository | None = None,
        evidence: EvidenceCache | None = None,
        fetcher: FeedFetcher | None = None,
    ) -> None:
        self.repository: EntryRepository = repository or InMemoryEntryRepository()
        self.evidence: EvidenceCache = evidence or InMemoryEvidenceCache()
        self.fetcher: FeedFetcher = fetcher or _feedparser_fetcher
        self.states: dict[str, SourceState] = {}
        self.attempts: list[AttemptRecord] = []
        self.supplementary_reads: int = 0

    def remember(
        self,
        source_id: str,
        url: str,
        *,
        etag: str | None = None,
        last_modified: str | None = None,
        generation: int = 0,
        canonical_url: str | None = None,
    ) -> SourceState:
        """Seed handoff memory (e.g. a scheduler restart with saved markers)."""
        state = SourceState(
            source_id=source_id,
            url=url,
            validator=Validator(
                etag=etag,
                last_modified=last_modified,
                origin_url=canonical_url or url,
            )
            if (etag or last_modified)
            else None,
            generation=generation,
            canonical_url=canonical_url,
        )
        self.states[source_id] = state
        return state

    def poll(
        self,
        source_id: str,
        url: str | None = None,
        *,
        etag: str | None = None,
        last_modified: str | None = None,
        use_conditionals: bool = True,
        auto_supplement: bool = False,
    ) -> HandoffResult:
        """Run one incremental collection cycle for ``source_id``.

        The saved validator from the previous full fetch is sent as
        conditional headers. Pass ``etag``/``last_modified`` to supply the
        scheduler's persisted markers directly; pass
        ``use_conditionals=False`` for an ordinary unconditional fetch.
        """
        state = self._state(source_id, url)
        if etag is not None or last_modified is not None:
            previous_origin = state.validator.origin_url if state.validator else None
            state.validator = Validator(
                etag=etag,
                last_modified=last_modified,
                origin_url=previous_origin or state.url,
            )

        if not use_conditionals:
            parsed, attempt, headers = self._run_fetch(state, kind="unconditional")
            return self._ingest_full(state, parsed, attempt, headers)

        kind = "conditional" if state.validator is not None else "unconditional"
        parsed, attempt, headers = self._run_fetch(state, kind=kind)
        return self._interpret(
            state,
            parsed,
            attempt,
            headers,
            auto_supplement=auto_supplement,
        )

    def fetch_unconditional(
        self,
        source_id: str,
        url: str | None = None,
    ) -> HandoffResult:
        """Perform an ordinary fetch with no conditional headers.

        The full body is ingested directly as a new generation. This is the
        required escape hatch for callers that do not have a usable marker
        or choose to refresh unconditionally.
        """
        state = self._state(source_id, url)
        parsed, attempt, headers = self._run_fetch(state, kind="unconditional")
        return self._ingest_full(state, parsed, attempt, headers)

    def supplementary_read(
        self,
        source_id: str,
        *,
        reason: str = REASON_NOT_MODIFIED_EVIDENCE_MISSING,
    ) -> HandoffResult:
        """Execute the contract's prescribed next step: an unconditional read.

        No validator headers are sent, so the server returns the full
        representation (following any migration redirect). The result is
        ingested as a new generation and re-anchors the marker to the final
        URL.
        """
        state = self._state(source_id)
        self.supplementary_reads += 1
        parsed, attempt, headers = self._run_fetch(state, kind="supplementary")
        if self._is_failure(parsed):
            return self._build_failed(
                state,
                parsed,
                attempt,
                headers,
                reason=REASON_TRANSPORT_ERROR,
                message=(
                    "Supplementary read failed before a response status "
                    "was available."
                ),
            )
        if parsed.get("status") == 304:
            return HandoffResult(
                outcome=REFETCH_REQUIRED,
                source_id=source_id,
                generation=state.generation,
                reason=REASON_SUPPLEMENT_STILL_NOT_MODIFIED,
                message=(
                    "The unconditional supplementary read still returned 304 "
                    "without a body; evidence cannot be restored automatically."
                ),
                request_headers=headers,
                url=attempt.url,
                http_status=304,
                validator=state.validator,
                next_step=NextStep(
                    action=ACTION_RETRY,
                    reason=REASON_SUPPLEMENT_STILL_NOT_MODIFIED,
                    url=state.url,
                    instruction=(
                        "Investigate the transport/cache configuration " "and retry."
                    ),
                ),
                attempts=[attempt],
                supplement_count=self.supplementary_reads,
            )
        result = self._ingest_full(state, parsed, attempt, headers)
        result.supplemented = True
        result.supplement_count = self.supplementary_reads
        result.events.append(f"supplementary_read_after:{reason}")
        return result

    def ingest_parsed(
        self,
        source_id: str,
        parsed: Any,
        *,
        url: str | None = None,
    ) -> HandoffResult:
        """Commit a parse result obtained through the caller's own transport.

        This lets callers with a custom HTTP stack feed a full ``200``
        feedparser result into the same generation/repository contract.
        """
        state = self._state(source_id, url)
        attempt = AttemptRecord(
            sequence=len(self.attempts) + 1,
            url=state.url,
            headers={},
            kind="caller-provided",
            status=parsed.get("status") if hasattr(parsed, "get") else None,
            final_url=parsed.get("href") if hasattr(parsed, "get") else None,
            redirected=bool(parsed.get("redirect_history"))
            if hasattr(parsed, "get")
            else False,
        )
        self.attempts.append(attempt)
        return self._ingest_full(state, parsed, attempt, {})

    # ------------------------------------------------------------------
    # Internal decision logic
    # ------------------------------------------------------------------

    def _state(self, source_id: str, url: str | None = None) -> SourceState:
        state = self.states.get(source_id)
        if state is None:
            if not url:
                raise KeyError(f"unknown source {source_id!r}; pass its URL first")
            state = SourceState(source_id=source_id, url=url)
            self.states[source_id] = state
        elif url:
            state.url = url
        return state

    def _run_fetch(
        self,
        state: SourceState,
        *,
        kind: str,
    ) -> tuple[Any, AttemptRecord, dict[str, str]]:
        validator = state.validator if kind == "conditional" else None
        headers = validator.conditional_headers() if validator is not None else {}
        parsed = self.fetcher(
            state.url,
            etag=validator.etag if validator is not None else None,
            modified=validator.last_modified if validator is not None else None,
        )
        status = parsed.get("status") if hasattr(parsed, "get") else None
        final_url = parsed.get("href") if hasattr(parsed, "get") else None
        redirected = (
            bool(parsed.get("redirect_history")) if hasattr(parsed, "get") else False
        )
        attempt = AttemptRecord(
            sequence=len(self.attempts) + 1,
            url=state.url,
            headers=dict(headers),
            kind=kind,
            status=status,
            final_url=final_url,
            redirected=redirected,
        )
        self.attempts.append(attempt)
        return parsed, attempt, dict(headers)

    @staticmethod
    def _is_failure(parsed: Any) -> bool:
        if not hasattr(parsed, "get"):
            return True
        if parsed.get("bozo") and parsed.get("status") is None:
            return True
        return parsed.get("status") is None

    def _interpret(
        self,
        state: SourceState,
        parsed: Any,
        attempt: AttemptRecord,
        headers: dict[str, str],
        *,
        auto_supplement: bool,
    ) -> HandoffResult:
        if self._is_failure(parsed):
            return self._build_failed(
                state,
                parsed,
                attempt,
                headers,
                reason=REASON_TRANSPORT_ERROR,
                message=(
                    "The conditional fetch failed before an HTTP status was "
                    "available; the collection repository was not modified."
                ),
            )

        status = parsed.get("status")
        if status == 304:
            return self._handle_not_modified(
                state,
                parsed,
                attempt,
                headers,
                auto_supplement=auto_supplement,
            )

        # A full representation (requests follows redirects, so a migrated
        # feed arrives here with the final 200 status).
        return self._ingest_full(state, parsed, attempt, headers)

    def _handle_not_modified(
        self,
        state: SourceState,
        parsed: Any,
        attempt: AttemptRecord,
        headers: dict[str, str],
        *,
        auto_supplement: bool,
    ) -> HandoffResult:
        response_headers = parsed.get("headers") or {}
        saved_validator = state.validator
        confirmed = Validator(
            etag=(
                parsed.get("etag")
                or response_headers.get("etag")
                or (saved_validator.etag if saved_validator else None)
                or None
            ),
            last_modified=(
                parsed.get("modified")
                or response_headers.get("last-modified")
                or (saved_validator.last_modified if saved_validator else None)
                or None
            ),
            origin_url=parsed.get("href") or state.url,
        )

        snapshot = (
            self.evidence.get(state.source_id, confirmed)
            if state.validator is not None
            else None
        )
        if snapshot is not None:
            if state.validator is not None:
                state.validator = confirmed
            return HandoffResult(
                outcome=REUSED,
                source_id=state.source_id,
                generation=snapshot.generation,
                reason=REASON_NOT_MODIFIED_RETAINED,
                message=(
                    "304 Not Modified and the retained parse snapshot matches "
                    "the saved validator; the original entries remain current."
                ),
                entries=list(snapshot.entries),
                request_headers=headers,
                url=attempt.url,
                http_status=304,
                final_url=parsed.get("href"),
                validator=confirmed,
                next_step=NextStep(
                    action=ACTION_NONE,
                    reason=REASON_NOT_MODIFIED_RETAINED,
                    instruction="Keep displaying the retained generation.",
                ),
                attempts=[attempt],
                events=["not_modified", "evidence_retained"],
            )

        reason = REASON_NOT_MODIFIED_EVIDENCE_MISSING
        message = (
            "304 Not Modified carries no body and the parsed snapshot for the "
            "saved validator was reclaimed or is missing; the empty result "
            "must not overwrite the collection repository. Perform an "
            "unconditional supplementary read to re-acquire the content."
        )
        result = HandoffResult(
            outcome=REFETCH_REQUIRED,
            source_id=state.source_id,
            generation=state.generation,
            reason=reason,
            message=message,
            entries=None,
            request_headers=headers,
            url=attempt.url,
            http_status=304,
            final_url=parsed.get("href"),
            validator=state.validator,
            next_step=NextStep(
                action=ACTION_SUPPLEMENTARY_READ,
                reason=reason,
                url=state.url,
                headers={},
                instruction=(
                    "Call supplementary_read(source_id) (or issue a plain GET "
                    "without If-None-Match/If-Modified-Since) and commit the "
                    "full body."
                ),
            ),
            attempts=[attempt],
            events=["not_modified", EVENT_EVIDENCE_EVICTED],
        )
        if auto_supplement:
            supplemented = self.supplementary_read(
                state.source_id,
                reason=reason,
            )
            supplemented.attempts = [attempt, *supplemented.attempts]
            supplemented.supplement_count = self.supplementary_reads
            return supplemented
        return result

    def _ingest_full(
        self,
        state: SourceState,
        parsed: Any,
        attempt: AttemptRecord,
        headers: dict[str, str],
    ) -> HandoffResult:
        entries = list(parsed.get("entries") or [])
        feed = dict(parsed.get("feed") or {})
        new_generation = state.generation + 1
        final_url = parsed.get("href") or state.url
        redirect_chain = list(parsed.get("redirect_history") or [])
        redirected = (
            bool(redirect_chain)
            or (state.canonical_url is not None and state.canonical_url != final_url)
            or final_url != state.url
        )

        new_validator = Validator(
            etag=parsed.get("etag") or None,
            last_modified=parsed.get("modified") or None,
            origin_url=final_url,
        )

        events: list[str] = ["full_content"]
        reason = REASON_FULL_FETCH
        if redirected:
            reason = REASON_REDIRECTED_FULL_FETCH
            events.append(EVENT_REDIRECT_FOLLOWED)
        previous_validator = state.validator
        if (
            previous_validator is not None
            and new_validator.etag
            and previous_validator.etag == new_validator.etag
            and previous_validator.origin_url
            and previous_validator.origin_url != final_url
        ):
            events.append(EVENT_MARKER_REBOUND)
        if state.canonical_url is not None and state.canonical_url != final_url:
            events.append(EVENT_CANONICAL_REANCHORED)

        snapshot = ContentSnapshot(
            source_id=state.source_id,
            generation=new_generation,
            validator=new_validator,
            entries=tuple(entries),
            feed=feed,
            entry_ids=tuple(entry_identity(entry) for entry in entries),
        )
        self.evidence.put(snapshot)
        commit = self.repository.commit(
            state.source_id,
            entries,
            new_generation,
            final_url=final_url,
            validator=new_validator,
        )

        state.generation = new_generation
        state.validator = new_validator
        state.canonical_url = final_url

        return HandoffResult(
            outcome=FRESH,
            source_id=state.source_id,
            generation=new_generation,
            reason=reason,
            message=(
                "Full feed content parsed and committed; the display side "
                "should render this generation."
                + (
                    " The source redirected to a new URL and the validator "
                    "identity was re-anchored."
                    if redirected
                    else ""
                )
            ),
            entries=entries,
            request_headers=headers,
            url=attempt.url,
            http_status=parsed.get("status"),
            final_url=final_url,
            validator=new_validator,
            next_step=NextStep(
                action=ACTION_NONE,
                reason=reason,
                instruction="Display the committed generation.",
            ),
            attempts=[attempt],
            events=events,
            commit=commit,
        )

    def _build_failed(
        self,
        state: SourceState,
        parsed: Any,
        attempt: AttemptRecord,
        headers: dict[str, str],
        *,
        reason: str,
        message: str,
    ) -> HandoffResult:
        exception = parsed.get("bozo_exception") if hasattr(parsed, "get") else None
        if exception is not None:
            message = f"{message} ({type(exception).__name__}: {exception})"
        return HandoffResult(
            outcome=FAILED,
            source_id=state.source_id,
            generation=state.generation,
            reason=reason,
            message=message,
            entries=None,
            request_headers=headers,
            url=attempt.url,
            http_status=parsed.get("status") if hasattr(parsed, "get") else None,
            final_url=parsed.get("href") if hasattr(parsed, "get") else None,
            validator=state.validator,
            next_step=NextStep(
                action=ACTION_RETRY,
                reason=reason,
                url=state.url,
                headers=state.validator.conditional_headers()
                if state.validator is not None
                else {},
                instruction="Retry the conditional poll with the saved validator.",
            ),
            attempts=[attempt],
            events=["transport_error"],
        )


__all__ = [
    "ACTION_NONE",
    "ACTION_RETRY",
    "ACTION_SUPPLEMENTARY_READ",
    "AttemptRecord",
    "CollectionView",
    "Commit",
    "ContentSnapshot",
    "EntryRepository",
    "EvidenceCache",
    "FAILED",
    "FRESH",
    "HandoffResult",
    "InMemoryEntryRepository",
    "InMemoryEvidenceCache",
    "IncrementalCollector",
    "NextStep",
    "REFETCH_REQUIRED",
    "REUSED",
    "REASON_FULL_FETCH",
    "REASON_NOT_MODIFIED_EVIDENCE_MISSING",
    "REASON_NOT_MODIFIED_MARKER_MISMATCH",
    "REASON_NOT_MODIFIED_RETAINED",
    "REASON_REDIRECTED_FULL_FETCH",
    "REASON_SUPPLEMENT_STILL_NOT_MODIFIED",
    "REASON_TRANSPORT_ERROR",
    "SourceState",
    "Validator",
    "entry_identity",
]
