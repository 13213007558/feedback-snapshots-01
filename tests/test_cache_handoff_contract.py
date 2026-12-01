"""Acceptance contract tests for incremental feed cache handoff.

The scenario (see the task prompt) drives one logical source through a local
scripted HTTP transport:

1. The source returns the full feed body (200) with a saved ETag/Last-Modified.
2. Between responses the application reclaims the parsed snapshot tied to the
   ETag ("remove old content").
3. The scheduled conditional request returns 304 Not Modified; the contract
   must hand the reason and a supplementary-read next step to the caller and
   must never let the empty 304 result overwrite the collection repository.
4. The caller performs the supplementary read; the source now redirects to
   another URL that issues the *same* validator value. The redirected body is
   ingested as a new content generation and the marker is re-anchored.

The tests audit the actual wire headers recorded by the `responses` transport
(which sits in front of feedparser's real requests-based HTTP path), the
content generations delivered to the display sink, and whether a
supplementary read was initiated.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest
import responses

import feedparser
from feedparser import cache_handoff as handoff
from feedparser.http import conditional_headers

SOURCE_ID = "subscription-migration-57061"
OLD_URL = "http://feed-handoff.local/source/feed.xml"
NEW_URL = "http://feed-handoff.local/moved/feed.xml"
MARKER_ETAG = '"handoff-marker-20261201"'
MARKER_LAST_MODIFIED = "Tue, 01 Dec 2026 09:00:00 GMT"


def _rss_body(item_ids=("item-1", "item-2"), title="Handoff Daily") -> bytes:
    items = "".join(
        "<item>"
        f'<guid isPermaLink="false">{item_id}</guid>'
        f"<title>Entry {item_id}</title>"
        f"<link>http://feed-handoff.local/items/{item_id}</link>"
        "</item>"
        for item_id in item_ids
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<rss version="2.0">'
        f"<channel><title>{title}</title>"
        "<link>http://feed-handoff.local/</link>"
        "<description>cache handoff scenario</description>"
        f"{items}</channel></rss>"
    ).encode("utf-8")


FEED_BODY = _rss_body()


@dataclass(frozen=True)
class DisplayPacket:
    generation: int
    entry_ids: tuple[str, ...]
    final_url: str | None


class DisplaySink:
    """The presentation side: it only ever receives displayable packets."""

    def __init__(self) -> None:
        self.packets: list[DisplayPacket] = []

    def show(self, result: handoff.HandoffResult) -> None:
        if result.outcome in (handoff.FRESH, handoff.REUSED) and result.entries:
            self.packets.append(
                DisplayPacket(
                    generation=result.generation,
                    entry_ids=tuple(
                        handoff.entry_identity(entry) for entry in result.entries
                    ),
                    final_url=result.final_url,
                )
            )

    @property
    def generations(self) -> list[int]:
        return [packet.generation for packet in self.packets]

    @property
    def current_ids(self) -> tuple[str, ...]:
        return self.packets[-1].entry_ids if self.packets else ()

    @property
    def current_generation(self) -> int:
        return self.packets[-1].generation if self.packets else 0


class ScriptedLocalTransport:
    """Stateful local transport implementing the three-response script.

    Registered on the isolated ``responses.RequestsMock`` fixture (rather
    than the session-wide default mock started by tests/conftest.py), so
    feedparser performs its real requests call and redirect handling while
    every wire request is captured in the mock's ``calls`` log.
    """

    def __init__(
        self,
        *,
        body: bytes = FEED_BODY,
        etag: str = MARKER_ETAG,
        last_modified: str = MARKER_LAST_MODIFIED,
        old_url: str = OLD_URL,
        new_url: str = NEW_URL,
    ) -> None:
        self.body = body
        self.etag = etag
        self.last_modified = last_modified
        self.old_url = old_url
        self.new_url = new_url
        self.old_calls = 0
        self.new_calls = 0
        self.migrated = False

    def register(self, transport_mock: responses.RequestsMock) -> None:
        transport_mock.add_callback("GET", self.old_url, self._old_callback)
        transport_mock.add_callback("GET", self.new_url, self._new_callback)

    def migrate_to_other_url_same_marker(self) -> None:
        """Gap action 2: the source redirects to a new origin.

        The new origin emits the same ETag value, modelling a migrated
        subscription whose marker value happens to be identical.
        """
        self.migrated = True

    def _marker_headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/rss+xml; charset=utf-8"}
        if self.etag:
            headers["ETag"] = self.etag
        if self.last_modified:
            headers["Last-Modified"] = self.last_modified
        return headers

    def _old_callback(self, request):
        self.old_calls += 1
        if self.old_calls == 1:
            # Logical response 1: the full body on the original URL.
            return 200, self._marker_headers(), self.body
        if self.old_calls == 2:
            # Logical response 2: the scheduled conditional poll -> 304.
            headers = {}
            if self.etag:
                headers["ETag"] = self.etag
            if self.last_modified:
                headers["Last-Modified"] = self.last_modified
            return 304, headers, b""
        # Logical response 3: the supplementary read after migration.
        if self.migrated:
            return 302, {"Location": self.new_url}, b""
        return 500, {"Content-Type": "text/plain"}, b"script exhausted before migration"

    def _new_callback(self, request):
        self.new_calls += 1
        # The redirected body, served by another URL with the same marker.
        return 200, self._marker_headers(), self.body


@pytest.fixture
def rsps() -> responses.RequestsMock:
    """An isolated local transport mock.

    tests/conftest.py starts the session-wide default `responses` mock that
    other modules register fixtures on at collection time. A dedicated
    RequestsMock context nests its own HTTPAdapter patch and registry, so this
    module's scripted transport never resets or shadows those shared
    registrations.
    """
    with responses.RequestsMock() as transport_mock:
        yield transport_mock


def _conditional_wire_headers(call) -> dict[str, str]:
    return {
        name: value
        for name, value in call.request.headers.items()
        if name.lower() in ("if-none-match", "if-modified-since")
    }


def test_full_migration_sequence_handoff_headers_generations_and_supplement(
    rsps: responses.RequestsMock,
) -> None:
    transport = ScriptedLocalTransport()
    transport.register(rsps)
    collector = handoff.IncrementalCollector()
    display = DisplaySink()

    # ---- Response 1: ordinary fetch returns the full body --------------
    first = collector.poll(SOURCE_ID, OLD_URL)
    assert first.outcome == handoff.FRESH
    assert first.reason == handoff.REASON_FULL_FETCH
    assert first.generation == 1
    assert [handoff.entry_identity(entry) for entry in first.entries] == [
        "item-1",
        "item-2",
    ]
    assert first.validator is not None
    assert first.validator.etag == MARKER_ETAG
    assert first.validator.last_modified == MARKER_LAST_MODIFIED
    assert first.validator.origin_url == OLD_URL
    display.show(first)
    assert display.generations == [1]

    assert len(rsps.calls) == 1
    assert _conditional_wire_headers(rsps.calls[0]) == {}

    # ---- Gap action 1: the app reclaims the ETag's parsed result --------
    assert collector.evidence.evict(etag=MARKER_ETAG) == 1
    assert collector.evidence.size() == 0

    # ---- Response 2: conditional poll -> 304, evidence gone --------------
    second = collector.poll(SOURCE_ID)
    assert second.outcome == handoff.REFETCH_REQUIRED
    assert second.reason == handoff.REASON_NOT_MODIFIED_EVIDENCE_MISSING
    assert second.entries is None
    assert second.generation == 1  # last durable generation stays authoritative
    assert second.http_status == 304
    assert second.next_step is not None
    assert second.next_step.action == handoff.ACTION_SUPPLEMENTARY_READ
    assert second.next_step.url == OLD_URL
    assert second.next_step.headers == {}  # the补读 must be unconditional

    # The exact conditional headers were emitted on the wire.
    wire_second = rsps.calls[1].request.headers
    assert wire_second["If-None-Match"] == MARKER_ETAG
    assert wire_second["If-Modified-Since"] == MARKER_LAST_MODIFIED
    assert second.request_headers["If-None-Match"] == MARKER_ETAG

    # The caller-driven contract has not started any补读 yet.
    assert collector.supplementary_reads == 0

    # The empty 304 result must not overwrite the collection database.
    stored = collector.repository.load(SOURCE_ID)
    assert stored.generation == 1
    assert tuple(handoff.entry_identity(entry) for entry in stored.entries) == (
        "item-1",
        "item-2",
    )
    assert [commit.generation for commit in collector.repository.commits] == [1]
    assert all(commit.entry_ids for commit in collector.repository.commits)

    # The display never receives an empty generation; it keeps showing gen 1.
    assert display.generations == [1]
    assert display.current_generation == 1
    assert display.current_ids == ("item-1", "item-2")

    # ---- Gap action 2: source migrates; new URL echoes the same marker --
    transport.migrate_to_other_url_same_marker()

    # ---- Response 3: the caller follows the contract's next step ------
    third = collector.supplementary_read(SOURCE_ID, reason=second.reason)
    assert collector.supplementary_reads == 1
    assert third.outcome == handoff.FRESH
    assert third.generation == 2  # a new content generation after re-acquisition
    assert third.supplemented is True
    assert third.reason == handoff.REASON_REDIRECTED_FULL_FETCH
    assert handoff.EVENT_REDIRECT_FOLLOWED in third.events
    assert handoff.EVENT_MARKER_REBOUND in third.events
    assert third.final_url == NEW_URL
    assert third.url == OLD_URL
    # Same marker value, now bound to the other URL.
    assert third.validator is not None
    assert third.validator.etag == MARKER_ETAG
    assert third.validator.origin_url == NEW_URL
    assert [handoff.entry_identity(entry) for entry in third.entries] == [
        "item-1",
        "item-2",
    ]
    display.show(third)
    assert display.generations == [1, 2]
    assert display.current_generation == 2
    assert display.current_ids == ("item-1", "item-2")

    # ---- Wire audit across all four HTTP requests ----------------------
    assert len(rsps.calls) == 4
    call_initial, call_conditional, call_supplement, call_redirect_target = rsps.calls
    assert call_initial.request.url == OLD_URL
    assert _conditional_wire_headers(call_initial) == {}

    assert call_conditional.request.url == OLD_URL
    assert call_conditional.request.headers["If-None-Match"] == MARKER_ETAG
    assert call_conditional.request.headers["If-Modified-Since"] == MARKER_LAST_MODIFIED

    # The supplementary read and its redirect target are unconditional.
    assert call_supplement.request.url == OLD_URL
    assert _conditional_wire_headers(call_supplement) == {}
    assert call_redirect_target.request.url == NEW_URL
    assert _conditional_wire_headers(call_redirect_target) == {}

    # The contract's own attempt log mirrors the wire sequence.
    assert [attempt.kind for attempt in collector.attempts] == [
        "unconditional",
        "conditional",
        "supplementary",
    ]
    assert [attempt.status for attempt in collector.attempts] == [200, 304, 200]
    assert collector.attempts[-1].final_url == NEW_URL
    assert collector.attempts[-1].redirected is True

    # The repository holds exactly the two real full generations.
    assert [commit.generation for commit in collector.repository.commits] == [1, 2]
    assert [commit.final_url for commit in collector.repository.commits] == [
        OLD_URL,
        NEW_URL,
    ]


def test_304_with_retained_evidence_keeps_entries_and_generation(
    rsps: responses.RequestsMock,
) -> None:
    transport = ScriptedLocalTransport(new_url="http://unused.local/new")
    # Only the original URL is scripted for this branch.
    rsps.add_callback("GET", OLD_URL, transport._old_callback)
    collector = handoff.IncrementalCollector()
    display = DisplaySink()

    first = collector.poll(SOURCE_ID, OLD_URL)
    assert first.outcome == handoff.FRESH
    display.show(first)

    # Evidence is intentionally NOT evicted: the old parse result is retained.
    second = collector.poll(SOURCE_ID)
    assert second.outcome == handoff.REUSED
    assert second.reason == handoff.REASON_NOT_MODIFIED_RETAINED
    assert second.generation == first.generation == 1
    assert [handoff.entry_identity(entry) for entry in second.entries] == [
        "item-1",
        "item-2",
    ]
    assert second.next_step.action == handoff.ACTION_NONE
    assert collector.supplementary_reads == 0
    display.show(second)

    # The display sees the same generation twice; the store is not rewritten.
    assert display.generations == [1, 1]
    assert [commit.generation for commit in collector.repository.commits] == [1]

    # Only two wire requests: body then conditional 304.
    assert len(rsps.calls) == 2
    wire = rsps.calls[1].request.headers
    assert wire["If-None-Match"] == MARKER_ETAG
    assert wire["If-Modified-Since"] == MARKER_LAST_MODIFIED


def test_last_modified_only_sends_if_modified_since(
    rsps: responses.RequestsMock,
) -> None:
    transport = ScriptedLocalTransport(etag="")
    rsps.add_callback("GET", OLD_URL, transport._old_callback)
    collector = handoff.IncrementalCollector()

    first = collector.poll(SOURCE_ID, OLD_URL)
    assert first.outcome == handoff.FRESH
    assert first.validator.etag is None
    assert first.validator.last_modified == MARKER_LAST_MODIFIED

    second = collector.poll(SOURCE_ID)
    assert second.outcome == handoff.REUSED
    wire = rsps.calls[1].request.headers
    assert wire["If-Modified-Since"] == MARKER_LAST_MODIFIED
    assert "If-None-Match" not in wire

    assert conditional_headers() == {}
    assert conditional_headers(etag=MARKER_ETAG) == {"If-None-Match": MARKER_ETAG}
    assert conditional_headers(last_modified=MARKER_LAST_MODIFIED) == {
        "If-Modified-Since": MARKER_LAST_MODIFIED
    }


def test_etag_only_sends_if_none_match(
    rsps: responses.RequestsMock,
) -> None:
    transport = ScriptedLocalTransport(last_modified="")
    rsps.add_callback("GET", OLD_URL, transport._old_callback)
    collector = handoff.IncrementalCollector()

    first = collector.poll(SOURCE_ID, OLD_URL)
    assert first.outcome == handoff.FRESH
    assert first.validator.etag == MARKER_ETAG
    assert first.validator.last_modified is None

    second = collector.poll(SOURCE_ID)
    assert second.outcome == handoff.REUSED
    wire = rsps.calls[1].request.headers
    assert wire["If-None-Match"] == MARKER_ETAG
    assert "If-Modified-Since" not in wire


def test_plain_unconditional_feedparser_fetch_remains_directly_usable(
    rsps: responses.RequestsMock,
) -> None:
    transport = ScriptedLocalTransport()
    rsps.add_callback("GET", OLD_URL, transport._new_callback)

    # The ordinary scheduler path with no saved validators.
    parsed = feedparser.parse(OLD_URL)
    assert parsed.status == 200
    assert [handoff.entry_identity(entry) for entry in parsed.entries] == [
        "item-1",
        "item-2",
    ]
    assert parsed.etag == MARKER_ETAG

    assert len(rsps.calls) == 1
    assert _conditional_wire_headers(rsps.calls[0]) == {}

    # The collector's explicit unconditional entry point behaves the same.
    result = handoff.IncrementalCollector().fetch_unconditional(SOURCE_ID, OLD_URL)
    assert result.outcome == handoff.FRESH
    assert result.generation == 1
    assert result.entries and len(result.entries) == 2


def test_parse_forwards_etag_modified_and_extra_request_headers(
    rsps: responses.RequestsMock,
) -> None:
    def callback(request):
        return 200, {"ETag": MARKER_ETAG}, FEED_BODY

    rsps.add_callback("GET", OLD_URL, callback)
    parsed = feedparser.parse(
        OLD_URL,
        etag=MARKER_ETAG,
        modified=MARKER_LAST_MODIFIED,
        request_headers={"Cache-Control": "no-cache"},
    )
    assert parsed.status == 200
    sent = rsps.calls[0].request.headers
    assert sent["If-None-Match"] == MARKER_ETAG
    assert sent["If-Modified-Since"] == MARKER_LAST_MODIFIED
    assert sent["Cache-Control"] == "no-cache"
    assert sent["Accept"].startswith("application/atom+xml")


def test_304_with_missing_evidence_never_commits_empty_and_caller_drives() -> None:
    """Storage-boundary safety with a scripted fetcher (no HTTP transport)."""
    repository = handoff.InMemoryEntryRepository()
    repository.commit(
        SOURCE_ID,
        [{"id": "persisted-entry", "title": "kept"}],
        1,
        final_url=OLD_URL,
        validator=handoff.Validator(MARKER_ETAG, MARKER_LAST_MODIFIED, OLD_URL),
    )
    evidence = handoff.InMemoryEvidenceCache()  # snapshot was reclaimed

    def scripted_fetcher(url, *, etag=None, modified=None):
        assert etag == MARKER_ETAG
        return feedparser.util.FeedParserDict(
            status=304,
            headers={"etag": MARKER_ETAG},
            etag=MARKER_ETAG,
            modified=MARKER_LAST_MODIFIED,
            href=url,
            entries=[],
            feed={},
            bozo=False,
        )

    collector = handoff.IncrementalCollector(
        repository=repository,
        evidence=evidence,
        fetcher=scripted_fetcher,
    )
    collector.remember(
        SOURCE_ID,
        OLD_URL,
        etag=MARKER_ETAG,
        last_modified=MARKER_LAST_MODIFIED,
        generation=1,
        canonical_url=OLD_URL,
    )

    result = collector.poll(SOURCE_ID)
    assert result.outcome == handoff.REFETCH_REQUIRED
    assert result.next_step.action == handoff.ACTION_SUPPLEMENTARY_READ
    assert result.entries is None

    stored = repository.load(SOURCE_ID)
    assert stored.generation == 1
    assert tuple(handoff.entry_identity(entry) for entry in stored.entries) == (
        "persisted-entry",
    )
    assert [commit.generation for commit in repository.commits] == [1]


def test_auto_supplement_recovers_through_unconditional_reread() -> None:
    """auto_supplement=True performs the next step and returns gen 2."""
    full = feedparser.util.FeedParserDict(
        status=200,
        headers={"etag": MARKER_ETAG, "content-type": "application/rss+xml"},
        etag=MARKER_ETAG,
        modified=MARKER_LAST_MODIFIED,
        href=NEW_URL,
        redirect_history=[OLD_URL],
        entries=[{"id": "item-1", "title": "A"}, {"id": "item-2", "title": "B"}],
        feed={"title": "Handoff Daily"},
        bozo=False,
    )
    calls = {"count": 0}

    def fetcher(url, *, etag=None, modified=None):
        calls["count"] += 1
        if calls["count"] == 1:
            assert etag == MARKER_ETAG  # the scheduled conditional poll
            return feedparser.util.FeedParserDict(
                status=304,
                headers={"etag": MARKER_ETAG},
                etag=MARKER_ETAG,
                href=url,
                entries=[],
                feed={},
                bozo=False,
            )
        # The automatic supplementary read is unconditional.
        assert etag is None and modified is None
        return full

    collector = handoff.IncrementalCollector(fetcher=fetcher)
    collector.remember(
        SOURCE_ID,
        OLD_URL,
        etag=MARKER_ETAG,
        last_modified=MARKER_LAST_MODIFIED,
        generation=1,
        canonical_url=OLD_URL,
    )
    # No retained snapshot: the ETag's parsed result was reclaimed.

    result = collector.poll(SOURCE_ID, auto_supplement=True)
    assert result.outcome == handoff.FRESH
    assert result.generation == 2
    assert result.supplemented is True
    assert collector.supplementary_reads == 1
    assert [attempt.kind for attempt in collector.attempts] == [
        "conditional",
        "supplementary",
    ]
    assert [commit.generation for commit in collector.repository.commits] == [2]
    assert result.validator.origin_url == NEW_URL
    assert handoff.EVENT_MARKER_REBOUND in result.events


def test_transport_failure_leaves_repository_untouched_and_offers_retry() -> None:
    repository = handoff.InMemoryEntryRepository()
    collector = handoff.IncrementalCollector(repository=repository)

    def failing_fetcher(url, *, etag=None, modified=None):
        return feedparser.util.FeedParserDict(
            bozo=True,
            bozo_exception=ConnectionError("local transport reset"),
            entries=[],
            feed={},
        )

    collector.fetcher = failing_fetcher
    collector.remember(SOURCE_ID, OLD_URL, etag=MARKER_ETAG, generation=1)

    result = collector.poll(SOURCE_ID)
    assert result.outcome == handoff.FAILED
    assert result.next_step.action == handoff.ACTION_RETRY
    assert "ConnectionError" in result.message
    assert repository.commits == []
