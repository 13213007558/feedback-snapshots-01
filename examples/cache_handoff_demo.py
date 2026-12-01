#!/usr/bin/env python3
"""Runnable walkthrough of the incremental cache handoff contract.

This demo scripts a local transport for one logical subscription and replays
the acceptance scenario from the task:

    1. The source returns the full feed body with ETag + Last-Modified.
    2. The application reclaims the parsed snapshot tied to the ETag.
    3. The conditional poll receives 304 Not Modified.
    4. The contract returns ``refetch_required`` with a reason and the
       ``supplementary_read`` next step; the empty 304 never touches the
       collection store.
    5. The caller performs the unconditional supplementary read; the source
       redirects to another URL that echoes the same ETag. The redirected
       body is ingested as generation 2 and the marker is re-anchored.

A second short run shows the ``reused`` branch when the old parse result is
still retained, plus a plain unconditional fetch.

Run with the project environment::

    .venv/bin/python examples/cache_handoff_demo.py
"""

from __future__ import annotations

import pathlib
import sys

# Allow running directly from a checkout without an installed feedparser.
ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import feedparser  # noqa: E402
from feedparser import cache_handoff as handoff  # noqa: E402

SOURCE_ID = "demo-subscription"
OLD_URL = "http://local-demo/old/feed.xml"
NEW_URL = "http://local-demo/new/feed.xml"
ETAG = '"demo-marker-1"'
LAST_MODIFIED = "Tue, 01 Dec 2026 09:00:00 GMT"

FEED_XML = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<rss version="2.0"><channel><title>Demo Daily</title>'
    b"<link>http://local-demo/</link><description>handoff</description>"
    b'<item><guid isPermaLink="false">entry-1</guid><title>First entry</title></item>'
    b'<item><guid isPermaLink="false">entry-2</guid><title>Second entry</title></item>'
    b"</channel></rss>"
)


class ScriptedLocalTransport:
    """In-process stand-in for the local HTTP transport used in the tests.

    It records the conditional headers the contract asks feedparser to send
    and returns real feedparser parse results for the scripted responses.
    """

    def __init__(self) -> None:
        self.sent_headers: list[dict[str, str]] = []
        self.old_calls = 0
        self.migrated = False

    def migrate(self) -> None:
        self.migrated = True

    def __call__(
        self, url: str, *, etag: str | None = None, modified: str | None = None
    ):
        headers = handoff.Validator(
            etag=etag, last_modified=modified
        ).conditional_headers()
        self.sent_headers.append(dict(headers))

        if url == NEW_URL:
            return self._full_response(NEW_URL, redirect_history=[OLD_URL])

        self.old_calls += 1
        if self.old_calls == 1:
            return self._full_response(OLD_URL)
        if self.old_calls == 2:
            return feedparser.util.FeedParserDict(
                status=304,
                headers={"etag": ETAG, "last-modified": LAST_MODIFIED},
                etag=ETAG,
                modified=LAST_MODIFIED,
                href=OLD_URL,
                entries=[],
                feed=feedparser.util.FeedParserDict(),
                bozo=False,
            )
        if self.migrated:
            # The supplementary read follows the migration redirect; the
            # fetcher seam models the final response at the new URL.
            return self._full_response(NEW_URL, redirect_history=[OLD_URL])
        raise RuntimeError("unscripted call to the old URL")

    @staticmethod
    def _full_response(final_url: str, *, redirect_history=None):
        parsed = feedparser.parse(FEED_XML)
        parsed["status"] = 200
        parsed["href"] = final_url
        parsed["etag"] = ETAG
        parsed["modified"] = LAST_MODIFIED
        parsed["headers"] = {
            "content-type": "application/rss+xml",
            "etag": ETAG,
            "last-modified": LAST_MODIFIED,
        }
        if redirect_history:
            parsed["redirect_history"] = redirect_history
        return parsed


class Display:
    def __init__(self) -> None:
        self.generations: list[int] = []

    def show(self, result: handoff.HandoffResult) -> None:
        if result.outcome in (handoff.FRESH, handoff.REUSED):
            self.generations.append(result.generation)
            ids = [handoff.entry_identity(entry) for entry in result.entries or []]
            print(f"  display <- generation {result.generation}: {ids}")


def line(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> int:
    print("Cache handoff contract walkthrough")
    print(f"source: {OLD_URL} -> redirect target: {NEW_URL}")
    print(f"marker: ETag={ETAG} Last-Modified={LAST_MODIFIED}")

    transport = ScriptedLocalTransport()
    collector = handoff.IncrementalCollector(fetcher=transport)
    display = Display()

    line("1. First ordinary fetch returns the body (generation 1)")
    first = collector.poll(SOURCE_ID, OLD_URL)
    print(
        f"  outcome={first.outcome} reason={first.reason} generation={first.generation}"
    )
    print(f"  request headers sent: {transport.sent_headers[-1] or '(unconditional)'}")
    display.show(first)

    line("2. Application reclaims the parsed result for the ETag")
    removed = collector.evidence.evict(etag=ETAG)
    print(
        f"  evidence snapshots removed: {removed}; retained: {collector.evidence.size()}"
    )

    line("3. Scheduled conditional poll -> 304 with no body")
    second = collector.poll(SOURCE_ID)
    print(f"  outcome={second.outcome} reason={second.reason}")
    print(f"  conditional headers sent: {transport.sent_headers[-1]}")
    print(f"  entries handed to display: {second.entries}")
    print(
        f"  next step -> action={second.next_step.action} "
        f"url={second.next_step.url} headers={second.next_step.headers}"
    )
    stored = collector.repository.load(SOURCE_ID)
    print(
        f"  collection store untouched at generation {stored.generation} "
        f"with {len(stored.entries)} entries"
    )
    print(f"  supplementary reads so far: {collector.supplementary_reads}")

    line("4. Source migrates; new URL serves the same marker value")
    transport.migrate()

    line("5. Caller executes the prescribed supplementary read")
    third = collector.supplementary_read(SOURCE_ID, reason=second.reason)
    print(
        f"  outcome={third.outcome} reason={third.reason} generation={third.generation}"
    )
    print(f"  events={third.events}")
    print(
        f"  final_url={third.final_url}; marker origin={third.validator.origin_url} "
        f"etag={third.validator.etag}"
    )
    print(
        f"  supplement request headers: {transport.sent_headers[-1] or '(unconditional)'}"
    )
    print(f"  supplementary reads total: {collector.supplementary_reads}")
    display.show(third)
    print(f"  display generation sequence: {display.generations}")
    print(
        f"  repository commits: "
        f"{[(c.generation, c.final_url, c.entry_ids) for c in collector.repository.commits]}"
    )

    line("6. Retained-evidence branch: 304 reuses the original generation")
    transport2 = ScriptedLocalTransport()
    collector2 = handoff.IncrementalCollector(fetcher=transport2)
    display2 = Display()
    fresh = collector2.poll("other", OLD_URL)
    display2.show(fresh)
    reused = collector2.poll("other")
    print(
        f"  outcome={reused.outcome} reason={reused.reason} generation={reused.generation}"
    )
    print(f"  conditional headers sent: {transport2.sent_headers[-1]}")
    print(
        f"  next step action={reused.next_step.action}; "
        f"supplementary reads={collector2.supplementary_reads}"
    )
    display2.show(reused)
    print(f"  display generation sequence: {display2.generations}")

    line("7. Plain unconditional fetch stays directly usable")
    transport3 = ScriptedLocalTransport()
    # A fresh transport whose first call is an unconditional fetch.
    plain = handoff.IncrementalCollector(fetcher=transport3).fetch_unconditional(
        "plain", OLD_URL
    )
    print(
        f"  outcome={plain.outcome} generation={plain.generation} "
        f"entries={len(plain.entries or [])}"
    )
    print(f"  request headers sent: {transport3.sent_headers[-1] or '(unconditional)'}")

    print("\nAll handoff branches demonstrated successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
