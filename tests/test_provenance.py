"""Tests for the optional entry-level provenance report."""

from __future__ import annotations

import hashlib
import io

import feedparser

VENDOR_FEED = """<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel>
<title>Vendor feed</title>
<item>
  <guid isPermaLink="false">urn:vendor:shared</guid>
  <title>Alpha</title>
  <link>http://example.test/alpha</link>
  <dc:creator>Alice</dc:creator>
  <v:label xmlns:v="urn:vendor:alpha">alpha-label</v:label>
</item>
<item>
  <guid isPermaLink="false">urn:vendor:shared</guid>
  <title>Beta</title>
  <link>http://example.test/beta</link>
  <dc:creator>Bob</dc:creator>
  <v:label xmlns:v="urn:vendor:beta">beta-label</v:label>
</item>
<item>
  <guid isPermaLink="false">urn:vendor:gamma</guid>
  <title>Gamma</title>
  <link>http://example.test/gamma</link>
  <dc:creator>Carol</dc:creator>
</item>
<item>
  <guid isPermaLink="false">urn:vendor:delta</guid>
  <title>Delta</title>
  <link>http://example.test/delta</link>
  <dc:creator>Dave</dc:creator>
</item>
</channel>
</rss>
"""

PLAIN_FEED = """<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0">
<channel>
<title>Plain feed</title>
<item><guid>urn:one</guid><title>One</title></item>
<item><guid>urn:two</guid><title>Two</title></item>
</channel>
</rss>
"""


def _repair(source: str, old: str, new: str) -> str:
    assert old in source
    return source.replace(old, new, 1)


def _local_repaired_vendor_feed() -> str:
    """Return the vendor feed with one corrupted end tag before Gamma.

    The local responder repairs ``</item>`` as ``</ite"em>``.  The strict
    parser stops at the damage, while the tolerant parser skips the broken
    token and keeps the remaining entries.  Beta's fields are merged into
    Gamma, which is exactly the kind of corruption the report must expose.
    """

    return _repair(
        VENDOR_FEED,
        '</item>\n<item>\n  <guid isPermaLink="false">urn:vendor:gamma</guid>',
        '</ite"em>\nitem>\n  <guid isPermaLink="false">urn:vendor:gamma</guid>',
    )


def test_provenance_is_opt_in_and_does_not_change_output():
    without = feedparser.parse(PLAIN_FEED)
    with_report = feedparser.parse(PLAIN_FEED, include_provenance=True)

    assert "provenance" not in without
    assert "provenance" in with_report

    assert len(without.entries) == len(with_report.entries)
    for plain, reported in zip(without.entries, with_report.entries):
        assert dict(plain) == dict(reported)

    assert dict(without.feed) == dict(with_report.feed)
    assert without.version == with_report.version
    assert without.bozo == with_report.bozo


def test_source_digest_matches_the_parsed_bytes():
    data = PLAIN_FEED.encode("utf-8")
    result = feedparser.parse(io.BytesIO(data), include_provenance=True)

    source = result.provenance["source"]
    assert source["sha256"] == hashlib.sha256(data).hexdigest()
    assert source["unit"] == "bytes"
    assert source["byte_length"] == len(data)
    assert source["length"] == len(data)


def test_source_digest_for_text_input_is_utf8_based():
    data = PLAIN_FEED
    result = feedparser.parse(io.StringIO(data), include_provenance=True)

    source = result.provenance["source"]
    assert source["sha256"] == hashlib.sha256(data.encode("utf-8")).hexdigest()
    assert source["unit"] == "characters"
    assert source["length"] == len(data)


def test_well_formed_feed_marks_every_entry_normal():
    result = feedparser.parse(PLAIN_FEED, include_provenance=True)
    provenance = result.provenance

    assert provenance["final_parser"] == "strict"
    assert provenance["parsers"] == [
        {"stage": "strict", "status": "completed", "entries": 2, "error": None}
    ]
    assert provenance["lost_entries"] == []

    for index, record in enumerate(provenance["entries"]):
        assert record["index"] == index
        assert record["trust"] == "normal"
        assert record["stage"] == "strict"
        assert record["strict_index"] == index
        assert record["match"] == "same_parser_output"
        assert record["position_scope"] == "strict-sax-normalized-text"
        assert record["position"]["line"] >= 1
        assert record["source_sha256"] == provenance["source"]["sha256"]


def test_vendor_duplicate_alias_survives_full_resend():
    """Two entries share an id alias but use different namespace aliases."""

    result = feedparser.parse(VENDOR_FEED, include_provenance=True)
    provenance = result.provenance

    assert result.bozo is False
    assert provenance["final_parser"] == "strict"
    assert provenance["lost_entries"] == []
    assert provenance["shared_ids"] == [{"id": "urn:vendor:shared", "indexes": [0, 1]}]

    alpha, beta = result.entries[0], result.entries[1]
    assert alpha["id"] == beta["id"] == "urn:vendor:shared"
    assert alpha["title"] == "Alpha"
    assert beta["title"] == "Beta"
    assert alpha["author"] == "Alice"
    assert beta["author"] == "Bob"
    assert alpha["v_label"] == "alpha-label"
    assert beta["v_label"] == "beta-label"

    for record in provenance["entries"]:
        assert record["trust"] == "normal"
        assert record["stage"] == "strict"


def test_local_repaired_response_marks_recovered_entries():
    local = _local_repaired_vendor_feed()
    result = feedparser.parse(local, include_provenance=True)
    provenance = result.provenance

    # The public API still exposes the recovered entries it can.
    assert result.bozo == 1
    assert len(result.entries) == 3
    assert [entry["title"] for entry in result.entries] == [
        "Alpha",
        "Gamma",
        "Delta",
    ]
    assert result.entries[0]["author"] == "Alice"
    assert result.entries[1]["author"] == "Carol"
    assert result.entries[2]["author"] == "Dave"

    # The loose parser preserves the vendor's ``v`` alias but cannot resolve
    # its per-entry namespace bindings, so the label degrades to a mapping.
    # This is a real difference between the strict and tolerant paths.
    assert result.entries[0]["v_label"] == {"xmlns:v": "urn:vendor:alpha"}
    assert result.entries[1]["v_label"] == {"xmlns:v": "urn:vendor:beta"}
    assert result.entries[2].get("v_label") is None

    assert provenance["final_parser"] == "loose"
    assert [stage["stage"] for stage in provenance["parsers"]] == ["strict", "loose"]
    strict_stage, loose_stage = provenance["parsers"]
    assert strict_stage["status"] == "failed"
    assert strict_stage["entries"] == 2
    assert strict_stage["error"]["type"] == "SAXParseException"
    assert loose_stage["status"] == "completed"

    # Alpha was seen by the strict parser, so it carries its document
    # position even though the loose parser produced the final output.
    alpha, gamma, delta = provenance["entries"]
    assert alpha["trust"] == "recovered"
    assert alpha["strict_index"] == 0
    assert alpha["match"] == "id_title"
    assert alpha["position"]["line"] >= 1

    # Gamma and Delta were only visible to the tolerant parser.  The report
    # must say the positions are unavailable rather than guessing them.
    for record in (gamma, delta):
        assert record["trust"] == "recovered"
        assert record["stage"] == "loose"
        assert record["strict_index"] is None
        assert record["position"] is None
        assert record["position_scope"] == "unavailable"

    # Beta began under the strict parser but is gone from the final output.
    assert len(provenance["lost_entries"]) == 1
    lost = provenance["lost_entries"][0]
    assert lost["id"] == "urn:vendor:shared"
    assert lost["title"] == "Beta"
    assert lost["confidence"] == "high"
    assert lost["position"]["line"] > alpha["position"]["line"]
    assert lost["position_scope"] == "strict-sax-normalized-text"


def test_lost_entries_are_reported_with_their_strict_evidence():
    """An entry begun by the strict parser can vanish from the loose output."""

    feed = PLAIN_FEED.replace(
        "</item>\n<item><guid>urn:two</guid>",
        '</ite"em>\nitem><guid>urn:two</guid>',
    )
    result = feedparser.parse(feed, include_provenance=True)
    provenance = result.provenance

    assert [entry["id"] for entry in result.entries] == ["urn:two"]
    assert provenance["parsers"][0]["status"] == "failed"

    # The surviving entry is recovered, but it was never seen by the strict
    # parser, so its position is explicitly unavailable.
    assert provenance["entries"][0]["trust"] == "recovered"
    assert provenance["entries"][0]["position"] is None
    assert provenance["entries"][0]["position_scope"] == "unavailable"

    # The lost entry still has a public identity and a strict position.
    assert len(provenance["lost_entries"]) == 1
    lost = provenance["lost_entries"][0]
    assert lost["id"] == "urn:one"
    assert lost["title"] == "One"
    assert lost["confidence"] == "high"
    assert lost["position"]["line"] >= 1
    assert lost["position_scope"] == "strict-sax-normalized-text"

    # The report states exactly what it can and cannot prove.
    scope = provenance["evidence_scope"]
    assert scope["source_sha256"] == provenance["source"]["sha256"]
    assert scope["document_positions"].startswith("available for entries")
    assert not any(
        record["position_scope"] == "strict-sax-normalized-text"
        for record in provenance["entries"]
    )


def test_encoding_override_keeps_the_byte_source():
    data = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<rss version="2.0"><channel>'
        "<item><title>caf\xe9</title></item>"
        "</channel></rss>"
    ).encode("latin-1")
    result = feedparser.parse(
        io.BytesIO(data),
        response_headers={"content-type": "application/xml; charset=utf-8"},
        include_provenance=True,
    )
    provenance = result.provenance

    assert result.bozo is True
    assert type(result.bozo_exception).__name__ == "CharacterEncodingOverride"

    encoding = provenance["encoding"]
    assert encoding["override"] is True
    assert encoding["rfc3023_declared"] == "utf-8"
    assert "windows-1252" in encoding["tried_encodings"]
    assert encoding["encoding_used"] == "windows-1252"

    # The digest always refers to the original source bytes, never the
    # normalized UTF-8 stream.
    assert provenance["source"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert provenance["source"]["unit"] == "bytes"


def test_encoding_decision_is_stable_between_optimistic_modes():
    data = PLAIN_FEED.encode("utf-8")

    optimistic = feedparser.parse(
        io.BytesIO(data), include_provenance=True, optimistic_encoding_detection=True
    )
    complete = feedparser.parse(
        io.BytesIO(data), include_provenance=True, optimistic_encoding_detection=False
    )

    assert (
        optimistic.provenance["source"]["sha256"]
        == complete.provenance["source"]["sha256"]
    )
    assert optimistic.provenance["encoding"]["encoding_used"] == "utf-8"
    assert complete.provenance["encoding"]["encoding_used"] == "utf-8"
    assert optimistic.provenance["final_parser"] == "strict"


def test_loose_only_parsing_still_produces_a_report(use_loose_parser):
    result = feedparser.parse(PLAIN_FEED, include_provenance=True)
    provenance = result.provenance

    assert provenance["final_parser"] == "loose"
    assert [stage["stage"] for stage in provenance["parsers"]] == ["loose"]
    assert len(provenance["entries"]) == 2
    for record in provenance["entries"]:
        assert record["trust"] == "recovered"
        assert record["stage"] == "loose"
        assert record["position"] is None
        assert record["position_scope"] == "unavailable"


def test_json_feed_report_marks_entries_normal():
    data = (
        b'{"version": "https://jsonfeed.org/version/1",'
        b' "items": [{"id": "1", "title": "One"}]}'
    )
    result = feedparser.parse(data, include_provenance=True)
    provenance = result.provenance

    assert provenance["final_parser"] == "json"
    assert [record["trust"] for record in provenance["entries"]] == ["normal"]


def test_empty_input_still_returns_an_empty_report():
    result = feedparser.parse(b"", include_provenance=True)
    provenance = result.provenance

    assert provenance["entries"] == []
    assert provenance["lost_entries"] == []
    assert provenance["parsers"] == []


def test_http_vendor_responses_are_distinguishable():
    """Compare a repaired local response with the vendor's full resend."""

    import responses

    full_url = "http://127.0.0.1:8097/vendor/full.xml"
    repaired_url = "http://127.0.0.1:8097/vendor/repaired.xml"

    responses.add(
        responses.GET,
        full_url,
        body=VENDOR_FEED.encode("utf-8"),
        headers={"Content-Type": "application/rss+xml"},
    )
    responses.add(
        responses.GET,
        repaired_url,
        body=_local_repaired_vendor_feed().encode("utf-8"),
        headers={"Content-Type": "application/rss+xml"},
    )

    full = feedparser.parse(full_url, include_provenance=True)
    repaired = feedparser.parse(repaired_url, include_provenance=True)

    assert full.bozo is False
    assert repaired.bozo == 1

    # Every surviving entry keeps the original API data.
    assert [entry["title"] for entry in full.entries] == [
        "Alpha",
        "Beta",
        "Gamma",
        "Delta",
    ]
    assert [entry["title"] for entry in repaired.entries] == [
        "Alpha",
        "Gamma",
        "Delta",
    ]
    assert repaired.entries[0]["author"] == "Alice"

    # The two responses have different source bytes and parser paths.
    assert (
        full.provenance["source"]["sha256"] != repaired.provenance["source"]["sha256"]
    )
    assert full.provenance["final_parser"] == "strict"
    assert repaired.provenance["final_parser"] == "loose"

    # And the repaired report names Beta as lost with strict evidence.
    assert [lost["title"] for lost in repaired.provenance["lost_entries"]] == ["Beta"]
    assert full.provenance["lost_entries"] == []
