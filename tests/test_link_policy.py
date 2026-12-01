import io
import json

import pytest

import feedparser

policy_xml = b"""
    <rss version="2.0">
        <channel>
            <title>Policy</title>
            <link>/home</link>
            <item>
                <title>Entry</title>
                <link>/entry</link>
                <description><![CDATA[
                    <p>
                        <a href="/local">local</a>
                        <a href="https://shared.test/shared">shared</a>
                    </p>
                ]]></description>
            </item>
        </channel>
    </rss>
"""

policy_json = json.dumps(
    {
        "version": "https://jsonfeed.org/version/1",
        "title": "Policy",
        "items": [
            {
                "id": "1",
                "title": "Entry",
                "content_html": (
                    '<p><a href="https://alpha.test/local">local</a>'
                    '<a href="https://shared.test/shared">shared</a></p>'
                ),
            }
        ],
    }
).encode()


def test_relative_reference_is_judged_by_resolved_target():
    d = feedparser.parse(
        io.BytesIO(policy_xml),
        response_headers={"content-location": "https://alpha.test/feed"},
        allowed_link_hosts=["alpha.test"],
    )
    assert '<a href="https://alpha.test/local">local</a>' in d.entries[0].summary


def test_policy_can_be_disabled_and_keeps_previous_behavior():
    d = feedparser.parse(
        io.BytesIO(policy_xml),
        response_headers={"content-location": "https://alpha.test/feed"},
    )
    assert '<a href="https://alpha.test/local">local</a>' in d.entries[0].summary
    assert '<a href="https://shared.test/shared">shared</a>' in d.entries[0].summary
    assert "link_policy" not in d


@pytest.mark.parametrize(
    "allowed",
    (["alpha.test"], ["https://alpha.test/feed"], "alpha.test"),
)
def test_allowlist_entry_forms_are_normalized(allowed):
    d = feedparser.parse(
        io.BytesIO(policy_xml),
        response_headers={"content-location": "https://alpha.test/feed"},
        allowed_link_hosts=allowed,
    )
    assert d.link_policy["allowed_hosts"] == ("alpha.test",)
    assert '<a href="https://alpha.test/local">local</a>' in d.entries[0].summary


def test_unresolved_relative_reference_is_rejected():
    d = feedparser.parse(
        io.BytesIO(policy_xml),
        response_headers={"content-location": "https://alpha.test/feed"},
        resolve_relative_uris=False,
        allowed_link_hosts=["alpha.test"],
    )
    assert "<a>local</a>" in d.entries[0].summary
    assert d.link_policy["records"][0]["target"] == "/local"
    assert d.link_policy["records"][0]["host"] is None
    assert d.link_policy["records"][0]["allowed"] is False


def test_disallowed_reference_is_removed_but_text_is_kept():
    d = feedparser.parse(
        io.BytesIO(policy_xml),
        response_headers={"content-location": "https://alpha.test/feed"},
        allowed_link_hosts=["alpha.test"],
    )
    summary = d.entries[0].summary
    assert '<a href="https://shared.test/shared">shared</a>' not in summary
    assert "<a>shared</a>" in summary
    record = d.link_policy["records"][1]
    assert record["target"] == "https://shared.test/shared"
    assert record["host"] == "shared.test"
    assert record["allowed"] is False


def test_json_content_html_uses_same_policy():
    d = feedparser.parse(
        io.BytesIO(policy_json),
        response_headers={"content-location": "https://alpha.test/feed"},
        allowed_link_hosts=["alpha.test"],
    )
    value = d.entries[0].content["value"]
    assert '<a href="https://alpha.test/local">local</a>' in value
    assert "<a>shared</a>" in value
    assert d.link_policy["records"][0]["element"] == "content"
    assert d.link_policy["records"][1]["allowed"] is False


def test_calls_do_not_share_policy_state():
    first = feedparser.parse(
        io.BytesIO(policy_xml),
        response_headers={"content-location": "https://alpha.test/feed"},
        allowed_link_hosts=["alpha.test"],
    )
    second = feedparser.parse(
        io.BytesIO(policy_xml),
        response_headers={"content-location": "https://beta.test/feed"},
    )
    assert first.link_policy["records"]
    assert "link_policy" not in second


def test_policy_applies_after_sanitization():
    d = feedparser.parse(
        io.BytesIO(policy_xml),
        response_headers={"content-location": "https://alpha.test/feed"},
        sanitize_html=True,
        allowed_link_hosts=["alpha.test"],
    )
    assert "<a href=" in d.entries[0].summary


def test_full_url_allowlist_entry_uses_hostname():
    d = feedparser.parse(
        io.BytesIO(policy_xml),
        response_headers={"content-location": "https://alpha.test/feed"},
        allowed_link_hosts=["https://shared.test/about"],
    )
    assert d.link_policy["allowed_hosts"] == ("shared.test",)
    assert '<a href="https://shared.test/shared">shared</a>' in d.entries[0].summary
    assert "<a>local</a>" in d.entries[0].summary


def test_wildcard_allows_any_host_reference():
    d = feedparser.parse(
        io.BytesIO(policy_xml),
        response_headers={"content-location": "https://alpha.test/feed"},
        allowed_link_hosts=["*"],
    )
    assert all(record["allowed"] for record in d.link_policy["records"])


def test_wildcard_does_not_publish_unresolvable_references():
    d = feedparser.parse(
        io.BytesIO(policy_xml),
        response_headers={"content-location": "https://alpha.test/feed"},
        resolve_relative_uris=False,
        allowed_link_hosts=["*"],
    )
    assert "<a>local</a>" in d.entries[0].summary
    relative = [r for r in d.link_policy["records"] if r["target"] == "/local"]
    assert relative and relative[0]["allowed"] is False


atom_policy = b"""<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom">
    <title>Policy</title>
    <link href="/feed"/>
    <entry>
        <title>Entry</title>
        <link href="/entry"/>
        <content type="xhtml" xml:base="https://beta.test/">
            <div xmlns="http://www.w3.org/1999/xhtml">
                <p><a href="local">local</a>
                   <a href="https://alpha.test/other">other</a></p>
            </div>
        </content>
    </entry>
</feed>
"""


def test_atom_content_policy_uses_element_base():
    d = feedparser.parse(
        io.BytesIO(atom_policy),
        response_headers={"content-location": "https://alpha.test/feed"},
        allowed_link_hosts=["beta.test"],
    )
    value = d.entries[0].content[0].value
    assert '<a href="https://beta.test/local">local</a>' in value
    assert "<a>other</a>" in value
    records = d.link_policy["records"]
    assert {record["base_host"] for record in records} == {"beta.test"}
    assert [record["allowed"] for record in records] == [True, False]
