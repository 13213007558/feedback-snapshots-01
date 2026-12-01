import io

import pytest

import feedparser
import feedparser.encodings

feed_xml = b"""
    <rss version="2.0">
        <channel>
            <item>
                <body><script>alert("boo!")</script></body>
            </item>
            <item>
                <body><a href="/boo.html">boo</a></body>
            </item>
        </channel>
    </rss>
"""


def test_sanitize_html_default():
    d = feedparser.parse(io.BytesIO(feed_xml))
    assert d.entries[0].content[0].value == ""


def test_sanitize_html_on():
    d = feedparser.parse(io.BytesIO(feed_xml), sanitize_html=True)
    assert d.entries[0].content[0].value == ""


def test_sanitize_html_off():
    d = feedparser.parse(io.BytesIO(feed_xml), sanitize_html=False)
    assert d.entries[0].content[0].value == '<script>alert("boo!")</script>'


def test_resolve_relative_uris_default():
    d = feedparser.parse(
        io.BytesIO(feed_xml),
        response_headers={"content-location": "http://example.com/feed"},
    )
    assert d.entries[1].content[0].value == (
        '<a href="http://example.com/boo.html">boo</a>'
    )


def test_resolve_relative_uris_on():
    d = feedparser.parse(
        io.BytesIO(feed_xml),
        response_headers={"content-location": "http://example.com/feed"},
        resolve_relative_uris=True,
    )
    assert d.entries[1].content[0].value == (
        '<a href="http://example.com/boo.html">boo</a>'
    )


def test_resolve_relative_uris_off():
    d = feedparser.parse(
        io.BytesIO(feed_xml),
        response_headers={"content-location": "http://example.com/feed.xml"},
        resolve_relative_uris=False,
    )
    assert d.entries[1].content[0].value == '<a href="/boo.html">boo</a>'


link_policy_xml = b"""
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
                        <a href="/shared">shared</a>
                        <img src="/image.png" />
                    </p>
                ]]></description>
            </item>
        </channel>
    </rss>
"""


@pytest.mark.parametrize(
    "base, allowed, published_host, blocked_host",
    (
        (
            "http://alpha.test/feed",
            ["alpha.test"],
            "alpha.test",
            None,
        ),
        (
            "http://beta.test/feed",
            ["alpha.test"],
            None,
            "beta.test",
        ),
    ),
    ids=("accepted", "rejected"),
)
def test_link_policy_uses_final_resolved_target(
    base, allowed, published_host, blocked_host
):
    d = feedparser.parse(
        io.BytesIO(link_policy_xml),
        response_headers={"content-location": base},
        allowed_link_hosts=allowed,
    )
    summary = d.entries[0].summary
    if published_host:
        assert f'href="http://{published_host}/local"' in summary
        assert f'href="http://{published_host}/shared"' in summary
        assert f'src="http://{published_host}/image.png"' in summary
    if blocked_host:
        assert f'href="http://{blocked_host}/' not in summary
        assert f'src="http://{blocked_host}/' not in summary
        assert "<a>local</a>" in summary
        assert "<img />" in summary

    assert all(record["allowed"] for record in d.link_policy["records"]) is bool(
        published_host
    )
    assert {record["base"] for record in d.link_policy["records"]} == {base}


def test_link_policy_record_is_per_call():
    headers = {"content-location": "http://alpha.test/feed"}
    first = feedparser.parse(
        io.BytesIO(link_policy_xml),
        response_headers=headers,
        allowed_link_hosts=["alpha.test"],
    )
    second = feedparser.parse(
        io.BytesIO(link_policy_xml),
        response_headers={"content-location": "http://beta.test/feed"},
        allowed_link_hosts=["beta.test"],
    )

    assert {record["base_host"] for record in first.link_policy["records"]} == {
        "alpha.test"
    }
    assert {record["base_host"] for record in second.link_policy["records"]} == {
        "beta.test"
    }
    assert first.link_policy["records"] is not second.link_policy["records"]
    assert first.link_policy["allowed_hosts"] == ("alpha.test",)
    assert second.link_policy["allowed_hosts"] == ("beta.test",)

    default = feedparser.parse(io.BytesIO(link_policy_xml), response_headers=headers)
    assert "link_policy" not in default


def test_link_policy_does_not_change_feed_or_entry_links():
    d = feedparser.parse(
        io.BytesIO(link_policy_xml),
        response_headers={"content-location": "http://alpha.test/feed"},
        allowed_link_hosts=["other.test"],
    )
    assert d.feed.link == "http://alpha.test/home"
    assert d.entries[0].link == "http://alpha.test/entry"
    assert "<a>local</a>" in d.entries[0].summary


length = feedparser.encodings.CONVERT_FILE_PREFIX_LEN
digits = "0123456789abcdef😀"
description = digits * int(length / len(digits) * 1.5)
optimistic_encoding_xml = f"""
    <rss version="2.0">
    <channel>
        <item>
            <guid isPermaLink="false">id</guid>
            <description>{description}</description>
        </item>
    </channel>
    </rss>
"""


class NonSeekableFileWrapper:
    def __init__(self, file):
        self.file = file

    def read(self, *args, **kwargs):
        return self.file.read(*args, **kwargs)


@pytest.mark.parametrize(
    "kwargs",
    (
        {},
        {"optimistic_encoding_detection": True},
        {"optimistic_encoding_detection": False},
    ),
)
@pytest.mark.parametrize(
    "get_content",
    (
        lambda: io.BytesIO(optimistic_encoding_xml.encode("utf-8")),
        lambda: NonSeekableFileWrapper(
            io.BytesIO(optimistic_encoding_xml.encode("utf-8"))
        ),
        lambda: optimistic_encoding_xml.encode("utf-8"),
        lambda: io.StringIO(optimistic_encoding_xml),
        lambda: NonSeekableFileWrapper(io.StringIO(optimistic_encoding_xml)),
        lambda: optimistic_encoding_xml,
    ),
    ids=lambda x: repr(x)[:100],
)
def test_optimistic_encoding_detection(get_content, kwargs):
    content = get_content()
    result = feedparser.parse(content, **kwargs)
    assert len(result.entries), result
    assert result.entries[0].description == description
