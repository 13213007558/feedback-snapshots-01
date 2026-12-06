from __future__ import annotations

from parsel import Selector

CARDS = (
    "<html><body>"
    '<article class="card" id="one">'
    '<span class="label">same</span><a href="same">same</a>tail-same'
    "</article>"
    '<article class="card" id="two">'
    '<span class="label">same</span><b data-code="same">same</b>'
    "</article>"
    '<article class="card" id="three">'
    '<span class="label">different</span>'
    "</article>"
    "</body></html>"
)


def cards() -> Selector:
    return Selector(text=CARDS, track_source=True)


def test_default_values_and_api_are_unchanged() -> None:
    selector = Selector(text="<div><b>x</b>tail</div>")
    values = selector.xpath("//div/text()")
    assert values.getall() == ["tail"]
    assert isinstance(values[0].root, str)
    assert values[0].source is None
    assert values.sources == [None]
    groups = values.group_by_source()
    assert len(groups) == 1
    assert groups[0][1].getall() == ["tail"]


def test_two_step_query_keeps_card_and_field_sources() -> None:
    selector = cards()
    card_list = selector.css("article.card")
    assert len(card_list) == 3

    labels = card_list.xpath(".//*[@class='label']/text()")
    assert labels.getall() == ["same", "same", "different"]

    records = labels.sources
    assert [record.kind for record in records] == ["text", "text", "text"]
    # The second step is recorded with the card selector as its parent.
    assert records[0].query_path[-2].startswith("descendant-or-self::article")
    assert records[0].query_path[-1] == ".//*[@class='label']/text()"
    assert records[0].node_path != records[1].node_path
    assert records[1].node_path != records[2].node_path
    # The card records are distinct, not positional lookups against the final
    # string list.
    assert card_list.sources[0].node_path != card_list.sources[1].node_path


def test_same_text_from_text_attribute_and_tail_is_distinguishable() -> None:
    selector = cards()
    card = selector.css("article.card")[0]
    fields = card.xpath("./span/text() | ./span/following-sibling::text()[1]")
    assert fields.getall() == ["same", "tail-same"]
    assert [field.source.kind for field in fields] == ["text", "tail"]

    attribute = card.xpath("./a/@href")
    assert attribute.getall() == ["same"]
    assert attribute[0].source.kind == "attribute"
    assert attribute[0].source.attribute == "href"
    assert fields[0].source.attribute_local_name is None
    assert fields[0].source.node_path != fields[1].source.node_path
    assert fields[1].source.node_path.endswith("following-sibling::text()[1]")
    assert attribute[0].source.node_path != fields[0].source.node_path


def test_computed_value_has_no_single_source_node() -> None:
    selector = cards()
    computed = selector.css("article.card").xpath("string(.)")
    assert computed.getall() == ["samesametail-same", "samesame", "different"]
    for item in computed:
        assert item.source.kind == "computed"
        assert item.source.node is None
        assert item.source.node_path is None
        assert item.source.replay(selector) == []


def test_grouping_distinguishes_repeated_hits_and_equal_text() -> None:
    selector = Selector(
        text=(
            "<div class='card'><div class='card'>"
            "<span class='v'>same</span></div></div>"
            "<div class='card'><span class='v'>same</span></div>"
        ),
        track_source=True,
    )
    card_list = selector.css("div.card")
    # The outer and inner cards resolve to the same nested field, so this
    # yields a duplicate hit of one source item; the third card is a separate
    # source with identical text.
    fields = card_list.xpath(".//*[@class='v']/text()")
    assert fields.getall() == ["same", "same", "same"]
    groups = fields.group_by_source()
    assert len(groups) == 2
    assert [len(items) for _, items in groups] == [2, 1]
    assert {item.source.node_path for item in groups[0][1]} == {
        fields[0].source.node_path
    }
    # Group keys are the final-source keys, not container paths or list
    # positions.
    assert [key for key, _ in groups] == [
        fields[0].source.origin_key,
        fields[2].source.origin_key,
    ]


def test_replay_and_regroup_on_the_same_document() -> None:
    selector = cards()
    fields = selector.css("article.card").xpath(".//*[@class='label']/text()")
    recorded = [field.get() for field in fields]
    replayed = [
        [str(value) for value in field.source.replay(selector)] for field in fields
    ]
    assert replayed == [[value] for value in recorded]
    assert [group[0] for group in fields.group_by_source()] == [
        record.origin_key for record in fields.sources
    ]

    # Replaying through a plain root element also works.
    assert [str(value) for value in fields[0].source.replay(selector.root)] == ["same"]


XML = (
    '<?xml version="1.0"?>'
    '<feed xmlns="http://www.w3.org/2005/Atom"'
    ' xmlns:media="http://search.yahoo.com/mrss/"'
    ' xmlns:a="urn:example:a">'
    '<entry id="e1"><media:content a:url="same"/><title>same</title>'
    '<link href="same"/></entry>'
    '<entry id="e2"><media:content a:url="same"/><title>same</title></entry>'
    "</feed>"
)


def test_namespaced_second_step_keeps_its_own_mapping() -> None:
    selector = Selector(text=XML, type="xml", track_source=True)
    entries = selector.xpath("//*[local-name()='entry']")
    urls = entries.xpath(
        ".//m:content/@a:url",
        namespaces={
            "m": "http://search.yahoo.com/mrss/",
            "a": "urn:example:a",
        },
    )
    assert urls.getall() == ["same", "same"]
    first, second = urls.sources
    assert first.attribute == "{urn:example:a}url"
    assert first.attribute_namespace == "urn:example:a"
    assert first.namespaces["m"] == "http://search.yahoo.com/mrss/"
    # Every step records only the mapping it actually used.
    assert first.query_path[-1] == ".//m:content/@a:url"
    assert second.node_path != first.node_path

    # A different mapping on the same card would select nothing; the source
    # record of the first query is not reused for it.
    other = entries[0].xpath(
        ".//m:content/@a:url",
        namespaces={"m": "urn:example:other", "a": "urn:example:a"},
    )
    assert other.getall() == []
    assert other.sources == []


def test_xml_union_reports_true_document_order_and_attributes() -> None:
    selector = Selector(text=XML, type="xml", track_source=True)
    values = selector.xpath(
        "//*[local-name()='entry']/*[local-name()='content']/@*[local-name()='url']"
        " | //*[local-name()='entry']/*[local-name()='title']/text()"
        " | //*[local-name()='entry']/*[local-name()='link']/@href"
    )
    assert values.getall() == ["same", "same", "same", "same", "same"]
    kinds = [value.source.kind for value in values]
    assert kinds == ["attribute", "text", "attribute", "attribute", "text"]
    assert values[0].source.attribute == "{urn:example:a}url"
    assert values[2].source.attribute == "href"
    assert values[1].source.node_path.endswith("/text()[1]")


def test_json_values_are_computed_and_keep_their_type() -> None:
    selector = Selector(
        text='{"items": [{"name": "a"}, {"name": "b"}]}',
        type="json",
        track_source=True,
    )
    names = selector.jmespath("items[*].name")
    assert names.getall() == ["a", "b"]
    for item in names:
        assert item.source.kind == "computed"
        assert item.source.node_path is None
        assert item.source.query == "items[*].name"


def test_disable_tracking_restores_plain_values() -> None:
    selector = Selector(text="<div><span>x</span></div>", track_source=True)
    selector.disable_source_tracking()
    values = selector.css("span::text")
    assert values.getall() == ["x"]
    assert values[0].root == "x"
    assert values.sources == [None]

    selector.enable_source_tracking()
    assert selector.css("span::text")[0].source.kind == "text"


def test_empty_result_has_no_source_entries() -> None:
    selector = Selector(text="<div><span>x</span></div>", track_source=True)
    values = selector.css("div.missing")
    assert values == []
    assert values.sources == []
    assert values.group_by_source() == []
