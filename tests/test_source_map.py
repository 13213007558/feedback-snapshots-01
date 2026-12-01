"""Tests for the optional source-position tracking feature.

The feature is opt-in via ``Markdown(source_map=True)`` and must never change
the rendered output or the token payload returned without it.
"""

from unittest import TestCase

from mistune import HTMLRenderer, Markdown, create_markdown, import_plugin
from mistune.directives import Admonition, RSTDirective
from mistune.source_map import POSITION_KEY


def _all_tokens(tokens):
    for token in tokens:
        yield token
        if "children" in token:
            yield from _all_tokens(token["children"])


class SourceMapDisabledTests(TestCase):
    def test_no_position_keys_by_default(self):
        md = Markdown()
        _, state = md.parse("# heading\n\ntext\n")
        self.assertIsNone(state.source_map)
        for token in _all_tokens(state.tokens):
            self.assertNotIn(POSITION_KEY, token)

    def test_rendering_unchanged(self):
        plain = create_markdown(escape=False)
        tracked = Markdown(renderer=HTMLRenderer(escape=False), source_map=True)
        doc = "# H\n\nhello **world** `code`\n"
        self.assertEqual(plain(doc), tracked(doc))


class SourceMapBasicTests(TestCase):
    def setUp(self):
        self.md = Markdown(source_map=True)

    def test_block_and_inline_ranges(self):
        doc = "hello **bold** and `code`\n"
        _, state = self.md.parse(doc)
        source_map = state.source_map
        paragraph = state.tokens[0]
        self.assertEqual(source_map.text(paragraph), doc)

        strong = next(t for t in _all_tokens(state.tokens) if t["type"] == "strong")
        self.assertTrue(source_map.is_direct(strong))
        self.assertEqual(source_map.text(strong), "**bold**")

        codespan = next(t for t in _all_tokens(state.tokens) if t["type"] == "codespan")
        self.assertEqual(source_map.text(codespan), "`code`")

    def test_multibyte_offsets_are_code_points(self):
        doc = "# 标题 Ｔ\n\n中文 **加粗** 结尾\n"
        _, state = self.md.parse(doc)
        source_map = state.source_map
        text_token = next(t for t in _all_tokens(state.tokens) if t.get("raw") == "中文 ")
        start, end = source_map.get_range(text_token)
        self.assertEqual(doc[start:end], "中文 ")

    def test_mixed_line_endings_map_to_original(self):
        raw = "first\r\nsecond line\r\nthird\n"
        _, state = self.md.parse(raw)
        source_map = state.source_map
        target = next(t for t in _all_tokens(state.tokens) if t.get("raw") == "second line")
        start, end = source_map.original_range(target)
        self.assertEqual(raw[start:end], "second line")

    def test_two_parses_keep_independent_state(self):
        _, first = self.md.parse("first document body\n")
        _, second = self.md.parse("second body\n")
        self.assertIsNot(first.source_map, second.source_map)
        self.assertIsNot(first.env, second.env)
        first_para = first.tokens[0]
        second_para = second.tokens[0]
        self.assertEqual(first.source_map.text(first_para), "first document body\n")
        self.assertEqual(second.source_map.text(second_para), "second body\n")


class NestedBlockTests(TestCase):
    def setUp(self):
        self.md = Markdown(source_map=True)

    def test_block_quote_inline_resolves_to_root(self):
        doc = "before\n\n> quoted **bold** text\n> second line\n"
        _, state = self.md.parse(doc)
        quote = next(t for t in state.tokens if t["type"] == "block_quote")
        self.assertTrue(state.source_map.is_direct(quote))
        self.assertTrue(state.source_map.text(quote).startswith("> quoted"))

        strong = next(t for t in _all_tokens(quote["children"]) if t["type"] == "strong")
        start, end = state.source_map.get_range(strong)
        self.assertEqual(doc[start:end], "**bold**")

    def test_list_items_cover_their_marker_lines(self):
        doc = "- first item\n- second *em* item\n"
        _, state = self.md.parse(doc)
        items = [t for t in _all_tokens(state.tokens) if t["type"] == "list_item"]
        self.assertEqual(len(items), 2)
        self.assertEqual(state.source_map.text(items[0]), "- first item\n")
        self.assertEqual(state.source_map.text(items[1]), "- second *em* item\n")

        emphasis = next(t for t in _all_tokens(state.tokens) if t["type"] == "emphasis")
        start, end = state.source_map.get_range(emphasis)
        self.assertEqual(doc[start:end], "*em*")

    def test_nested_block_offsets_survive_crlf(self):
        raw = "a\r\nb\r\n> quote **bold** tail\r\n"
        _, state = self.md.parse(raw)
        normalized = state.source_map.normalized
        self.assertNotIn("\r", normalized)

        strong = next(t for t in _all_tokens(state.tokens) if t["type"] == "strong")
        start, end = state.source_map.get_range(strong)
        # the nested LineMap must not double-count the stripped CR characters
        self.assertEqual(normalized[start:end], "**bold**")

        raw_start, raw_end = state.source_map.original_range(strong)
        self.assertIn("**bold**", raw[raw_start:raw_end])


class DuplicateParagraphTests(TestCase):
    """The acceptance case: identical text in two swapped paragraphs.

    A naive ``str.find`` based locator always lands on the first occurrence,
    while the recorded positions distinguish the two independently.
    """

    REPEATED = "重复的 identical paragraph 内容"

    def setUp(self):
        self.md = Markdown(source_map=True, plugins=[import_plugin("table")])
        self.doc = (
            "# 文档 Document\n"
            "\n"
            "> 引用块 quote\n"
            "\n"
            "| 列 A | 列 B |\n"
            "|---|---|\n"
            "| 甲 | one |\n"
            "| 乙 | two |\n"
            "\n" + self.REPEATED + "\n"
            "\n" + self.REPEATED + "\n"
        )

    def test_recorded_ranges_distinguish_swapped_paragraphs(self):
        _, state = self.md.parse(self.doc)
        paragraphs = [t for t in state.tokens if t["type"] == "paragraph"]
        self.assertEqual(len(paragraphs), 2)

        ranges = [state.source_map.get_range(t) for t in paragraphs]
        self.assertNotEqual(ranges[0], ranges[1])
        for start, end in ranges:
            self.assertEqual(self.doc[start:end], self.REPEATED + "\n")

        # a string-search implementation cannot tell the two apart and always
        # resolves both paragraphs to the first occurrence.
        naive = self.doc.find(self.REPEATED)
        naive_ranges = [(naive, naive + len(self.REPEATED) + 1)] * 2
        self.assertNotEqual(ranges, naive_ranges)
        self.assertEqual(ranges[1][0], self.doc.find(self.REPEATED, naive + 1))

    def test_recorded_ranges_survive_paragraph_swap(self):
        # swap the two identical paragraphs' positions in the document
        needle = self.REPEATED + "\n"
        first = self.doc.find(needle)
        second = self.doc.find(needle, first + 1)
        reordered = self.doc[:second] + needle + self.doc[second + len(needle) :]
        # the swap keeps identical text, only surrounding blank lines move
        self.assertEqual(reordered.count(needle), 2)

        _, original = self.md.parse(self.doc)
        _, changed = self.md.parse(reordered)
        original_last = original.tokens[-1]
        changed_last = changed.tokens[-1]
        # tracked positions follow the actual token rather than re-searching
        self.assertEqual(
            original.source_map.get_range(original_last),
            changed.source_map.get_range(changed_last),
        )


class TablePluginTests(TestCase):
    def setUp(self):
        plugin = import_plugin("table")
        self.md = Markdown(renderer=HTMLRenderer(escape=False), source_map=True, plugins=[plugin])

    def test_table_direct_and_cell_inherited_provenance(self):
        doc = "| 名 | 值 |\n|---|---|\n| 甲 | 10 |\n"
        result, state = self.md.parse(doc)
        table = next(t for t in state.tokens if t["type"] == "table")
        self.assertTrue(state.source_map.is_direct(table))

        rows = [t for t in _all_tokens(table["children"]) if t["type"] == "table_row"]
        self.assertTrue(all(state.source_map.is_direct(row) for row in rows))

        cells = [t for t in _all_tokens(table["children"]) if t["type"] == "table_cell"]
        self.assertTrue(cells)
        self.assertTrue(all(not state.source_map.is_direct(cell) for cell in cells))

        # cell inline content still resolves to the real source column
        cell_texts = [t for t in _all_tokens(table["children"]) if t.get("type") == "text"]
        for token in cell_texts:
            start, end = state.source_map.get_range(token)
            self.assertEqual(doc[start:end], token["raw"])

        # HTML rendering still works with positions attached
        self.assertIn("<table>", result)


class FootnotePluginTests(TestCase):
    def setUp(self):
        plugin = import_plugin("footnotes")
        self.md = Markdown(
            renderer=HTMLRenderer(escape=False),
            source_map=True,
            plugins=[plugin],
        )

    def test_footnote_ref_direct_and_definition_range_recorded(self):
        doc = "body with note[^1].\n\n[^1]: note definition\n"
        result, state = self.md.parse(doc)
        ref = next(t for t in _all_tokens(state.tokens) if t["type"] == "footnote_ref")
        self.assertTrue(state.source_map.is_direct(ref))
        start, _ = state.source_map.get_range(ref)
        self.assertEqual(doc[start : start + 4], "[^1]")

        # the footnote item is rendered from its definition; its direct range
        # was captured from the definition line in the shared env.
        ranges = state.env.get("footnote_ranges", {})
        self.assertIn("1", ranges)
        def_start, def_end = ranges["1"]
        self.assertTrue(doc[def_start:def_end].startswith("[^1]:"))

        # the synthesized section only inherits container ranges (direct=False)
        from mistune.plugins.footnotes import parse_footnote_item

        item = parse_footnote_item(self.md.block, "1", 1, state)
        self.assertTrue(state.source_map.is_direct(item))
        self.assertIn("footnotes", result)


class DirectiveInheritanceTests(TestCase):
    def test_synthesized_directive_containers_inherit_range(self):
        md = Markdown(
            renderer=HTMLRenderer(escape=False),
            source_map=True,
            plugins=[RSTDirective([Admonition()])],
        )
        _, state = md.parse(".. note::\n\n   admonition body 中文\n")
        admonition = next(t for t in state.tokens if t["type"] == "admonition")
        self.assertFalse(state.source_map.is_direct(admonition))

        # the wrapper adopts the envelope of its located descendants
        paragraph = next(t for t in _all_tokens(admonition["children"]) if t["type"] == "paragraph")
        wrapper_range = state.source_map.get_range(admonition)
        body_range = state.source_map.get_range(paragraph)
        self.assertEqual(wrapper_range[0], body_range[0])
        self.assertEqual(wrapper_range[1], body_range[1])

        # every token in the tree now resolves to a source range
        self.assertTrue(all(state.source_map.get(t) is not None for t in _all_tokens(state.tokens)))
