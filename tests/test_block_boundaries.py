"""
Regression tests for keeping header table changes tied to the block that
produced them.

HPACK table-size updates and incremental insertions are only meaningful as
part of one complete header block. A block that fails part way through must
not leave a resized or partially repopulated table behind for the next block.
"""
import tracemalloc

import pytest

from hpack import Decoder, Encoder, HPACKDecodingError, InvalidTableSizeError


class TestFailedBlockDoesNotLeakTableState:
    def test_partial_insertions_are_rolled_back(self):
        d = Decoder()
        d.decode(b'\x40\x01a\x01b')
        assert list(d.header_table.dynamic_entries) == [(b'a', b'b')]

        # One complete indexed literal, then a literal whose name is cut short.
        bad_block = b'\x40\x01x\x01y' + b'\x40\x02z'
        with pytest.raises(HPACKDecodingError):
            d.decode(bad_block)

        # The complete header inside the bad block must not become visible:
        # the next block decodes dynamic index 62 to the original entry.
        assert list(d.header_table.dynamic_entries) == [(b'a', b'b')]
        assert d.decode(b'\xbe') == [('a', 'b')]

    def test_table_size_update_is_rolled_back(self):
        d = Decoder()
        d.header_table_size = 100

        # Table size update to 100, an indexed header, then a truncated literal.
        block = b'\x3f\x45\x82\x40\x02z'
        with pytest.raises(HPACKDecodingError):
            d.decode(block)

        assert d.header_table_size == 100

    def test_evictions_are_rolled_back(self):
        d = Decoder()
        d.header_table_size = 200
        d.decode(b'\x40\x06entry1\x06value1\x40\x06entry2\x06value2')
        before = list(d.header_table.dynamic_entries)
        assert len(before) == 2

        # A block that shrinks the table, evicting entry2, then fails.
        bad_block = b'\x3f\x45\x40\x02z'
        with pytest.raises(HPACKDecodingError):
            d.decode(bad_block)

        assert list(d.header_table.dynamic_entries) == before
        assert d.header_table_size == 200

    def test_rejected_oversized_update_leaves_state_untouched(self):
        d = Decoder()
        d.max_allowed_table_size = 50
        with pytest.raises(InvalidTableSizeError):
            d.decode(b'\x3f\x45\x82')

        assert d.header_table_size == 4096
        # The decoder remains usable once the peer accepts a smaller table.
        d.max_allowed_table_size = 4096
        assert d.decode(b'\x82') == [(':method', 'GET')]

    def test_oversized_header_list_rolls_back_insertions(self):
        d = Decoder(max_header_list_size=44)
        with pytest.raises(HPACKDecodingError):
            d.decode(b'\x40\x01a\x01b\x40\x01c\x01d')

        assert list(d.header_table.dynamic_entries) == []


class TestSizeChangeOrdering:
    def test_every_size_change_is_emitted_in_order(self):
        e = Encoder()
        e.header_table_size = 100
        e.header_table_size = 4096
        e.header_table_size = 100

        out = e.encode([(':method', 'GET')])
        assert out == b'?E?\xe1\x1f?E\x82'

    def test_no_change_is_emitted_when_size_is_unchanged(self):
        e = Encoder()
        e.header_table_size = 4096
        out = e.encode([(':method', 'GET')])
        assert out == b'\x82'

    def test_decoder_tracks_full_size_change_sequence(self):
        d = Decoder()
        data = b'?E?\xe1\x1f?E\x82'
        assert d.decode(data) == [(':method', 'GET')]
        assert d.header_table_size == 100


class TestResourceBounds:
    def test_repeated_bad_blocks_do_not_grow_resident_state(self):
        d = Decoder()
        bad_blocks = [
            b'\x40\x01a\x01b\x40\x02z',
            b'\x3f\x45\x40\x02z',
            b'\x40\x01c\x01d\xbf',
        ]

        # Warm up so allocator caches and interned bytes are counted once.
        for block in bad_blocks * 10:
            with pytest.raises(HPACKDecodingError):
                d.decode(block)

        tracemalloc.start()
        try:
            for block in bad_blocks * 500:
                with pytest.raises(HPACKDecodingError):
                    d.decode(block)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert peak < 4 * 1024 * 1024
