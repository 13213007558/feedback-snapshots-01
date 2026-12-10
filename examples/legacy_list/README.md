# Legacy list reader

Demonstrates reading the legacy table records whose member list is ended by a
convention marker (`0x00`).  The list may contain legitimate empty items
(`0x01` with a zero text length); those are members, not end markers.

Each record is framed with a 16-bit payload length.  The reader only parses
bytes inside the current frame, so:

- a member whose declared text length exceeds the bytes actually received is
  reported as `:truncated_member` and does not consume the next record;
- a frame that ends exactly on a member boundary without the end marker is
  reported as `:unterminated`;
- a legitimate empty member stays in `members` as an empty text with
  `empty: true`;
- only a real `0x00` produces `:complete`.

`Reader#finish` reports a frame that the transport cut short as
`:incomplete_frame` while keeping the members already confirmed.  The retained
buffer never exceeds one frame, and inflated `text_length` values are compared
against the available bytes before any allocation.

Run the tests with:

    .venv/bin/ruby -Ilib -Itest test/legacy_list_test.rb
