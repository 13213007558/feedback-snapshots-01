"""
Implements the HPACK header compression algorithm as detailed by RFC 7541.
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from .exceptions import HPACKDecodingError, InvalidTableSizeError, OversizedHeaderListError
from .huffman import HuffmanEncoder
from .huffman_constants import REQUEST_CODES, REQUEST_CODES_LENGTH
from .huffman_table import decode_huffman
from .struct import HeaderTuple, HeaderWeaklyTyped, NeverIndexedHeaderTuple
from .table import HeaderTable, TableChange, table_entry_size
from .trace import TraceTarget, emit_trace, entries_fingerprint, wire_fingerprint

if TYPE_CHECKING:
    from collections.abc import Iterable  # pragma: no cover

log = logging.getLogger(__name__)

INDEX_NONE = b"\x00"
INDEX_NEVER = b"\x10"
INDEX_INCREMENTAL = b"\x40"

VARINT_MAX_LENGTH = 5 # octets, enough for encoding prefix + uint32

# Precompute 2^i for 1-8 for use in prefix calcs.
# Zero index is not used but there to save a subtraction
# as prefix numbers are not zero indexed.
_PREFIX_BIT_MAX_NUMBERS = [(2 ** i) - 1 for i in range(9)]

# We default the maximum header list we're willing to accept to 64kB. That's a
# lot of headers, but if applications want to raise it they can do.
DEFAULT_MAX_HEADER_LIST_SIZE = 2 ** 16


def _unicode_if_needed(header: HeaderWeaklyTyped, raw: bool) -> HeaderTuple:
    """
    Provides a header as a unicode string if raw is False, otherwise returns
    it as a bytestring.
    """
    name = bytes(header[0])  # type: ignore
    value = bytes(header[1])  # type: ignore

    if not raw:
        return header.__class__(name.decode("utf-8"), value.decode("utf-8"))  # type: ignore
    return header.__class__(name, value)  # type: ignore


def encode_integer(integer: int, prefix_bits: int) -> bytearray:
    """
    Encodes an integer according to the wacky integer encoding rules
    defined in the HPACK spec.
    """
    log.debug("Encoding %d with %d bits", integer, prefix_bits)

    if integer < 0:
        msg = f"Can only encode positive integers, got {integer}"
        raise ValueError(msg)

    if prefix_bits < 1 or prefix_bits > 8:
        msg = f"Prefix bits must be between 1 and 8, got {prefix_bits}"
        raise ValueError(msg)

    max_number = _PREFIX_BIT_MAX_NUMBERS[prefix_bits]

    if integer < max_number:
        return bytearray([integer])  # Seriously?
    elements = [max_number]
    integer -= max_number

    while integer >= 128:
        elements.append((integer & 127) + 128)
        integer >>= 7

    elements.append(integer)

    return bytearray(elements)


def decode_integer(data: bytes | memoryview, prefix_bits: int) -> tuple[int, int]:
    """
    Decodes an integer according to the wacky integer encoding rules
    defined in the HPACK spec. Returns a tuple of the decoded integer and the
    number of bytes that were consumed from ``data`` in order to get that
    integer.
    """
    if prefix_bits < 1 or prefix_bits > 8:
        msg = f"Prefix bits must be between 1 and 8, got {prefix_bits}"
        raise ValueError(msg)

    max_number = _PREFIX_BIT_MAX_NUMBERS[prefix_bits]
    index = 1
    shift = 0
    mask = (0xFF >> (8 - prefix_bits))

    try:
        number = data[0] & mask
        if number == max_number:
            while True:
                next_byte = data[index]
                index += 1

                if next_byte >= 128:
                    number += (next_byte - 128) << shift
                else:
                    number += next_byte << shift
                    break
                shift += 7

                if index > VARINT_MAX_LENGTH:  # sanity check to prevent infinite loops
                    # We have consumed more than enough bytes for a typical unsigned integer.
                    # The maximum size is not defined in HPACK RFC7541 Section 5.1:
                    #   > This integer representation allows for values of indefinite size.  It
                    #   > is also possible for an encoder to send a large number of zero
                    #   > values, which can waste octets and could be used to overflow integer
                    #   > values.  Integer encodings that exceed implementation limits -- in
                    #   > value or octet length -- MUST be treated as decoding errors.
                    msg = f"Variable integer representation is too long: {data!r}"
                    raise HPACKDecodingError(msg)

    except IndexError as err:
        msg = f"Unable to decode HPACK integer representation from {data!r}"
        raise HPACKDecodingError(msg) from err

    log.debug("Decoded %d, consumed %d bytes", number, index)

    return number, index


def _dict_to_iterable(header_dict: dict[bytes | str, bytes | str]) \
        -> Iterable[tuple[bytes | str, bytes | str]]:
    """
    Converts a dictionary to an iterable of key-value tuples. This is a
    HPACK-specific function because it pulls "special-headers" out first and
    then emits them.
    """
    if not isinstance(header_dict, dict):  # pragma: no cover
        msg = f"header_dict not a dict, but {type(header_dict)}"
        raise TypeError(msg)

    keys = sorted(
        header_dict.keys(),
        key=lambda k: not _to_bytes(k).startswith(b":"),
    )
    for key in keys:
        yield key, header_dict[key]


def _to_bytes(value: bytes | str | Any) -> bytes:
    """
    Convert anything to bytes through a UTF-8 encoded string
    """
    t = type(value)
    if t is bytes:
        return value  # type: ignore
    if t is not str:
        value = str(value)
    return value.encode("utf-8")  # type: ignore


class Encoder:
    """
    An HPACK encoder object. This object takes HTTP headers and emits encoded
    HTTP/2 header blocks.
    """

    def __init__(self) -> None:
        self.header_table = HeaderTable()
        self.huffman_coder = HuffmanEncoder(
            REQUEST_CODES, REQUEST_CODES_LENGTH,
        )
        self.table_size_changes: list[int] = []
        self._trace: TraceTarget = None
        self._block_no = 0
        self._pending_size_updates: list[tuple[int, TableChange, int]] = []
        self._wire_table_size = HeaderTable.DEFAULT_SIZE

    @property
    def trace(self) -> TraceTarget:
        """The optional event sink used for privacy-preserving reconciliation."""
        return self._trace

    @trace.setter
    def trace(self, target: TraceTarget) -> None:
        self._trace = target

    def set_trace(self, target: TraceTarget) -> None:
        """Enable tracing to a callable, ``emit`` sink, or list."""
        self._trace = target

    @property
    def header_table_size(self) -> int:
        """
        Controls the size of the HPACK header table.
        """
        return self.header_table.maxsize

    @header_table_size.setter
    def header_table_size(self, value: int) -> None:
        change = self.header_table.set_maxsize(value)
        if self.header_table.resized:
            self.table_size_changes.append(value)
            entries_after = len(self.header_table.dynamic_entries)
            self._pending_size_updates.append((value, change, entries_after))
            emit_trace(
                self._trace,
                "encoder.table_size_configured",
                block=None,
                source="local",
                requested=value,
                previous_max=change.previous_max,
                new_max=change.new_max,
                changed=True,
                evicted=[list(item) for item in change.evicted],
                cleared=change.cleared,
                table_size=change.current_size_after,
                table_entries=entries_after,
                wire_table_size=self._wire_table_size,
                wire_state="pending",
            )

    def encode(self,
               headers: Iterable[\
                   HeaderTuple | \
                   tuple[bytes | str, bytes | str] | \
                   tuple[bytes | str, bytes | str, bool | None]] | \
                   dict[bytes | str, bytes | str],
               huffman: bool = True) -> bytes:
        """
        Takes a set of headers and encodes them into a HPACK-encoded header
        block.

        :param headers: The headers to encode. Must be either an iterable of
                        tuples, an iterable of :class:`HeaderTuple
                        <hpack.HeaderTuple>`, or a ``dict``.

                        If an iterable of tuples, the tuples may be either
                        two-tuples or three-tuples. If they are two-tuples, the
                        tuples must be of the format ``(name, value)``. If they
                        are three-tuples, they must be of the format
                        ``(name, value, sensitive)``, where ``sensitive`` is a
                        boolean value indicating whether the header should be
                        added to header tables anywhere. If not present,
                        ``sensitive`` defaults to ``False``.

                        If an iterable of :class:`HeaderTuple
                        <hpack.HeaderTuple>`, the tuples must always be
                        two-tuples. Instead of using ``sensitive`` as a third
                        tuple entry, use :class:`NeverIndexedHeaderTuple
                        <hpack.NeverIndexedHeaderTuple>` to request that
                        the field never be indexed.

                        .. warning:: HTTP/2 requires that all special headers
                            (headers whose names begin with ``:`` characters)
                            appear at the *start* of the header block. While
                            this method will ensure that happens for ``dict``
                            subclasses, callers using any other iterable of
                            tuples **must** ensure they place their special
                            headers at the start of the iterable.

                            For efficiency reasons users should prefer to use
                            iterables of two-tuples: fixing the ordering of
                            dictionary headers is an expensive operation that
                            should be avoided if possible.

        :param huffman: (optional) Whether to Huffman-encode any header sent as
                        a literal value. Except for use when debugging, it is
                        recommended that this be left enabled.

        :returns: A bytestring containing the HPACK-encoded header block.
        """
        # Transforming the headers into a header block is a procedure that can
        # be modeled as a chain or pipe. First, the headers are encoded. This
        # encoding can be done a number of ways. If the header name-value pair
        # are already in the header table we can represent them using the
        # indexed representation: the same is true if they are in the static
        # table. Otherwise, a literal representation will be used.
        header_block = []

        self._block_no += 1
        block = self._block_no
        table_size_start = self.header_table.maxsize
        table_entries_start = len(self.header_table.dynamic_entries)
        wire_table_size_start = self._wire_table_size
        field_order = 0
        size_update_count = 0

        # Before we begin, if the header table size has been changed we need
        # to signal all changes since last emission appropriately.
        if self.header_table.resized:
            encoded_updates, size_update_count = self._encode_table_size_change(block)
            header_block.append(encoded_updates)
            self.header_table.resized = False

        if isinstance(headers, dict):
            # Turn the headers into a list of tuples if possible. This is the
            # natural way to interact with them in HPACK. Because dictionaries are
            # un-ordered, we need to make sure we grab the "special" headers first.
            hpack_headers = _dict_to_iterable(headers)
        else:
            """
            Assume headers is an iterable of HeaderTuples, or plain 2-tuples, or plain 3-tuples:

            examples:
            [
                HeaderTuple(':method', 'GET'),
                NeverIndexedHeaderTuple('customkey', 'sensitiveinfo'),
            ]
            or
            [
                (':method', 'GET'),
                ('customkey', 'some-data'),
            ]
            or
            [
                (':method', 'GET', True),
                ('customkey', 'sensitiveinfo', True),
            ]
            """
            hpack_headers = iter(headers)  # type: ignore

        # Add each header to the header block
        for header in hpack_headers:
            sensitive = False
            if isinstance(header, HeaderTuple):
                # HeaderTuple implies it's a 2-tuple with the sensitive information stored as instance attribute
                sensitive = not header.indexable
            elif len(header) > 2:
                sensitive = header[2]

            new_header = (_to_bytes(header[0]), _to_bytes(header[1]))
            header_block.append(
                self._add(new_header, sensitive, huffman, block, field_order),
            )
            field_order += 1

        encoded = b"".join(header_block)

        log.debug(
            "Encoded header block to %d bytes, sha256=%s",
            len(encoded),
            wire_fingerprint(encoded),
        )
        emit_trace(
            self._trace,
            "encoder.block",
            block=block,
            fields=field_order,
            size_updates=size_update_count,
            wire_len=len(encoded),
            wire_sha256=wire_fingerprint(encoded),
            table_size_start=table_size_start,
            table_size=self.header_table.maxsize,
            table_entries_start=table_entries_start,
            table_entries=len(self.header_table.dynamic_entries),
            wire_table_size_start=wire_table_size_start,
            wire_table_size=self._wire_table_size,
            entries_sha256=entries_fingerprint(self.header_table.snapshot()),
        )

        return encoded

    def add(self, to_add: tuple[bytes, bytes], sensitive: bool, huffman: bool = False) -> bytes:
        """
        Serializes a header key-value tuple.

        When sensitive is True, the header will not be added to the header table
        (see https://www.rfc-editor.org/rfc/rfc7541.html#section-7.1.3 for details),
        furthermore, the header value will be redacted in debug logs, as "SENSITIVE_REDACTED",
        to prevent accidental exposure of sensitive information.
        """
        return self._add(to_add, sensitive, huffman, block=None, field_order=None)

    def _add(
        self,
        to_add: tuple[bytes, bytes],
        sensitive: bool,
        huffman: bool,
        block: int | None,
        field_order: int | None,
    ) -> bytes:
        name, value = to_add

        log.debug(
            "Adding field name_len=%d value_len=%d to the header table, sensitive:%s, huffman:%s",
            len(name),
            len(value),
            sensitive,
            huffman,
        )

        # Set our indexing mode
        indexbit = INDEX_INCREMENTAL if not sensitive else INDEX_NEVER

        # Search for a matching header in the header table.
        match = self.header_table.search(name, value)

        index: int | None = None
        index_space: str | None = None
        entry_id: int | None = None
        name_entry_id: int | None = None
        added_change: TableChange | None = None

        if match is None:
            # Not in the header table. Encode using the literal syntax,
            # and add it to the header table.
            encoded = self._encode_literal(name, value, indexbit, huffman)
            wire_kind = "literal_incremental_new_name" if not sensitive else "literal_never_new_name"
            if not sensitive:
                added_change = self.header_table.add_with_change(name, value)
        else:
            # The header is in the table, break out the values. If we matched
            # perfectly, we can use the indexed representation: otherwise we
            # can use the indexed literal.
            index, name, perfect = match
            index_space = "static" if index <= HeaderTable.STATIC_TABLE_LENGTH else "dynamic"
            matched_entry_id = (
                self.header_table.entry_id_at(index)
                if index_space == "dynamic"
                else None
            )

            if perfect is not None:
                # Indexed representation.
                encoded = self._encode_indexed(index)
                wire_kind = "indexed"
                entry_id = matched_entry_id
            else:
                name_entry_id = matched_entry_id
                # Indexed literal. We are going to add header to the
                # header table unconditionally. It is a future todo to
                # filter out headers which are known to be ineffective for
                # indexing since they just take space in the table and
                # pushed out other valuable headers.
                encoded = self._encode_indexed_literal(
                    index, value, indexbit, huffman,
                )
                wire_kind = "literal_incremental_indexed_name" if not sensitive else "literal_never_indexed_name"
                if not sensitive:
                    added_change = self.header_table.add_with_change(name, value)

        if block is not None and field_order is not None:
            emit_trace(
                self._trace,
                "encoder.field",
                block=block,
                order=field_order,
                wire_kind=wire_kind,
                index=index,
                index_space=index_space,
                entry_id=entry_id,
                name_entry_id=name_entry_id,
                sensitive=sensitive,
                name_len=len(name),
                value_len=len(value),
                added_entry_id=added_change.entry_id if added_change else None,
                added_entry_size=added_change.entry_size if added_change else None,
                evicted=[list(item) for item in added_change.evicted] if added_change else [],
                cleared=bool(added_change and added_change.cleared),
                table_size=self.header_table.maxsize,
                table_entries=len(self.header_table.dynamic_entries),
                wire_table_size=self._wire_table_size,
            )

        return encoded

    def _encode_indexed(self, index: int) -> bytes:
        """
        Encodes a header using the indexed representation.
        """
        field = encode_integer(index, 7)
        field[0] |= 0x80  # we set the top bit
        return bytes(field)

    def _encode_literal(self, name: bytes, value: bytes, indexbit: bytes, huffman: bool = False) -> bytes:
        """
        Encodes a header with a literal name and literal value. If ``indexing``
        is True, the header will be added to the header table: otherwise it
        will not.
        """
        if huffman:
            name = self.huffman_coder.encode(name)
            value = self.huffman_coder.encode(value)

        name_len = encode_integer(len(name), 7)
        value_len = encode_integer(len(value), 7)

        if huffman:
            name_len[0] |= 0x80
            value_len[0] |= 0x80

        return b"".join(
            [indexbit, bytes(name_len), name, bytes(value_len), value],
        )

    def _encode_indexed_literal(self, index: int, value: bytes, indexbit: bytes, huffman: bool = False) -> bytes:
        """
        Encodes a header with an indexed name and a literal value and performs
        incremental indexing.
        """
        if indexbit != INDEX_INCREMENTAL:
            prefix = encode_integer(index, 4)
        else:
            prefix = encode_integer(index, 6)

        prefix[0] |= ord(indexbit)

        if huffman:
            value = self.huffman_coder.encode(value)

        value_len = encode_integer(len(value), 7)

        if huffman:
            value_len[0] |= 0x80

        return b"".join([bytes(prefix), bytes(value_len), value])

    def _encode_table_size_change(self, block_no: int) -> tuple[bytes, int]:
        """
        Produces the encoded form of all header table size change context
        updates.
        """
        block = b""
        pending = self._pending_size_updates
        for order, (size_bytes, change, entries_after) in enumerate(pending):
            b = encode_integer(size_bytes, 5)
            b[0] |= 0x20
            block += bytes(b)
            emit_trace(
                self._trace,
                "encoder.table_size_update",
                block=block_no,
                order=order,
                requested=size_bytes,
                previous_max=change.previous_max,
                new_max=change.new_max,
                evicted=[list(item) for item in change.evicted],
                cleared=change.cleared,
                table_size=change.current_size_after,
                table_entries=entries_after,
                wire_table_size=change.new_max if change.new_max is not None else size_bytes,
                wire_state="emitted",
                wire_len=len(b),
            )
            self._wire_table_size = size_bytes
        self.table_size_changes = []
        self._pending_size_updates = []
        return block, len(pending)


class Decoder:
    """
    An HPACK decoder object.

    .. versionchanged:: 2.3.0
       Added ``max_header_list_size`` argument.

    :param max_header_list_size: The maximum decompressed size we will allow
        for any single header block. This is a protection against DoS attacks
        that attempt to force the application to expand a relatively small
        amount of data into a really large header list, allowing enormous
        amounts of memory to be allocated.

        If this amount of data is exceeded, a `OversizedHeaderListError
        <hpack.OversizedHeaderListError>` exception will be raised. At this
        point the connection should be shut down, as the HPACK state will no
        longer be usable.

        Defaults to 64kB.
    :type max_header_list_size: ``int``
    """

    def __init__(self, max_header_list_size: int = DEFAULT_MAX_HEADER_LIST_SIZE) -> None:
        self.header_table = HeaderTable()

        #: The maximum decompressed size we will allow for any single header
        #: block. This is a protection against DoS attacks that attempt to
        #: force the application to expand a relatively small amount of data
        #: into a really large header list, allowing enormous amounts of memory
        #: to be allocated.
        #:
        #: If this amount of data is exceeded, a `OversizedHeaderListError
        #: <hpack.OversizedHeaderListError>` exception will be raised. At this
        #: point the connection should be shut down, as the HPACK state will no
        #: longer be usable.
        #:
        #: Defaults to 64kB.
        #:
        #: .. versionadded:: 2.3.0
        self.max_header_list_size = max_header_list_size

        #: Maximum allowed header table size.
        #:
        #: A HTTP/2 implementation should set this to the most recent value of
        #: SETTINGS_HEADER_TABLE_SIZE that it sent *and has received an ACK
        #: for*. Once this setting is set, the actual header table size will be
        #: checked at the end of each decoding run and whenever it is changed,
        #: to confirm that it fits in this size.
        self.max_allowed_table_size = self.header_table.maxsize
        self._trace: TraceTarget = None
        self._block_no = 0
        self._field_ctx: tuple[int, int, int] | None = None
        self._size_update_order = 0
        self._wire_table_size = HeaderTable.DEFAULT_SIZE

    @property
    def trace(self) -> TraceTarget:
        """The optional event sink used for privacy-preserving reconciliation."""
        return self._trace

    @trace.setter
    def trace(self, target: TraceTarget) -> None:
        self._trace = target

    def set_trace(self, target: TraceTarget) -> None:
        """Enable tracing to a callable, ``emit`` sink, or list."""
        self._trace = target

    @property
    def header_table_size(self) -> int:
        """
        Controls the size of the HPACK header table.
        """
        return self.header_table.maxsize

    @header_table_size.setter
    def header_table_size(self, value: int) -> None:
        change = self.header_table.set_maxsize(value)
        emit_trace(
            self._trace,
            "decoder.table_size_configured",
            source="local",
            requested=value,
            previous_max=change.previous_max,
            new_max=change.new_max,
            changed=change.previous_max != change.new_max,
            evicted=[list(item) for item in change.evicted],
            cleared=change.cleared,
            table_size=change.current_size_after,
            table_entries=len(self.header_table.dynamic_entries),
            wire_table_size=self._wire_table_size,
            wire_state="not_on_wire",
        )

    def decode(self, data: bytes, raw: bool = False) -> Iterable[HeaderTuple]:
        """
        Takes an HPACK-encoded header block and decodes it into a header set.

        :param data: A bytestring representing a complete HPACK-encoded header
                     block.
        :param raw: (optional) Whether to return the headers as tuples of raw
                    byte strings or to decode them as UTF-8 before returning
                    them. The default value is False, which returns tuples of
                    Unicode strings
        :returns: A list of two-tuples of ``(name, value)`` representing the
                  HPACK-encoded headers, in the order they were decoded.
        :raises HPACKDecodingError: If an error is encountered while decoding
                                    the header block.
        """
        log.debug(
            "Decoding header block of %d bytes, sha256=%s",
            len(data),
            wire_fingerprint(data),
        )

        self._block_no += 1
        block = self._block_no
        self._field_ctx = None
        self._size_update_order = 0
        table_size_start = self.header_table.maxsize
        table_entries_start = len(self.header_table.dynamic_entries)
        wire_table_size_start = self._wire_table_size

        data_mem = memoryview(data)
        headers: list[HeaderTuple] = []
        data_len = len(data)
        inflated_size = 0
        current_index = 0

        while current_index < data_len:
            field_offset = current_index
            # Work out what kind of header we're decoding.
            # If the high bit is 1, it's an indexed field.
            current = data[current_index]
            indexed = bool(current & 0x80)

            # Otherwise, if the second-highest bit is 1 it's a field that does
            # alter the header table.
            literal_index = bool(current & 0x40)

            # Otherwise, if the third-highest bit is 1 it's an encoding context
            # update.
            encoding_update = bool(current & 0x20)

            if indexed:
                self._field_ctx = (block, len(headers), field_offset)
                header, consumed = self._decode_indexed(
                    data_mem[current_index:],
                )
            elif literal_index:
                # It's a literal header that does affect the header table.
                self._field_ctx = (block, len(headers), field_offset)
                header, consumed = self._decode_literal_index(
                    data_mem[current_index:],
                )
            elif encoding_update:
                # It's an update to the encoding context. These are forbidden
                # in a header block after any actual header.
                if headers:
                    msg = "Table size update not at the start of the block"
                    raise HPACKDecodingError(msg)
                self._field_ctx = (block, len(headers), field_offset)
                consumed = self._update_encoding_context(
                    data_mem[current_index:],
                )
                header = None
            else:
                # It's a literal header that does not affect the header table.
                self._field_ctx = (block, len(headers), field_offset)
                header, consumed = self._decode_literal_no_index(
                    data_mem[current_index:],
                )

            if header:
                headers.append(header)
                inflated_size += table_entry_size(header[0], header[1])

                if inflated_size > self.max_header_list_size:
                    msg = f"A header list larger than {self.max_header_list_size} has been received"
                    raise OversizedHeaderListError(msg)

            current_index += consumed

        # Confirm that the table size is lower than the maximum. We do this
        # here to ensure that we catch when the max has been *shrunk* and the
        # remote peer hasn't actually done that.
        self._assert_valid_table_size()
        self._field_ctx = None
        emit_trace(
            self._trace,
            "decoder.block",
            block=block,
            fields=len(headers),
            size_updates=self._size_update_order,
            wire_len=data_len,
            wire_sha256=wire_fingerprint(data),
            table_size_start=table_size_start,
            table_size=self.header_table.maxsize,
            table_entries_start=table_entries_start,
            table_entries=len(self.header_table.dynamic_entries),
            wire_table_size_start=wire_table_size_start,
            wire_table_size=self._wire_table_size,
            entries_sha256=entries_fingerprint(self.header_table.snapshot()),
        )

        try:
            return [_unicode_if_needed(h, raw) for h in headers]
        except UnicodeDecodeError as err:
            msg = "Unable to decode headers as UTF-8"
            raise HPACKDecodingError(msg) from err

    def _assert_valid_table_size(self) -> None:
        """
        Check that the table size set by the encoder is lower than the maximum
        we expect to have.
        """
        if self.header_table_size > self.max_allowed_table_size:
            msg = "Encoder did not shrink table size to within the max"
            raise InvalidTableSizeError(msg)

    def _update_encoding_context(self, data: bytes | memoryview) -> int:
        """
        Handles a byte that updates the encoding context.
        """
        # We've been asked to resize the header table.
        new_size, consumed = decode_integer(data, 5)
        block, order, offset = self._field_ctx or (self._block_no, 0, 0)
        if new_size > self.max_allowed_table_size:
            emit_trace(
                self._trace,
                "decoder.table_size_update",
                block=block,
                order=self._size_update_order,
                offset=offset,
                requested=new_size,
                previous_max=self.header_table.maxsize,
                new_max=self.header_table.maxsize,
                allowed_max=self.max_allowed_table_size,
                accepted=False,
                wire_state="received",
                table_size=self.header_table.maxsize,
                table_entries=len(self.header_table.dynamic_entries),
                wire_table_size=self._wire_table_size,
            )
            msg = "Encoder exceeded max allowable table size"
            raise InvalidTableSizeError(msg)
        change = self.header_table.set_maxsize(new_size)
        emit_trace(
            self._trace,
            "decoder.table_size_update",
            block=block,
            order=self._size_update_order,
            offset=offset,
            requested=new_size,
            previous_max=change.previous_max,
            new_max=change.new_max,
            allowed_max=self.max_allowed_table_size,
            accepted=True,
            evicted=[list(item) for item in change.evicted],
            cleared=change.cleared,
            wire_state="received",
            table_size=change.current_size_after,
            table_entries=len(self.header_table.dynamic_entries),
            wire_table_size=new_size,
        )
        self._wire_table_size = new_size
        self._size_update_order += 1
        return consumed

    def _decode_indexed(self, data: bytes | memoryview) -> tuple[HeaderTuple, int]:
        """
        Decodes a header represented using the indexed representation.
        """
        index, consumed = decode_integer(data, 7)
        header = HeaderTuple(*self.header_table.get_by_index(index))
        log.debug(
            "Decoded indexed field index %d, consumed %d bytes",
            index,
            consumed,
        )
        index_space = "static" if index <= HeaderTable.STATIC_TABLE_LENGTH else "dynamic"
        entry_id = self.header_table.entry_id_at(index) if index_space == "dynamic" else None
        self._emit_decoder_field(
            wire_kind="indexed",
            index=index,
            index_space=index_space,
            entry_id=entry_id,
            name_len=len(header[0]),
            value_len=len(header[1]),
        )
        return header, consumed

    def _decode_literal_no_index(self, data: bytes | memoryview) -> tuple[HeaderTuple, int]:
        return self._decode_literal(data, should_index=False)

    def _decode_literal_index(self, data: bytes | memoryview) -> tuple[HeaderTuple, int]:
        return self._decode_literal(data, should_index=True)

    def _decode_literal(self, data: bytes | memoryview, should_index: bool) -> tuple[HeaderTuple, int]:
        """
        Decodes a header represented with a literal.
        """
        if isinstance(data, memoryview):
            data = data.tobytes()  # pragma: no cover

        total_consumed = 0

        # When should_index is true, if the low six bits of the first byte are
        # nonzero, the header name is indexed.
        # When should_index is false, if the low four bits of the first byte
        # are nonzero the header name is indexed.
        if should_index:
            indexed_name = data[0] & 0x3F
            name_len = 6
            not_indexable = False
        else:
            high_byte = data[0]
            indexed_name = high_byte & 0x0F
            name_len = 4
            not_indexable = bool(high_byte & 0x10)

        if indexed_name:
            # Indexed header name.
            index, consumed = decode_integer(data, name_len)
            name = self.header_table.get_by_index(index)[0]

            total_consumed = consumed
            length = 0
        else:
            # Literal header name. The first byte was consumed, so we need to
            # move forward.
            data = data[1:]

            length, consumed = decode_integer(data, 7)
            name = data[consumed:consumed + length]
            if len(name) != length:
                msg = "Truncated header block"
                raise HPACKDecodingError(msg)

            if data[0] & 0x80:
                name = decode_huffman(name)
            total_consumed = consumed + length + 1  # Since we moved forward 1.

        data = data[consumed + length:]

        # The header value is definitely length-based.
        length, consumed = decode_integer(data, 7)
        value = data[consumed:consumed + length]
        if len(value) != length:
            msg = "Truncated header block"
            raise HPACKDecodingError(msg)

        if data[0] & 0x80:
            value = decode_huffman(value)

        # Updated the total consumed length.
        total_consumed += length + consumed

        # If we have been told never to index the header field, encode that in
        # the tuple we use.
        header: HeaderTuple
        if not_indexable:
            header = NeverIndexedHeaderTuple(name, value)
        else:
            header = HeaderTuple(name, value)

        # If we've been asked to index this, add it to the header table.
        change: TableChange | None = None
        if should_index:
            change = self.header_table.add_with_change(name, value)

        if should_index:
            wire_kind = "literal_incremental"
        elif not_indexable:
            wire_kind = "literal_never"
        else:
            wire_kind = "literal_none"

        name_space = None
        name_entry_id = None
        if indexed_name:
            name_space = "static" if indexed_name <= HeaderTable.STATIC_TABLE_LENGTH else "dynamic"
            if name_space == "dynamic":
                name_entry_id = self.header_table.entry_id_at(indexed_name)
        self._emit_decoder_field(
            wire_kind=wire_kind,
            index=indexed_name or None,
            index_space=name_space,
            name_entry_id=name_entry_id,
            entry_id=None,
            added_entry_id=change.entry_id if change else None,
            added_entry_size=change.entry_size if change else None,
            evicted=[list(item) for item in change.evicted] if change else [],
            cleared=bool(change and change.cleared),
            name_len=len(name),
            value_len=len(value),
        )

        log.debug(
            "Decoded literal field name_len=%d value_len=%d, total consumed %d bytes, indexed %s",
            len(name),
            len(value),
            total_consumed,
            should_index,
        )

        return header, total_consumed

    def _emit_decoder_field(
        self,
        *,
        wire_kind: str,
        index: int | None,
        index_space: str | None,
        entry_id: int | None,
        name_len: int,
        name_entry_id: int | None = None,
        value_len: int,
        added_entry_id: int | None = None,
        added_entry_size: int | None = None,
        evicted: list[list[int]] | None = None,
        cleared: bool = False,
    ) -> None:
        if self._field_ctx is None:
            return
        block, order, offset = self._field_ctx
        emit_trace(
            self._trace,
            "decoder.field",
            block=block,
            order=order,
            offset=offset,
            wire_kind=wire_kind,
            index=index,
            index_space=index_space,
            entry_id=entry_id,
            name_entry_id=name_entry_id,
            name_len=name_len,
            value_len=value_len,
            added_entry_id=added_entry_id,
            added_entry_size=added_entry_size,
            evicted=evicted or [],
            cleared=cleared,
            table_size=self.header_table.maxsize,
            table_entries=len(self.header_table.dynamic_entries),
            wire_table_size=self._wire_table_size,
        )
