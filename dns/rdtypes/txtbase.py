# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2006-2017 Nominum, Inc.
#
# Permission to use, copy, modify, and distribute this software and its
# documentation for any purpose with or without fee is hereby granted,
# provided that the above copyright notice and this permission notice
# appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NOMINUM DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NOMINUM BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
# OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

"""TXT-like base class."""

from collections.abc import Iterable
from typing import Self

import dns.exception
import dns.immutable
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.renderer
import dns.tokenizer


@dns.immutable.immutable
class TXTBase(dns.rdata.Rdata):
    """Base class for rdata that is like a TXT record (see RFC 1035)."""

    __slots__ = ["strings"]

    def __init__(
        self,
        rdclass: dns.rdataclass.RdataClass,
        rdtype: dns.rdatatype.RdataType,
        strings: Iterable[bytes | str],
    ):
        """Initialize a TXT-like rdata.

        :param rdclass: The rdataclass of the Rdata.
        :type rdclass: int
        :param rdtype: The rdatatype of the Rdata.
        :type rdtype: int
        :param strings: The strings.
        :type strings: tuple of bytes
        """
        super().__init__(rdclass, rdtype)
        self.strings: tuple[bytes] = self._as_tuple(
            strings, lambda x: self._as_bytes(x, True, 255)
        )
        if len(self.strings) == 0:
            raise ValueError("the list of strings must not be empty")

    def to_styled_text(self, style: dns.rdata.RdataStyle) -> str:
        txt = ""
        prefix = ""
        for s in self.strings:
            if style is not None and style.txt_is_utf8:
                try:
                    us = s.decode()
                    element = dns.rdata._escapify_unicode(us)
                except Exception:
                    element = dns.rdata._escapify(s)
            else:
                element = dns.rdata._escapify(s)
            txt += f'{prefix}"{element}"'
            prefix = " "
        return txt

    @classmethod
    def from_text(
        cls: type[Self],
        rdclass: dns.rdataclass.RdataClass,
        rdtype: dns.rdatatype.RdataType,
        tok: dns.tokenizer.Tokenizer,
        origin: dns.name.Name | None = None,
        relativize: bool = True,
        relativize_to: dns.name.Name | None = None,
    ) -> Self:
        strings = []
        for token in tok.get_remaining():
            token = token.unescape_to_bytes()
            # The 'if' below is always true in the current code, but we
            # are leaving this check in in case things change some day.
            if not (
                token.is_quoted_string() or token.is_identifier()
            ):  # pragma: no cover
                raise dns.exception.SyntaxError("expected a string")
            if len(token.value) > 255:
                raise dns.exception.SyntaxError("string too long")
            strings.append(token.value)
        if len(strings) == 0:
            raise dns.exception.UnexpectedEnd
        return cls(rdclass, rdtype, strings)

    def _to_wire(self, file, compress=None, origin=None, canonicalize=False):
        for s in self.strings:
            with dns.renderer.prefixed_length(file, 1):
                file.write(s)

    @classmethod
    def from_wire_parser(cls: type[Self], rdclass, rdtype, parser, origin=None) -> Self:
        strings: list[bytes] = []
        rdata_start = parser.current
        while parser.remaining() > 0:
            fragment_index = len(strings)
            fragment_offset = parser.current - rdata_start
            # Every fragment is a one-octet length followed by that many
            # octets.  A length of zero is a legal empty fragment and must
            # survive as b""; a declared length that runs past the end of the
            # rdata is an incomplete fragment, which has no usable output and
            # is reported against the fragment that is truncated.
            length = int.from_bytes(parser.get_bytes(1), "big")
            available = parser.remaining()
            if length > available:
                raise dns.exception.FormError(
                    f"{dns.rdatatype.to_text(rdtype)} character-string fragment "
                    f"{fragment_index} at rdata offset {fragment_offset} is "
                    f"incomplete: declared length {length} but only "
                    f"{available} byte(s) remain"
                )
            strings.append(parser.get_bytes(length))
        if not strings:
            raise dns.exception.FormError(
                f"{dns.rdatatype.to_text(rdtype)} rdata must contain at least "
                "one character-string fragment"
            )
        return cls(rdclass, rdtype, strings)
