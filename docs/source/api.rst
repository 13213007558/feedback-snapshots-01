hpack API
=========

This document provides the HPACK API.

.. autoclass:: hpack.Encoder
   :members: header_table_size, encode

.. autoclass:: hpack.Decoder
   :members: header_table_size, context_usable, decode

.. autoclass:: hpack.HeaderTuple
   :members: indexable

.. autoclass:: hpack.NeverIndexedHeaderTuple
   :members: indexable

.. autoclass:: hpack.HPACKError

.. autoclass:: hpack.HPACKDecodingError

.. autoclass:: hpack.InvalidTableIndexError

.. autoclass:: hpack.InvalidTableIndex

.. autoclass:: hpack.HeaderDecodeLimitError
   :members: quota, limit, used, bytes_consumed, partial_headers

.. autoclass:: hpack.DecodeWorkLimitExceededError

.. autoclass:: hpack.OversizedHeaderListError

.. autoclass:: hpack.DecoderContextClosedError

.. autoclass:: hpack.InvalidTableSizeError
