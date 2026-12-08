fastavro.read
=============

.. autoclass:: fastavro._read_py.reader

.. autoclass:: fastavro._read_py.block_reader

.. autoclass:: fastavro._read_py.Block

.. autofunction:: fastavro._read_py.schemaless_reader

.. autofunction:: fastavro._read_py.is_avro

Block integrity
---------------

Every container block is verified as a unit before any of its records are
delivered. The reader consumes the block's declared record count, its
length-prefixed (possibly compressed) payload, decodes exactly the declared
number of records, confirms the decompressed payload is fully exhausted and
only then checks the 16-byte sync marker that closes the block. The pure
Python entry point (``fastavro._read_py.reader``) and the accelerated Cython
entry point (``fastavro.reader``) share this verification logic, so they
raise the same classified error and report the same fault block number.

Blocks before the fault are already delivered normally. A block that fails
verification contributes none of its records: partially decoded objects from
the bad block are never yielded as successful data. The outcome is one of:

* clean end of file after the last complete block -- iteration stops
  without an error;
* truncation (a missing count byte continuation, a short compressed payload,
  content that runs out before the declared record count, or a short sync
  marker) -- :class:`fastavro.AvroBlockTruncatedError`, which also subclasses
  :class:`EOFError`;
* sync marker mismatch -- :class:`fastavro.AvroSyncMarkerMismatchError`,
  which also subclasses :class:`ValueError`;
* inconsistent declared record count or trailing block bytes --
  :class:`fastavro.AvroBlockCountMismatchError`.

All block errors subclass :class:`fastavro.AvroBlockError` and carry
``block_index`` (zero-based ordinal of the data block, the first block after
the header is ``0``), ``block_number`` (one-based), ``offset`` (container
byte offset of the block count when available), ``stage`` and, where
relevant, ``declared_records`` / ``decoded_records``. The exception message
always contains both the one-based block number and the zero-based index.

.. autoexception:: fastavro.AvroBlockError
.. autoexception:: fastavro.AvroBlockTruncatedError
.. autoexception:: fastavro.AvroSyncMarkerMismatchError
.. autoexception:: fastavro.AvroBlockCountMismatchError

