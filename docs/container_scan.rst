fastavro container scan
=========================

Scanning several independent Avro container files as one merged stream.

An Avro container is ``header, (block, sync)*``.  A block is verified -- record
count, decompressed payload, the exact record boundaries implied by the count,
and the closing 16-byte sync marker -- before any of its records is released.
A damaged file therefore fails with a deterministic block position and never
donates the following file's first records to the previous file.

.. autofunction:: fastavro._container.scan_containers

.. autoclass:: fastavro._container.ScanItem
.. autoclass:: fastavro._container.VerifiedBlock
.. autoclass:: fastavro._read_common.AvroBlockError
.. autoclass:: fastavro._read_common.AvroBlockTruncatedError
.. autoclass:: fastavro._read_common.AvroBlockCountMismatchError
.. autoclass:: fastavro._read_common.AvroSyncMarkerMismatchError
