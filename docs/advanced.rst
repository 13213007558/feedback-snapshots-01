Advanced usage
===============

Packer
------

autoreset
~~~~~~~~~

When you used ``autoreset=False`` option of :class:`~msgpack.Packer`, 
``pack()`` method doesn't return packed ``bytes``.

You can use :meth:`~msgpack.Packer.bytes` or :meth:`~msgpack.Packer.getbuffer` to
get packed data.

``bytes()`` returns ``bytes`` object.  ``getbuffer()`` returns some bytes-like
object.  It's concrete type is implement detail and it will be changed in future
versions.

You can reduce temporary bytes object by using ``Unpacker.getbuffer()``.

.. code-block:: python

    packer = Packer(use_bin_type=True, autoreset=False)

    packer.pack([1, 2])
    packer.pack([3, 4])

    with open('data.bin', 'wb') as f:
        f.write(packer.getbuffer())

    packer.reset()  # reset internal buffer

Migrating from the old string/binary format
-------------------------------------------

MessagePack 2.0 added separate **str** and **bin** types.  Older producers wrote
both Python ``str`` and ``bytes`` as the legacy **raw** type.  The two formats
can coexist, but they are not interchangeable.

Use these option pairs at each endpoint:

=================  ==========================  ===========================
Endpoint           Packer                      Unpacker
=================  ==========================  ===========================
Old (raw) format   ``use_bin_type=False``      ``raw=True``
Current format     ``use_bin_type=True``       ``raw=False``
=================  ==========================  ===========================

``Packer.pack(obj)`` and ``Packer.pack_map_pairs(obj.items())`` produce the
same bytes for a dict with the same key order.  ``pack_map_pairs`` still runs
keys, values, and ``default`` conversions through the packer, so it is useful
for checking that both write paths agree.

Fields that are safe for old readers
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

An old reader can read text fields without loss only when they are written as
raw strings and the reader decodes them as UTF-8.  Binary fields must not be
sent through that path: with ``use_bin_type=False`` the raw header has no
str/bin tag, and the old reader cannot tell them apart.

.. code-block:: python

    import msgpack

    record = {
        "kind": "manifest",
        "note": "révision",
        "details": {"label": "café"},
    }

    # Old pipeline.
    old_payload = msgpack.packb(record, use_bin_type=False)
    old_record = msgpack.unpackb(old_payload, raw=False)
    assert old_record == record

    # Old bytes-oriented reader sees the same text as bytes.
    old_bytes = msgpack.unpackb(old_payload, raw=True)
    assert old_bytes[b"note"] == "révision".encode()

Fields that belong only on the new pipeline
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Binary values, including binary map keys and values produced by ``default``,
have an unambiguous **bin** header only in the current format.  Keep binary
fields out of the old projection instead of trying to decode them as text.

.. code-block:: python

    class LineItem:
        def __init__(self, sku, digest):
            self.sku = sku
            self.digest = digest

    def default(obj):
        if isinstance(obj, LineItem):
            return {"sku": obj.sku, "digest": obj.digest}
        raise TypeError(obj)

    record = {
        "kind": "manifest",
        "note": "révision",
        "details": {"label": "café", "attachment": b"\x00\xff"},
        "item": LineItem("A-1", b"\x01\x02"),
    }

    # The legacy projection deliberately drops binary-only fields.
    legacy = {
        "kind": record["kind"],
        "note": record["note"],
        "details": {"label": record["details"]["label"]},
        "item": {"sku": record["item"].sku},
    }
    old_payload = msgpack.packb(
        legacy, use_bin_type=False, default=default
    )
    old_record = msgpack.unpackb(old_payload, raw=False)
    assert old_record == legacy

    # Current readers keep the binary fields and default conversion output.
    new_payload = msgpack.packb(record, use_bin_type=True, default=default)
    new_record = msgpack.unpackb(new_payload, raw=False)
    assert new_record["details"]["attachment"] == b"\x00\xff"
    assert new_record["item"]["digest"] == b"\x01\x02"

Same visible name, different key
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

In the old format, the text key ``"note"`` and the binary key ``b"note"`` both
become the raw bytes ``b"note"``.  An old reader collapses them into one key
before it can report any type information.  The current format writes a
**str** key and a **bin** key, so a current reader keeps both.  An old reader
that uses ``raw=True`` on current data still collapses them, because it
decodes both headers to bytes.

.. code-block:: python

    record = {
        "note": "révision",
        b"note": b"r\xc3\xa9vision",
    }

    old_payload = msgpack.packb(record, use_bin_type=False)
    # One key: the second value overwrote the first.
    assert msgpack.unpackb(old_payload, raw=True) == {
        b"note": b"r\xc3\xa9vision"
    }

    new_payload = msgpack.packb(record, use_bin_type=True)
    new_record = msgpack.unpackb(new_payload, raw=False)
    assert new_record["note"] == "révision"
    assert new_record[b"note"] == b"r\xc3\xa9vision"

Do not attempt to pass a migration check by decoding every binary value as
UTF-8.  Arbitrary binary values such as ``b"\x00\xff"`` are not valid UTF-8 and
raise ``UnicodeDecodeError``.  Treat the old projection and the current
record as separate schemas instead.

Record boundaries
~~~~~~~~~~~~~~~~~

When multiple records share one stream, use :class:`~msgpack.Unpacker` and
:meth:`~msgpack.Unpacker.tell` to verify each record boundary.  ``tell()``
returns the starting offset of the next record, so the decoder for each
protocol can be checked independently:

.. code-block:: python

    from io import BytesIO

    packer = msgpack.Packer(use_bin_type=True, default=default)
    first = packer.pack(record)
    second = packer.pack_map_pairs(list(record.items()))
    payload = first + second

    unpacker = msgpack.Unpacker(BytesIO(payload), raw=False)
    records = []
    boundaries = []
    while True:
        records.append(unpacker.unpack())
        boundaries.append(unpacker.tell())
        if unpacker.tell() == len(payload):
            break

    assert records == [new_record, new_record]
    assert boundaries == [len(first), len(first) + len(second)]

The same check can be run with ``raw=True, use_bin_type=False`` for the old
projection.  The two readers never share an interpretation of ambiguous
raw values; each is checked against the schema it is allowed to receive.
