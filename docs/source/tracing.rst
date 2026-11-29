Privacy-preserving HPACK tracing
================================

A lone "final dynamic table size" cannot explain why a later batch of ordinary
fields stopped reusing entries. The table may have been shrunk and grown between
blocks, or the peer may only have *configured* a size that never reached the
wire. :class:`hpack.Encoder` and :class:`hpack.Decoder` expose an opt-in trace
that records the encoding, decoding, and table transitions needed to reconcile
state without capturing header contents.

Enable it with a callable, an object exposing ``emit(event)``, or a list:

.. code-block:: python

    from hpack import Decoder, Encoder
    from hpack.trace import TraceCollector

    events = TraceCollector()
    encoder = Encoder()
    encoder.trace = events
    encoder.encode([(":method", "GET")], huffman=False)

Every event has ``schema == "hpack.trace.v1"``, an ``event`` name, a ``block``
number (``None`` before the block exists), and a ``wire_state``. Events are JSON
serialisable.

What is recorded
----------------

``encoder.table_size_configured`` / ``decoder.table_size_configured``
    A local setter call. ``source`` is ``"local"`` and ``wire_state`` is
    ``"pending"`` (encoder) or ``"not_on_wire"`` (decoder). The event lists what
    was evicted locally and the current table size. It does **not** prove the
    peer saw anything.

``encoder.table_size_update`` / ``decoder.table_size_update``
    A table size update that is about to be, or was, written to a block
    (``wire_state == "emitted"``) or was parsed from one
    (``wire_state == "received"``). ``accepted`` on the decoder side reports
    whether the update fit ``max_allowed_table_size``. Rejected updates are
    emitted before the exception.

``encoder.field`` / ``decoder.field``
    One header field representation. ``wire_kind`` identifies indexed, literal
    with incremental indexing, literal without indexing, or never-indexed.
    ``index`` and ``index_space`` record the HPACK index that was used.
    ``entry_id`` is the insertion ID of a **perfect dynamic match**, or ``None``.
    ``name_entry_id`` is the insertion ID used only for a name match.
    ``added_entry_id`` / ``added_entry_size`` describe a new insertion.
    ``evicted`` is the ordered list of ``[entry_id, size]`` pairs removed by
    that insertion, oldest first. ``sensitive`` marks never-indexed fields.

``encoder.block`` / ``decoder.block``
    Block boundary summary: field count, size-update count, byte length,
    ``wire_sha256`` (first 32 hex characters of SHA-256 over the encoded block),
    table size at start/end, entry count, and ``entries_sha256`` over the ordered
    ``(entry_id, size)`` snapshot.

What is deliberately absent
---------------------------

No header names, header values, Huffman bytes, or raw table contents are
written. ``name_len`` and ``value_len`` are lengths only. Entry identity is a
monotonic per-table insertion counter. To correlate an event with a real header
you must use the surrounding application request context, not the trace.

Reconciliation guidance
-----------------------

- **Actual evictions** can be restored from ``evicted`` on
  ``table_size_update`` and ``field`` events. Sum the sizes and compare with
  ``table_size`` deltas and ``entries_sha256`` at block boundaries.
- **A size update that reached the wire** is provable only by an
  ``encoder.table_size_update`` with ``wire_state == "emitted"`` and a matching
  ``decoder.table_size_update`` with ``wire_state == "received"`` in the same
  ``block``, ideally with equal ``wire_sha256``.
- **A local configuration alone** proves only that a setter ran. A
  ``table_size_configured`` event with no matching emitted/received update means
  the peer never saw that size; do not use it to explain a peer's reuse
  behaviour.
- **A later miss** is explainable when the later ``encoder.field`` has
  ``wire_kind != "indexed"`` while an earlier insertion with the same
  ``added_entry_size`` appears in some ``evicted`` list before that block.

Limitations
-----------

``entries_sha256`` is a fingerprint over entry IDs and sizes, not over header
contents. It detects divergence between encoder and decoder snapshots, but two
different header sets with the same sequence of entry sizes collide by design.
The trace observes one HPACK context; it cannot prove what a remote
implementation did internally, only what it sent and what this decoder parsed.

Two synthetic sequences
-----------------------

Both runs end with maximum size ``70``, current occupancy ``36`` bytes, and
exactly one dynamic entry. They differ only in when the table was temporarily
shrunk, yet the last ordinary field is reused in A and misses in B.

+------+--------------------------------------------+--------------------------------------------+
| Step | Sequence A                                 | Sequence B                                 |
+======+============================================+============================================+
| 1    | insert ``a,b,c`` (3 x 36 bytes)            | insert ``a,b,c`` (3 x 36 bytes)            |
+------+--------------------------------------------+--------------------------------------------+
| 2    | set max ``70`` before block 2: evicts      | insert ``d``                               |
|      | ``#1,#2``                                  |                                            |
+------+--------------------------------------------+--------------------------------------------+
| 3    | insert ``d``: evicts ``#3``                | set max ``36`` before block 3: evicts      |
|      |                                            | ``#1,#2,#3``                               |
+------+--------------------------------------------+--------------------------------------------+
| 4    | set max ``100`` before block 3             | insert ``e``: evicts ``#4``                |
+------+--------------------------------------------+--------------------------------------------+
| 5    | ``:method: GET`` from the static table     | set max ``70`` before block 4              |
+------+--------------------------------------------+--------------------------------------------+
| 6    | set max ``70`` before block 4; insert      | ``:method: GET`` from the static table     |
|      | ``d`` -> indexed hit ``#4``                |                                            |
+------+--------------------------------------------+--------------------------------------------+
| 7    |                                            | insert ``d`` -> literal, evicts ``#5``,    |
|      |                                            | inserts ``#6``                             |
+------+--------------------------------------------+--------------------------------------------+
| Final| max 70, 36 bytes, ``[(4, 36)]``            | max 70, 36 bytes, ``[(6, 36)]``            |
+------+--------------------------------------------+--------------------------------------------+

The final size is identical, so a size-only report cannot distinguish the runs.
Sequence A records ``encoder.field`` with ``wire_kind == "indexed"`` and
``entry_id == 4``; sequence B records ``literal_incremental_new_name`` with
``added_entry_id == 6`` and ``evicted == [[5, 36]]``. The ordered eviction
records and ``entries_sha256`` at each block boundary restore the path.
