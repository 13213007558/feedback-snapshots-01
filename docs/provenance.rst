.. _advanced.provenance:

Entry Provenance
================

Applications that ingest feeds incrementally often need to know more than
what a feed contains: they also need to know where each entry came from, and
whether a repaired or truncated document still produced trustworthy data.

:program:`feedparser` tries the strict SAX parser first and falls back to the
tolerant (loose) parser when the document is not well-formed.  The tolerant
parser keeps as much data as it can, so it can produce entries that the strict
parser never finished, and it can lose entries that the strict parser had
already started.  That behavior is unchanged; ``include_provenance=True`` adds
an optional report so callers can audit it.

Enabling the report
-------------------

..  code-block:: pycon

    >>> import feedparser
    >>> d = feedparser.parse(bytes_or_text, include_provenance=True)
    >>> d.provenance['final_parser']
    'loose'
    >>> d.provenance['entries'][0]['trust']
    'recovered'

The report is independent of the other values in the result.  ``feed``,
``entries``, ``bozo``, and ``version`` are exactly the same with or without
the report.  Code that does not opt in is unaffected.

Separating normal, recovered, and lost entries
----------------------------------------------

``provenance.entries`` has one record per exposed entry:

* ``trust == "normal"``: the strict (or JSON) parser produced the entry.
* ``trust == "recovered"``: the tolerant parser produced it.
* ``strict_index`` and ``match``: the corresponding strict entry, when the
  strict parser saw it, and how the match was made.
* ``position``: the strict parser's line and column range for the entry.
* ``position_scope``: ``"unavailable"`` when only the tolerant parser saw the
  entry, because it does not report element offsets.

``provenance.lost_entries`` lists entries that the strict parser had started
but that are missing from the final output.  Each item keeps the identity the
strict parser had parsed, a ``confidence`` for that identity, the strict
``position`` when it is available, and a ``reason``.

``provenance.shared_ids`` lists public ids that are used by more than one
exposed entry.  Reused vendor aliases stay visible instead of being collapsed.

Binding entries to a specific source and decoding
-------------------------------------------------

``provenance.source.sha256`` identifies the exact content handed to the
parser.  For binary input it is the digest of the source bytes; for text input
it is the digest of the UTF-8 encoding of the text.

``provenance.encoding`` records how the character encoding was chosen:

* ``rfc3023_declared`` is the encoding selected from the response headers and
  the XML declaration before decoding.
* ``encoding_used`` is the encoding that actually decoded the document.
* ``root_encoding_changed`` is ``True`` when those differ.

When the root encoding decision changes between runs, compare
``source.sha256`` and ``encoding.encoding_used`` to identify which bytes and
which decoding path produced a given entry.  ``provenance.parsers`` shows which
parser stages ran and whether the strict stage failed, with a serializable
summary of its error.

What the report cannot prove
----------------------------

The tolerant parser does not report byte or character offsets.  If an entry
was only visible to that parser, the report returns ``position: None`` and
``position_scope: "unavailable"`` rather than guessing.  In that case, use
``source.sha256`` together with the entry's ``id``, ``title``, and ``link`` to
locate the entry in the exact source that was parsed.

Strict-parser positions refer to the normalized text fed to SAX: the XML
declaration may have been rewritten and the DOCTYPE may have been replaced.
Columns are zero-based.

.. seealso::

    * :ref:`reference.provenance`
    * :ref:`advanced.bozo`
    * :ref:`advanced.encoding`
