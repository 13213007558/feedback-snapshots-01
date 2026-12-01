.. _reference.provenance:

``provenance``
==============

An optional report describing where the parsed entries came from.

The report is only present when :func:`feedparser.parse` is called with
``include_provenance=True``.  Enabling it never changes ``feed``, ``entries``,
``bozo``, or any other value in the parse result.


``provenance.source``
---------------------

A dictionary that identifies the exact content that was parsed:

``provenance.source.sha256``
    The SHA-256 digest of the source.  Binary input is hashed directly.
    Text input is hashed as UTF-8, matching what feedparser would encode.

``provenance.source.length``
    The number of bytes (binary input) or characters (text input).

``provenance.source.unit``
    Either ``"bytes"`` or ``"characters"``.

``provenance.source.byte_length``
    The size of the source in bytes.

``provenance.source.href`` and ``provenance.source.status``
    The final URL and HTTP status code, when the feed was fetched over HTTP.


``provenance.encoding``
-----------------------

A dictionary describing the character-encoding decision:

``content_type``, ``http_charset``, ``xml_declared``, ``bom_detected``
    The four inputs that feedparser considered.

``rfc3023_declared``
    The encoding that :rfc:`3023` selected before feedparser tried to decode.

``encoding_used``
    The encoding that successfully decoded the document.

``tried_encodings``
    Every encoding that was attempted, in order.  The list ends with the
    encoding that succeeded.

``override`` and ``unknown``
    Whether feedparser had to override the declared encoding
    (:class:`feedparser.CharacterEncodingOverride`) or could not decode the
    document at all (:class:`feedparser.CharacterEncodingUnknown`).

``root_encoding_changed``
    ``True`` when the encoding actually used differs from the declared one.
    This lets callers verify which bytes and which decoding path produced the
    entries.

``bozo_exception``
    A serializable summary of ``bozo_exception``: its type, module, message,
    and line/column when the exception reports them.


``provenance.parsers``
----------------------

An ordered list of the parser stages that ran.  Each item contains ``stage``
(``"strict"``, ``"loose"``, or ``"json"``), ``status`` (``"completed"`` or
``"failed"``), the number of ``entries`` that stage produced, and an ``error``
summary for a failed stage.

``provenance.final_parser``
    The stage whose output is exposed as ``entries``.

``provenance.trusted_stage``
    Alias of ``final_parser``, retained for clarity.


``provenance.entries``
----------------------

One record per entry in ``entries``, in the same order.  Each record keeps
the public identity of the entry and adds:

``index``
    The index in ``entries``.

``id``, ``title``, ``link``
    The public entry identity, copied from the entry.

``stage``
    The parser stage that produced the entry that is exposed.

``trust``
    ``"normal"`` when the strict (or JSON) parser produced the exposed entry.
    ``"recovered"`` when the tolerant parser produced it.

``strict_index`` and ``match``
    The index of the corresponding strict-parser entry, and how it was matched
    (``"id_title"``, ``"id_link"``, ``"id"``, ``"title_link"``, ``"title"``, or
    ``"same_parser_output"``).  Both are ``None`` when the entry was only
    visible to the tolerant parser.

``position`` and ``position_scope``
    Line and column range for the entry start and end tags when the strict
    parser saw the entry.  Columns are zero-based, and positions refer to the
    normalized text fed to the SAX parser, so a rewritten XML declaration or a
    replaced DOCTYPE can shift positions on the affected line.
    ``position_scope`` is ``"unavailable"`` when the tolerant parser produced
    the only evidence, because it does not report element offsets.

``source_sha256``
    The digest of the source, repeated so each record is self-contained.


``provenance.lost_entries``
---------------------------

Entries that the strict parser had already started but that do not appear in
the final output.  Each item contains the public identity the strict parser
saw, a ``confidence`` (``"high"`` when an id is present, ``"medium"`` for a
title or title/link pair, ``"low"`` when no identity was parsed), the
``position`` when available, and a human-readable ``reason``.

Empty when the strict parser completed or when every strict entry survived.


``provenance.shared_ids``
-------------------------

Public ids that appear in more than one final entry, with the ``indexes`` that
share the id.  Vendors sometimes reuse an alias across entries; this list makes
the reuse visible instead of silently merging them.


``provenance.evidence_scope``
-----------------------------

A summary of what the report can prove:

``source_sha256``
    The digest of the exact source.

``strict_partial_entries``
    The number of entries the strict parser produced before it failed.

``document_positions``
    A sentence describing which entries have positions and which do not.

``notes``
    Additional caveats, including the normalized-text scope of positions and
    the fact that tolerant-only entries are identified by their public
    identity within the hashed source rather than by byte offsets.

.. note::

    The tolerant parser does not expose byte or character offsets.  If the
    report cannot establish where a recovered entry began in the source, it
    says so explicitly instead of guessing.  Use ``source.sha256`` together
    with the entry's ``id``, ``title``, and ``link`` to locate it in the exact
    source that was parsed.
