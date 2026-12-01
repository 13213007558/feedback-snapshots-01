Added
-----

*   Add an optional ``provenance`` report to :func:`feedparser.parse`
    (enabled with ``include_provenance=True``). It records the source digest,
    the character-encoding decision, the parser stage that produced the final
    entries, entry-level match information, and entries that a discarded
    parser stage had already started.
