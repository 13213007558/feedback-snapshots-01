Added
-----

*   Add ``feedparser.cache_handoff``, an explicit cache handoff contract for
    incremental collection. The ``IncrementalCollector`` returns
    ``fresh``, ``reused``, ``refetch_required`` and ``failed`` outcomes with
    monotonic content generations, machine-readable reasons and a typed
    ``NextStep``. A ``304`` whose retained parse snapshot was reclaimed is
    handed to the caller as a supplementary unconditional read, and the empty
    ``304`` payload is never committed to the collection repository.
*   Forward saved validators through the requests-based HTTP path:
    ``feedparser.parse`` accepts ``etag``, ``modified`` and
    ``request_headers``; ``feedparser.http.conditional_headers`` builds the
    ``If-None-Match`` and ``If-Modified-Since`` headers and
    ``feedparser.http.get`` merges caller headers. Redirect chains are exposed
    as ``result["redirect_history"]`` so the handoff layer can re-anchor a
    marker to the migrated URL.
