.. change::
    :tags: feature

    Added :meth:`.CacheRegion.get_or_create_multi_with_diagnostics` as well
    as an ``include_diagnostics`` flag on
    :meth:`.CacheRegion.get_or_create_multi`.  Both return a
    :class:`.MultiKeyDiagnostics` object which reports, for every requested
    key position, whether the value came from the backend cache or from a
    creator invocation, and which real read or generation supplied it.
    Duplicate requested keys and requested keys which mangle to the same
    physical cache key retain separate result and provenance positions
    while sharing one source identifier.  ``get_or_create_multi`` continues
    to return a plain list by default.

.. change::
    :tags: bug

    Fixed a hang in :meth:`.CacheRegion.get_or_create_multi` where requested
    keys that mangle to the same physical cache key caused the same mutex to
    be acquired twice on the batch thread.  Physical keys are now
    deduplicated before the backend read and lock acquisition, so one read
    and at most one generation is performed for each physical key.

.. change::
    :tags: feature

    Failed batch creation is reported by
    :meth:`.CacheRegion.get_or_create_multi_with_diagnostics` instead of
    raising.  Positions without a usable cached value contain
    :data:`.api.NO_VALUE` and are listed in
    :attr:`.MultiKeyDiagnostics.failed_keys`; the creator exception is
    available as :attr:`.MultiKeyDiagnostics.creator_error`.  The plain
    :meth:`.CacheRegion.get_or_create_multi` method continues to raise the
    creator exception, as before.  A creator which returns fewer values
    than the requested keys now raises :class:`.MultiKeyCreationError`
    rather than silently caching a partial result.
