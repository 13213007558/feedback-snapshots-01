.. change::
    :tags: feature, region

    Added support for caching a *confirmed absence*.  A creation function
    may return the new :data:`.api.ABSENT` sentinel to indicate that the
    data source definitively answered that the requested item does not
    exist.  When the new
    :paramref:`.CacheRegion.configure.absence_expiration_time` parameter is
    set (either on :meth:`.CacheRegion.configure` or the
    :class:`.CacheRegion` constructor), the absence is cached for that
    period, independently of the region's ordinary
    ``expiration_time``.  Repeated requests for the key return ``None``
    without invoking the creation function until the absence expires.

    Absences do not use the stale-value fallback that ordinary expired
    values use; an expired absence is simply a cache miss.  Failures in
    the creation function never write anything, so a connection error or
    a cancelled creator cannot overwrite a cached value or turn it into an
    absence.  Cached entries record when their creation started, and
    :meth:`.CacheRegion.set_guarded` (used automatically when a background
    runner resolves to :data:`.api.ABSENT`) refuses to overwrite an entry
    whose creation started later, so an old empty result that finishes
    late cannot clobber newer data.

    :meth:`.CacheRegion.get_or_create_multi` caches only elements that are
    exactly :data:`.api.ABSENT`; :data:`.api.NO_VALUE` remains an
    uncached miss.  Plain :meth:`.CacheRegion.get` continues to report
    both as :data:`.api.NO_VALUE`.
