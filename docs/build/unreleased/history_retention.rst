.. change::
    :tags: feature, cache

    Added an optional history retention window to the cache region via the new
    :class:`.HistoryCacheRegion` (constructed with :func:`.make_history_region`).
    When ``history_retention_window`` is configured, a value displaced by a
    refresh is retained for the window under a monotonically increasing
    generation number so it can still be inspected by on-call engineers through
    :meth:`.HistoryCacheRegion.get_history`, while business reads and the
    existing invalidation rules continue to operate only on the current
    generation.  Reclamation is generation scoped through
    :meth:`.HistoryCacheRegion.plan_cleanup` and :class:`.CleanupPlan`: a plan
    captured before another worker refreshes a key still reclaims only its own
    generations and never removes the freshly written one.  A failed
    :meth:`.HistoryCacheRegion.refresh` raises :class:`.HistoryRefreshError`
    reporting the generation that last succeeded and the history still in the
    window.  Retention timing is driven by a pluggable :class:`.Clock`, with
    :class:`.ManualClock` available for deterministic tests.  Regions without a
    retention window keep the previous read and invalidation behavior unchanged.
