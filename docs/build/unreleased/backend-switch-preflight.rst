.. change::
    :tags: feature, region

    Added :meth:`.CacheRegion.switch_backend`, a staged, generation-fenced
    backend replacement path with an optional capability preflight.  The
    candidate backend and its full proxy chain are assembled and checked
    before the live region configuration is published, so the previous
    backend keeps serving application requests during preparation.
    Rejected, installation-failed and superseded attempts are recorded in
    :class:`.BackendSwitchReport` and exposed through
    :attr:`.CacheRegion.backend_switch_status`, making the backend that is
    actually serving identifiable after every outcome.  Capability checks
    inspect the outermost assembled proxy chain (the exact object readers
    dispatch to), so an extra backend capability such as whole-cache
    ``clear`` that a proxy does not forward is detected.  Added
    :meth:`.CacheRegion.clear` and the ``probe_capabilities`` /
    ``probe_chain_capabilities`` helpers in :mod:`dogpile.cache.proxy`.
    The ordinary :meth:`.CacheRegion.configure` initialization path remains
    unchanged.
