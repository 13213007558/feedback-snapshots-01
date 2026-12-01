"""Purpose-scoped, provider-versioned Mako fragment cache support.

This package is the business-support layer for the email service scenario.
It builds on Mako's standard fragment caching extension points:

* templates keep using the default ``cached="True"`` / ``cache_key``
  declarative usage;
* :class:`~email_fragment.backend.RecordingMemoryCacheImpl` is a normal
  :class:`mako.cache.CacheImpl` plugin (registered as
  ``"email-fragment-recording"``) backed by a shared, invalidation-recording
  in-memory store;
* the ``cache_key="${email_fragment_key(context, '<fragment>')}"`` helper
  scopes every key to the business *purpose* (site) and versions it by the
  template that actually provides the fragment content (the template that
  owns the cached ``<%def>`` -- which is the shared parent for inherited
  fragments).

The default Mako cache behaviour (default ``beaker`` impl, default
``render_<def>`` keys, ``Template.cache.invalidate_def`` ...) is untouched.
"""

from email_fragment.backend import (
    CacheEntry,
    RecordingMemoryCacheImpl,
    RecordingMemoryStore,
)
from email_fragment.keys import (
    PURPOSE_INTERNAL,
    PURPOSE_PUBLIC,
    PURPOSES,
    FragmentCatalog,
    ProviderVersionIndex,
    build_key,
    capture_location,
    fragment_key,
    parse_key,
    location_here,
)
from email_fragment.service import EmailFragmentService, LateProducerTicket
from email_fragment.rules import apply_child_cache_rule_update

from mako.cache import register_plugin as _mako_register_plugin  # noqa: E402

_mako_register_plugin(
    "email-fragment-recording",
    "email_fragment.backend",
    "RecordingMemoryCacheImpl",
)

__all__ = [
    "PURPOSE_PUBLIC",
    "PURPOSE_INTERNAL",
    "PURPOSES",
    "build_key",
    "parse_key",
    "fragment_key",
    "ProviderVersionIndex",
    "FragmentCatalog",
    "capture_location",
    "location_here",
    "RecordingMemoryStore",
    "RecordingMemoryCacheImpl",
    "CacheEntry",
    "EmailFragmentService",
    "LateProducerTicket",
    "apply_child_cache_rule_update",
]
