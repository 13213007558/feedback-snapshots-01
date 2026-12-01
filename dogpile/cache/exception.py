"""Exception classes for dogpile.cache."""


class DogpileCacheException(Exception):
    """Base Exception for dogpile.cache exceptions to inherit from."""


class RegionAlreadyConfigured(DogpileCacheException):
    """CacheRegion instance is already configured."""


class RegionNotConfigured(DogpileCacheException):
    """CacheRegion instance has not been configured."""


class ValidationError(DogpileCacheException):
    """Error validating a value or option."""


class PluginNotFound(DogpileCacheException):
    """The specified plugin could not be found.

    .. versionadded:: 0.6.4

    """


class BackendCapabilityMissing(DogpileCacheException):
    """The configured backend chain does not expose a required capability.

    This is raised by optional region operations that rely on a backend
    method beyond the standard :class:`.CacheBackend` surface, such as a
    whole-cache ``clear()``, when the outermost proxy in the configured
    wrap chain does not forward that method.

    A backend switch whose capability preflight finds a missing capability
    does not raise; it returns a
    :class:`dogpile.cache.region.BackendSwitchReport` with ``status`` set
    to ``"rejected"`` and leaves the previously serving backend in place.

    .. versionadded:: 1.5.1

    """
