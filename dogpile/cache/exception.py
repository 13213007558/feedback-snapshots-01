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


class MultiKeyCreationError(DogpileCacheException):
    """Raised when a batch creator returns fewer values than the keys it
    was asked to generate.

    This indicates a broken creator contract rather than a transient
    failure; no partial result is written to the backend.

    .. versionadded:: 1.6.0

    """
