class UnpackException(Exception):
    """Base class for some exceptions raised while unpacking.

    NOTE: unpack may raise exception other than subclass of
    UnpackException.  If you want to catch all error, catch
    Exception instead.
    """


class BufferFull(UnpackException):
    pass


class OutOfData(UnpackException):
    pass


class FormatError(ValueError, UnpackException):
    """Invalid msgpack format"""


class StackError(ValueError, UnpackException):
    """Too nested"""


# Deprecated.  Use ValueError instead
UnpackValueError = ValueError


class ExtraData(UnpackValueError):
    """ExtraData is raised when there is trailing data.

    This exception is raised while only one-shot (not streaming)
    unpack.
    """

    def __init__(self, unpacked, extra):
        self.unpacked = unpacked
        self.extra = extra

    def __str__(self):
        return "unpack(b) received extra data."


class MapKeyError(UnpackValueError, UnpackException):
    """A map key was rejected by an optional map key policy.

    ``key`` is the raw key that was rejected, ``canonical`` is the canonical
    field name it resolved to, ``previous`` is the earlier raw key that
    already occupied that canonical field in the same map, and ``position``
    is the absolute byte offset at which the rejected key starts.
    """

    def __init__(self, message, *, key=None, canonical=None, previous=None, position=None):
        super().__init__(message)
        self.key = key
        self.canonical = canonical
        self.previous = previous
        self.position = position



# Deprecated.  Use Exception instead to catch all exception during packing.
PackException = Exception
PackValueError = ValueError
PackOverflowError = OverflowError
