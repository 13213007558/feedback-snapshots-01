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


class UnpackStreamError(UnpackException):
    """Base class for errors reported by a jitter-tolerant stream.

    It separates transport failures (the bytes themselves could not be
    delivered) from :class:`FormatError` (bytes were delivered, but they do
    not encode a valid MessagePack object).
    """


class StreamNotReady(UnpackStreamError):
    """The stream is temporarily unable to return data.

    Raised by a jitter-tolerant file-like object when its underlying source
    would block for now.  The partially read object stays buffered and can be
    resumed by calling the unpacker again once data may be available.
    """


class TransportError(UnpackStreamError):
    """The underlying transport failed irrecoverably.

    The original exception is attached as ``__cause__`` (and stored on the
    ``source_error`` attribute).  Bytes already delivered remain buffered, so
    ``tell()`` still reports how many bytes were fully consumed.
    """

    def __init__(self, message, source_error=None):
        super().__init__(message)
        self.source_error = source_error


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


# Deprecated.  Use Exception instead to catch all exception during packing.
PackException = Exception
PackValueError = ValueError
PackOverflowError = OverflowError
