"""Jitter-tolerant file-like wrapper for streaming :class:`Unpacker` input.

A raw socket, pipe or other transport may behave in three distinguishable
ways when the unpacker asks for the next chunk:

* it returns some bytes, possibly fewer than requested (a *short read*);
* it cannot return bytes *yet*, but the connection is still alive
  (a *temporary unavailability*, e.g. :class:`BlockingIOError` with
  ``EAGAIN``/``EWOULDBLOCK``);
* it fails irrecoverably (the connection is broken).

:class:`JitterStream` presents the plain ``read(n)`` file-like contract on
top of such a source:

* short reads (including an empty result while more bytes are expected) are
  returned as-is, because :class:`~msgpack.Unpacker` already calls ``read()``
  again until the current object is complete;
* temporary unavailability is retried with an exponential backoff, bounded by
  ``max_wait``; when the budget runs out :class:`StreamNotReady` is raised
  without losing any buffered bytes, so the same object can be resumed by
  calling the unpacker again;
* any other exception, or a non-bytes result, is wrapped in
  :class:`TransportError` and marks the stream dead.

This keeps a one-to-one correspondence between :class:`JitterStream` read
calls and underlying transport read attempts (apart from the explicit
temporary-unavailability retries), which makes short-read and I/O-failure
handling observable and testable.
"""

import time

from .exceptions import StreamNotReady, TransportError

#: Exceptions meaning "no data right now, try again later" by default.
DEFAULT_TEMPORARY_ERRORS = (BlockingIOError, TimeoutError, InterruptedError)


class JitterStream:
    """Adapt a jittery source to the ``read(n)`` file-like protocol.

    :param source:
        Object exposing ``read(n)``.  It may return fewer than ``n`` bytes
        (a short read), return ``None`` to mean "no data yet", raise a
        temporary-not-ready exception, or raise any other exception to signal
        an irrecoverable transport failure.

    :param max_wait:
        Total time in seconds spent retrying temporary unavailability within
        one :meth:`read` call before giving up with
        :class:`~msgpack.exceptions.StreamNotReady`.  ``0`` means do not wait:
        the first temporary error is re-raised immediately.

    :param initial_delay:
        First backoff delay in seconds.  The delay doubles after every
        temporary stall, capped at ``max_delay``.

    :param max_delay:
        Upper bound of the backoff delay in seconds.

    :param temporary_errors:
        Exception tuple treated as "temporarily unavailable".  Every other
        exception from the source is considered an irrecoverable failure.

    :param on_unavailable:
        Optional callable invoked as ``on_unavailable(exc, attempt)`` whenever
        the source reports temporary unavailability.  Useful for tests and
        metrics; it must not suppress the exception.
    """

    def __init__(
        self,
        source,
        *,
        max_wait=5.0,
        initial_delay=0.005,
        max_delay=0.25,
        temporary_errors=DEFAULT_TEMPORARY_ERRORS,
        on_unavailable=None,
    ):
        if not callable(getattr(source, "read", None)):
            raise TypeError("`source.read` must be callable")
        if max_wait < 0:
            raise ValueError("max_wait must be non-negative")
        if initial_delay < 0 or max_delay < 0:
            raise ValueError("delays must be non-negative")
        if on_unavailable is not None and not callable(on_unavailable):
            raise TypeError("`on_unavailable` must be callable")
        self._source = source
        self._read = source.read
        self._max_wait = max_wait
        self._initial_delay = initial_delay
        self._max_delay = max_delay
        self._temporary_errors = temporary_errors
        self._on_unavailable = on_unavailable
        self.closed = False

    @property
    def source(self):
        """The wrapped transport object."""
        return self._source

    def _sleep(self, seconds):
        # Indirection so tests can avoid actually sleeping.
        time.sleep(seconds)

    def _stalled(self, attempt, deadline, exc):
        """Back off after a temporary stall, or give up at the deadline."""
        now = time.monotonic()
        if now >= deadline:
            raise StreamNotReady(
                "source temporarily unavailable after %d attempt(s)" % attempt
            ) from exc
        # Cap the shift so a long retry sequence cannot overflow to inf/NaN.
        delay = min(
            self._initial_delay * (1 << min(attempt - 1, 30)), self._max_delay
        )
        wait = min(delay, deadline - now)
        if wait > 0:
            self._sleep(wait)

    def read(self, size=-1):
        """Read one chunk from the source, classifying transport failures.

        Returns whatever the source returned (possibly fewer than ``size``
        bytes, or an empty ``bytes`` object signalling genuine end of stream).
        Raises :class:`~msgpack.exceptions.StreamNotReady` when the source
        stays unavailable for longer than ``max_wait`` and
        :class:`~msgpack.exceptions.TransportError` for irrecoverable
        failures.
        """
        if self.closed:
            raise ValueError("read from closed JitterStream")

        deadline = time.monotonic() + self._max_wait
        attempt = 0

        while True:
            try:
                chunk = self._read(size)
            except self._temporary_errors as exc:
                attempt += 1
                if self._on_unavailable is not None:
                    self._on_unavailable(exc, attempt)
                self._stalled(attempt, deadline, exc)
                continue
            except Exception as exc:
                self.closed = True
                raise TransportError(
                    "underlying transport failed: %s" % exc, source_error=exc
                ) from exc

            if chunk is None:
                # Some non-blocking wrappers return None instead of raising.
                attempt += 1
                if self._on_unavailable is not None:
                    self._on_unavailable(None, attempt)
                self._stalled(attempt, deadline, None)
                continue

            if not isinstance(chunk, (bytes, bytearray)):
                self.closed = True
                exc = TypeError(
                    "source.read() must return bytes, got %s"
                    % type(chunk).__name__
                )
                raise TransportError(
                    "underlying transport returned an invalid chunk",
                    source_error=exc,
                ) from exc

            # Short reads and clean EOF are returned untouched; the unpacker
            # re-enters read() whenever it still needs more bytes.
            return bytes(chunk)

    def close(self):
        """Mark the wrapper closed and close the source when it supports it."""
        self.closed = True
        close = getattr(self._source, "close", None)
        if callable(close):
            close()
