Advanced usage
===============

Packer
------

autoreset
~~~~~~~~~

When you used ``autoreset=False`` option of :class:`~msgpack.Packer`, 
``pack()`` method doesn't return packed ``bytes``.

You can use :meth:`~msgpack.Packer.bytes` or :meth:`~msgpack.Packer.getbuffer` to
get packed data.

``bytes()`` returns ``bytes`` object.  ``getbuffer()`` returns some bytes-like
object.  It's concrete type is implement detail and it will be changed in future
versions.

You can reduce temporary bytes object by using ``Unpacker.getbuffer()``.

.. code-block:: python

    packer = Packer(use_bin_type=True, autoreset=False)

    packer.pack([1, 2])
    packer.pack([3, 4])

    with open('data.bin', 'wb') as f:
        f.write(packer.getbuffer())

    packer.reset()  # reset internal buffer

Jitter-tolerant streaming
-------------------------

A socket, pipe or other transport feeding an :class:`~msgpack.Unpacker` can
encounter three distinct situations while the unpacker is reading the next
chunk:

* a **short read** -- fewer bytes than requested arrive, but the connection is
  healthy;
* **temporary unavailability** -- no bytes can be returned *right now* (for
  example a non-blocking socket raising :class:`BlockingIOError`), but the
  connection is still alive;
* an **irrecoverable I/O failure** -- the transport is broken.

:class:`~msgpack.JitterStream` wraps such a source behind the plain
``read(n)`` file-like protocol.  Short reads are returned untouched because the
unpacker already re-enters ``read()`` until the current object is complete.
Temporary unavailability is retried with an exponential backoff bounded by
``max_wait``; when that budget is exhausted the stream raises
:class:`~msgpack.StreamNotReady` without discarding the partially read object.
Any other read failure is wrapped in :class:`~msgpack.TransportError` and marks
the stream dead.

This keeps transport failures separate from data-format failures
(:class:`~msgpack.FormatError`): the bytes were delivered, but they do not
encode a valid MessagePack object.

.. code-block:: python

    from msgpack import JitterStream, Unpacker, StreamNotReady, TransportError

    unpacker = Unpacker(JitterStream(raw_socket, max_wait=5.0))
    while True:
        try:
            obj = unpacker.unpack()
        except StreamNotReady:
            # The current object is incomplete but still buffered.  Wait for
            # the socket to become readable, then call unpack() again to
            # resume the exact same object; nothing is lost or duplicated.
            wait_until_readable(raw_socket)
            continue
        except TransportError as exc:
            # The connection is gone.  tell() still points at the boundary of
            # the last fully delivered object, and exc.source_error is the
            # original underlying exception.
            log.error("transport broken at byte %d", unpacker.tell(),
                      exc_info=exc.source_error)
            break
        process(obj)

On a clean end of stream the unpacker ends iteration normally; an end of
stream that occurs in the middle of an object raises
:class:`~msgpack.OutOfData`, which is an incomplete-data condition rather than
a transport error.
