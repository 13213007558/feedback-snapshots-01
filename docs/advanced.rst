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

Handing buffers to other threads
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``getbuffer()`` publishes a frame that another thread may still be reading.
The bytes behind an exported view never change: later ``pack()``, ``pack_*()``,
``reset()``, or a failed ``pack()`` may continue using the packer, but they
must not overwrite or free an exported view.  The packer grows or replaces its
internal storage instead, so a consumer can finish decoding the whole frame.

In the pure Python implementation an outstanding ``BytesIO`` export keeps
locking the old builder; ``pack()`` transparently switches to a new builder,
so it stays usable.  Reading the packer's own view while a ``pack()`` call is
in progress still raises ``BufferError``.

A failed ``pack()`` is its own final state: only the bytes written for the
failed object are discarded.  Data packed before the failure is untouched, no
partial object is ever mixed into the next frame, and the failure itself has
no result to decode.

.. code-block:: python

    packer = Packer(autoreset=False)
    packer.pack({"id": 1})
    view = packer.getbuffer()  # handing this to a consumer thread

    try:
        packer.pack({"id": 2, "bad": object()})
    except TypeError:
        pass  # only the failed frame is dropped

    packer.pack({"id": 3})
    # ``view`` still shows exactly {"id": 1} and the packer still holds
    # both the first packet and {"id": 3}.

