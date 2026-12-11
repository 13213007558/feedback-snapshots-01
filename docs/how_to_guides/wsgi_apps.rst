.. _wsgi_apps:

Serve WSGI applications
=======================

Hypercorn directly serves WSGI applications:

.. code-block:: shell

    $ hypercorn module:wsgi_app

WSGI Middleware
---------------

If a WSGI application is being combined with ASGI middleware it is
best to use either ``AsyncioWSGIMiddleware`` or ``TrioWSGIMiddleware``
middleware. To do so simply wrap the WSGI app with the appropriate
middleware for the hypercorn worker,

.. code-block:: python

    from hypercorn.middleware import AsyncioWSGIMiddleware, TrioWSGIMiddleware

    asyncio_app = AsyncioWSGIMiddleware(wsgi_app)
    trio_app = TrioWSGIMiddleware(wsgi_app)

which can then be passed to other middleware served by hypercorn,

Limiting the request body size
------------------------------

As the request body is stored in memory before being processed it is
important to limit the max size. This is configured by the
``wsgi_max_body_size`` configuration attribute.

When using middleware the ``AsyncioWSGIMiddleware`` and
``TrioWSGIMiddleware`` have a default max size that can be configured,

.. code-block:: python

    app = AsyncioWSGIMiddleware(wsgi_app, max_body_size=20)  # Bytes


Response delivery and cancellation
----------------------------------

WSGI applications run on a worker thread, but their response is written
on the server's event loop. The two sides are joined by a small bounded
queue, so a client that stops reading parks one worker and a fixed
amount of buffered response instead of accumulating callbacks. When the
client disconnects the worker is told to stop, the WSGI iterable is
closed, and the request leaves no background task behind.

Each body chunk carries the byte offset at which it was produced. The
wrapper only forwards bytes beyond the prefix the transport has already
accepted, so a resumed or retried delivery never repeats bytes the
client has seen. The delivery state of the most recent request is
exposed as ``WSGIWrapper.last_state`` (with ``received``, ``delivered``
and a monotonic ``last_transfer`` sequence) to make gaps or repeats
visible to in-process probes.
