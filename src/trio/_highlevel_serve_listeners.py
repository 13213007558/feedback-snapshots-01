from __future__ import annotations

import errno
import logging
import os
from collections.abc import Awaitable, Callable
from typing import Any, NoReturn, TypeVar

import trio

# Errors that accept(2) can return, and which indicate that the system is
# overloaded
ACCEPT_CAPACITY_ERRNOS = {
    errno.EMFILE,
    errno.ENFILE,
    errno.ENOMEM,
    errno.ENOBUFS,
}

# How long to sleep when we get one of those errors
SLEEP_TIME = 0.100

# The logger we use to complain when this happens
LOGGER = logging.getLogger("trio.serve_listeners")


StreamT = TypeVar("StreamT", bound=trio.abc.AsyncResource)
ListenerT = TypeVar("ListenerT", bound=trio.abc.Listener[Any])  # type: ignore[explicit-any]
Handler = Callable[[StreamT], Awaitable[object]]
AdmissionCheck = Callable[[StreamT], Awaitable[bool]]


async def _run_handler(stream: StreamT, handler: Handler[StreamT]) -> None:
    try:
        await handler(stream)
    finally:
        await trio.aclose_forcefully(stream)


async def _run_admission_check(
    stream: StreamT,
    admission_check: AdmissionCheck[StreamT],
    handler: Handler[StreamT],
    handler_nursery: trio.Nursery,
) -> None:
    # Ownership of ``stream`` moved from the listener loop to this task when
    # the listener handed it over via ``start_soon``; the listener never
    # touches it again.
    #
    # ``handed_off`` records whether ownership has moved on to the handler
    # task. It is only ever flipped in the same synchronous step as the
    # ``start_soon`` handoff below: ``start_soon`` does not checkpoint, so
    # cancellation cannot be delivered between the admission decision and the
    # transfer, and the ``finally`` cleanup therefore sees exactly one owner
    # for the stream.
    handed_off = False
    try:
        admitted = await admission_check(stream)
        if admitted:
            # From this ``start_soon`` onward the handler task (and its
            # ``_run_handler`` cleanup) owns the stream's lifecycle.
            handler_nursery.start_soon(_run_handler, stream, handler)
            handed_off = True
    finally:
        if not handed_off:
            # Rejected by the check, the check raised, or this task was
            # cancelled while the connection was still waiting for a decision.
            # This is the single close point for a connection that never
            # reached a handler, so the stream is closed exactly once.
            await trio.aclose_forcefully(stream)


async def _serve_one_listener(
    listener: trio.abc.Listener[StreamT],
    serve_nursery: trio.Nursery,
    handler_nursery: trio.Nursery,
    handler: Handler[StreamT],
    admission_check: AdmissionCheck[StreamT] | None,
) -> NoReturn:
    async with listener:
        while True:
            try:
                stream = await listener.accept()
            except OSError as exc:
                if exc.errno in ACCEPT_CAPACITY_ERRNOS:
                    LOGGER.error(
                        "accept returned %s (%s); retrying in %s seconds",
                        errno.errorcode[exc.errno],
                        os.strerror(exc.errno),
                        SLEEP_TIME,
                        exc_info=True,
                    )
                    await trio.sleep(SLEEP_TIME)
                else:
                    raise
            else:
                if admission_check is None:
                    handler_nursery.start_soon(_run_handler, stream, handler)
                else:
                    # The admission task is a child of the nursery owned by
                    # ``serve_listeners`` (not necessarily the nursery that
                    # runs handlers), so shutting the listeners down cancels
                    # in-flight checks and their cleanup closes every stream
                    # that has not yet been handed to a handler.
                    serve_nursery.start_soon(
                        _run_admission_check,
                        stream,
                        admission_check,
                        handler,
                        handler_nursery,
                    )


# This cannot be typed correctly, we need generic typevar bounds / HKT to indicate the
# relationship between StreamT & ListenerT.
# https://github.com/python/typing/issues/1226
# https://github.com/python/typing/issues/548


async def serve_listeners(  # type: ignore[explicit-any]
    handler: Handler[StreamT],
    listeners: list[ListenerT],
    *,
    handler_nursery: trio.Nursery | None = None,
    admission_check: AdmissionCheck[StreamT] | None = None,
    task_status: trio.TaskStatus[list[ListenerT]] = trio.TASK_STATUS_IGNORED,
) -> NoReturn:
    r"""Listen for incoming connections on ``listeners``, and for each one
    start a task running ``handler(stream)``.

    .. warning::

       If ``handler`` raises an exception, then this function doesn't do
       anything special to catch it – so by default the exception will
       propagate out and crash your server. If you don't want this, then catch
       exceptions inside your ``handler``, or use a ``handler_nursery`` object
       that responds to exceptions in some other way.

    Args:

      handler: An async callable, that will be invoked like
          ``handler_nursery.start_soon(handler, stream)`` for each incoming
          connection that passes the admission check.

      listeners: A list of :class:`~trio.abc.Listener` objects.
          :func:`serve_listeners` takes responsibility for closing them.

      handler_nursery: The nursery used to start handlers, or any object with
          a ``start_soon`` method. If ``None`` (the default), then
          :func:`serve_listeners` will create a new nursery internally and use
          that.

      admission_check: An optional async callable used to decide whether a
          newly accepted connection is allowed to reach ``handler``. It is
          invoked as ``await admission_check(stream)`` with the accepted
          stream, and must return a boolean: a trueish result admits the
          connection and hands the stream to ``handler``; a falseish result
          rejects it and the stream is closed immediately. If the check raises,
          or is cancelled while the decision is still pending (for example
          because the listeners are shutting down), the stream is closed as
          well and the exception propagates out of the check task.

          The check runs in its own per-connection task inside the nursery
          owned by :func:`serve_listeners`, so the connection ownership chain
          is explicit: the listener owns the stream until the check task
          takes it over; the check task owns it until it synchronously starts
          the handler task, at which point ownership (and the usual
          ``handler`` cleanup that force-closes the stream) transfers to the
          handler. Connections that have not been handed over when the
          listener shuts down are therefore closed deterministically exactly
          once; connections already handed to a handler keep their original
          lifecycle (in particular, with an externally supplied
          ``handler_nursery`` they are not cancelled by this shutdown).

          When ``None`` (the default), every accepted connection is handed
          straight to ``handler``, preserving the historical behavior.

      task_status: This function can be used with ``nursery.start``, which
          will return ``listeners``.

    Returns:

      This function never returns unless cancelled.

    Resource handling:

      If ``handler`` neglects to close the ``stream``, then it will be closed
      using :func:`trio.aclose_forcefully`. The same forceful close is used
      for connections rejected by ``admission_check`` or abandoned while the
      check is in flight, so each accepted stream is closed by exactly one
      owner.

    Error handling:

      Most errors coming from :meth:`~trio.abc.Listener.accept` are allowed to
      propagate out (crashing the server in the process). However, some errors –
      those which indicate that the server is temporarily overloaded – are
      handled specially. These are :class:`OSError`\s with one of the following
      errnos:

      * ``EMFILE``: process is out of file descriptors
      * ``ENFILE``: system is out of file descriptors
      * ``ENOBUFS``, ``ENOMEM``: the kernel hit some sort of memory limitation
        when trying to create a socket object

      When :func:`serve_listeners` gets one of these errors, then it:

      * Logs the error to the standard library logger ``trio.serve_listeners``
        (level = ERROR, with exception information included). By default this
        causes it to be printed to stderr.
      * Waits 100 ms before calling ``accept`` again, in hopes that the
        system will recover.

    """
    async with trio.open_nursery() as nursery:
        if handler_nursery is None:
            handler_nursery = nursery
        for listener in listeners:
            nursery.start_soon(
                _serve_one_listener,
                listener,
                nursery,
                handler_nursery,
                handler,
                admission_check,
            )
        # The listeners are already queueing connections when we're called,
        # but we wait until the end to call started() just in case we get an
        # error or whatever.
        task_status.started(listeners)

    raise AssertionError(
        "_serve_one_listener should never complete",
    )  # pragma: no cover
