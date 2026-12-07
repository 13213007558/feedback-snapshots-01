Queue Support
=============

The queue support module makes it possible to add log records to a queue
system.  This is useful for distributed setups where you want multiple
processes to log to the same backend.

.. module:: logbook.queues

ZeroMQ
------

:class:`ZeroMQHandler` and :class:`ZeroMQSubscriber` must use the same
``multi``:

===================  =========================  =========================
``multi``            :class:`ZeroMQHandler`     :class:`ZeroMQSubscriber`
===================  =========================  =========================
``False`` (default)  binds a `PUB`_ socket      connects a `SUB`_ socket
``True``             connects a `PUSH`_ socket  binds a `PULL`_ socket
===================  =========================  =========================

.. _PUB: https://zeromq.org/socket-api/#pub-socket
.. _SUB: https://zeromq.org/socket-api/#sub-socket
.. _PUSH: https://zeromq.org/socket-api/#push-socket
.. _PULL: https://zeromq.org/socket-api/#pull-socket

.. autoclass:: ZeroMQHandler
   :members:

.. autoclass:: ZeroMQSubscriber
   :members:
   :inherited-members:

Redis
-----

.. autoclass:: RedisHandler
   :members:

AMQP Message Queues
-------------------

.. autoclass:: MessageQueueHandler
    :members:

.. autoclass:: MessageQueueSubscriber
    :members:

MultiProcessing
---------------

.. autoclass:: MultiProcessingHandler
   :members:

.. autoclass:: MultiProcessingSubscriber
   :members:
   :inherited-members:

Execnet
-------

.. autoclass:: ExecnetChannelHandler
   :members:

.. autoclass:: ExecnetChannelSubscriber
   :members:
   :inherited-members:

Subscription Permissions
------------------------

A subscriber can be given a :class:`SubscriptionSettings` that declares
which channels may reach which handlers.  Without settings, subscribers
keep dispatching to the handlers on the Logbook stack.  With settings,
only declared handlers receive records, and ``retain=True`` keeps the
original record for an internal handler while other handlers receive a
copy without a frame or traceback.

The permission is checked when a record is taken off the queue, so a
queued record that was allowed when it entered the queue is dropped if its
channel or handler is revoked before it is dequeued.  Revoking a handler
removes its rule; send a fresh :meth:`SubscriptionSettings.allow` to add
it back.

.. code-block:: python

    from logbook.queues import SubscriptionSettings

    settings = SubscriptionSettings()
    settings.allow(archive, "*", retain=True)
    settings.allow(partner, "delivery")

    subscriber = MultiProcessingSubscriber(queue, policy=settings)
    subscriber.dispatch_once()

:attr:`SubscriberBase.last_result` reports which handlers received the
record, which retained it, and which were denied.

.. autoclass:: SubscriptionSettings
   :members:

``SubscriptionPolicy`` is an alias for ``SubscriptionSettings``.

.. autoclass:: DispatchResult
   :members:

.. autoclass:: MemoryHandler
   :members:

.. autoclass:: MemorySubscriber
   :members:

Other
-----

.. autoclass:: ThreadedWrapperHandler
   :members:

.. autoclass:: SubscriberGroup
   :members:

Base Interface
--------------

.. autoclass:: SubscriberBase
   :members:

.. autoclass:: ThreadController
   :members:

.. autoclass:: TWHThreadController
   :members:
