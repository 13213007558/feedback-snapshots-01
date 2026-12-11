'''
Provides core messaging decorators and dependency providers.
'''
from __future__ import absolute_import

import warnings
from functools import partial
from logging import getLogger

import six
from amqp.exceptions import ConnectionError
from eventlet.event import Event
from eventlet.timeout import Timeout as EventletTimeout
from kombu import Connection
from kombu.common import maybe_declare
from kombu.mixins import ConsumerMixin

from nameko.amqp.publish import Publisher as PublisherCore
from nameko.amqp.publish import get_connection
from nameko.constants import (
    AMQP_SSL_CONFIG_KEY, AMQP_URI_CONFIG_KEY, DEFAULT_HEARTBEAT,
    DEFAULT_TRANSPORT_OPTIONS, HEADER_PREFIX, HEARTBEAT_CONFIG_KEY,
    LOGIN_METHOD_CONFIG_KEY, TRANSPORT_OPTIONS_CONFIG_KEY
)
from nameko.exceptions import ContainerBeingKilled
from nameko.extensions import (
    DependencyProvider, Entrypoint, ProviderCollector, SharedExtension
)
from nameko.utils import sanitize_url


_log = getLogger(__name__)


class HeaderEncoder(object):

    header_prefix = HEADER_PREFIX

    def _get_header_name(self, key):
        return "{}.{}".format(self.header_prefix, key)

    def get_message_headers(self, worker_ctx):
        data = worker_ctx.context_data

        if None in data.values():
            warnings.warn(
                'Attempted to publish unserialisable header value. '
                'Headers with a value of `None` will be dropped from '
                'the payload.', UserWarning)

        headers = {self._get_header_name(key): value
                   for key, value in data.items()
                   if value is not None}
        return headers


class HeaderDecoder(object):

    header_prefix = HEADER_PREFIX

    def _strip_header_name(self, key):
        full_prefix = "{}.".format(self.header_prefix)
        if key.startswith(full_prefix):
            return key[len(full_prefix):]
        return key

    def unpack_message_headers(self, message):
        stripped = {
            self._strip_header_name(k): v
            for k, v in six.iteritems(message.headers)
        }
        return stripped


class Publisher(DependencyProvider, HeaderEncoder):

    publisher_cls = PublisherCore

    def __init__(self, exchange=None, queue=None, declare=None, **options):
        """ Provides an AMQP message publisher method via dependency injection.

        In AMQP, messages are published to *exchanges* and routed to bound
        *queues*. This dependency accepts the `exchange` to publish to and
        will ensure that it is declared before publishing.

        Optionally, you may use the `declare` keyword argument to pass a list
        of other :class:`kombu.Exchange` or :class:`kombu.Queue` objects to
        declare before publishing.

        :Parameters:
            exchange : :class:`kombu.Exchange`
                Destination exchange
            queue : :class:`kombu.Queue`
                **Deprecated**: Bound queue. The event will be published to
                this queue's exchange.
            declare : list
                List of :class:`kombu.Exchange` or :class:`kombu.Queue` objects
                to declare before publishing.

        If `exchange` is not provided, the message will be published to the
        default exchange.

        Example::

            class Foobar(object):

                publish = Publisher(exchange=...)

                def spam(self, data):
                    self.publish('spam:' + data)
        """
        self.exchange = exchange
        self.options = options

        self.declare = declare[:] if declare is not None else []

        if self.exchange:
            self.declare.append(self.exchange)

        if queue is not None:
            warnings.warn(
                "The signature of `Publisher` has changed. The `queue` kwarg "
                "is now deprecated. You can use the `declare` kwarg "
                "to provide a list of Kombu queues to be declared. "
                "See CHANGES, version 2.7.0 for more details. This warning "
                "will be removed in version 2.9.0.",
                DeprecationWarning
            )
            if exchange is None:
                self.exchange = queue.exchange
            self.declare.append(queue)

        # backwards compat
        compat_attrs = ('retry', 'retry_policy', 'use_confirms')

        for compat_attr in compat_attrs:
            if hasattr(self, compat_attr):
                warnings.warn(
                    "'{}' should be specified at instantiation time rather "
                    "than as a class attribute. See CHANGES, version 2.7.0 "
                    "for more details. This warning will be removed in "
                    "version 2.9.0.".format(compat_attr), DeprecationWarning
                )
                self.options[compat_attr] = getattr(self, compat_attr)

    @property
    def amqp_uri(self):
        return self.container.config[AMQP_URI_CONFIG_KEY]

    @property
    def serializer(self):
        """ Default serializer to use when publishing messages.

        Must be registered as a
        `kombu serializer <http://bit.do/kombu_serialization>`_.
        """
        return self.container.serializer

    def setup(self):

        ssl = self.container.config.get(AMQP_SSL_CONFIG_KEY)
        login_method = self.container.config.get(LOGIN_METHOD_CONFIG_KEY)
        with get_connection(self.amqp_uri, ssl) as conn:
            for entity in self.declare:
                maybe_declare(entity, conn.channel())

        serializer = self.options.pop('serializer', self.serializer)

        self.publisher = self.publisher_cls(
            self.amqp_uri,
            serializer=serializer,
            exchange=self.exchange,
            declare=self.declare,
            ssl=ssl,
            login_method=login_method,
            **self.options
        )

    def get_dependency(self, worker_ctx):
        extra_headers = self.get_message_headers(worker_ctx)

        def publish(msg, **kwargs):
            self.publisher.publish(
                msg, extra_headers=extra_headers, **kwargs
            )

        return publish


class QueueConsumer(SharedExtension, ProviderCollector, ConsumerMixin):

    def __init__(self):

        self._consumers = {}
        self._pending_remove_providers = {}
        self._pending_add_providers = {}

        # Messages that have been delivered to a provider and whose handler
        # has not yet acked or requeued them. The consume loop keeps the
        # shared connection and channel open until these settle, so that a
        # subscription withdrawal (pause/cancel) never tears down the AMQP
        # session a still-running handler needs for its receipt.
        self._outstanding_messages = {}

        # The consumer factory/channel supplied by the ConsumerMixin when the
        # consume loop comes up; reused to create consumers for providers
        # registered after startup (e.g. a paused subscription resumed in
        # place on the same worker).
        self._consumer_factory = None
        self._channel = None

        self._gt = None
        self._starting = False

        self._consumers_ready = Event()
        super(QueueConsumer, self).__init__()

    @property
    def amqp_uri(self):
        return self.container.config[AMQP_URI_CONFIG_KEY]

    @property
    def prefetch_count(self):
        return self.container.max_workers

    @property
    def accept(self):
        return self.container.accept

    def _handle_thread_exited(self, gt):
        exc = None
        try:
            gt.wait()
        except Exception as e:
            exc = e

        if not self._consumers_ready.ready():
            self._consumers_ready.send_exception(exc)

    def start(self):
        if not self._starting:
            self._starting = True

            _log.debug('starting %s', self)
            self._gt = self.container.spawn_managed_thread(self.run)
            self._gt.link(self._handle_thread_exited)
        try:
            _log.debug('waiting for consumer ready %s', self)
            self._consumers_ready.wait()
        except QueueConsumerStopped:
            _log.debug('consumer was stopped before it started %s', self)
        except Exception as exc:
            _log.debug('consumer failed to start %s (%s)', self, exc)
        else:
            _log.debug('started %s', self)

    def stop(self):
        """ Stop the queue-consumer gracefully.

        Wait until the last provider has been unregistered and for
        the ConsumerMixin's greenthread to exit (i.e. until all pending
        messages have been acked or requeued and all consumers stopped).
        """
        self.should_stop = True

        if not self._consumers_ready.ready():
            _log.debug('stopping while consumer is starting %s', self)

            stop_exc = QueueConsumerStopped()

            # stopping before we have started successfully by brutally
            # killing the consumer thread as we don't have a way to hook
            # into the pre-consumption startup process
            self._gt.kill(stop_exc)

        self.wait_for_providers()

        try:
            _log.debug('waiting for consumer death %s', self)
            self._gt.wait()
        except QueueConsumerStopped:
            pass

        super(QueueConsumer, self).stop()
        _log.debug('stopped %s', self)

    def kill(self):
        """ Kill the queue-consumer.

        Unlike `stop()` any pending message ack or requeue-requests,
        requests to remove providers, etc are lost and the consume thread is
        asked to terminate as soon as possible.
        """
        # greenlet has a magic attribute ``dead`` - pylint: disable=E1101
        if self._gt is not None and not self._gt.dead:
            # we can't just kill the thread because we have to give
            # ConsumerMixin a chance to close the sockets properly.
            self._providers = set()
            self._pending_remove_providers = {}
            self.should_stop = True
            try:
                self._gt.wait()
            except Exception as exc:
                # discard the exception since we're already being killed
                _log.warn(
                    'QueueConsumer %s raised `%s` during kill', self, exc)

            super(QueueConsumer, self).kill()
            _log.debug('killed %s', self)

    def register_provider(self, provider):
        super(QueueConsumer, self).register_provider(provider)

        if not self._consumers_ready.ready():
            # Startup phase: the consume loop is not up yet and
            # get_consumers will pick the provider up.
            return

        if self._gt is None or self._gt.dead:
            # The consume loop wound down after the previous last provider
            # was withdrawn. Bring it back in the same worker so a resumed
            # subscription consumes again without restarting the process.
            self._restart()
            return

        if provider not in self._consumers:
            # The consume loop is already running, so the provider was
            # registered after startup (typically a paused subscription being
            # resumed). A kombu consumer can only be created from within the
            # consumer thread, so hand the provider to the next iteration and
            # wait for its consumer to be live.
            added_event = Event()
            self._pending_add_providers[provider] = added_event
            try:
                with EventletTimeout(2.0):
                    added_event.wait()
            except EventletTimeout:
                # The loop may have entered its final drain and exited before
                # processing the add. Restart it in place; get_consumers will
                # pick the provider up from _providers.
                if self._gt is None or self._gt.dead:
                    self._pending_add_providers.pop(provider, None)
                    self._restart()
                else:
                    added_event.wait()

    def _restart(self):
        _log.debug('restarting %s consume loop after provider re-register', self)
        self.should_stop = False
        self._consumers_ready = Event()
        self._starting = False
        self._consumers.clear()
        self._pending_remove_providers.clear()
        self._pending_add_providers.clear()
        self.start()

    def unregister_provider(self, provider):
        if not self._consumers_ready.ready():
            # we cannot handle the situation where we are starting up and
            # want to remove a consumer at the same time
            # TODO: With the upcomming error handling mechanism, this needs
            # TODO: to be thought through again.
            if not self._last_provider_unregistered.ready():
                self._last_provider_unregistered.send()
            return

        removed_event = Event()
        # we can only cancel a consumer from within the consumer thread
        self._pending_remove_providers[provider] = removed_event
        # so we will just register the consumer to be canceled
        removed_event.wait()

        super(QueueConsumer, self).unregister_provider(provider)

    def _track_message(self, message):
        # The message object is retained by the dict so its id stays valid
        # until the settlement is recorded.
        self._outstanding_messages[id(message)] = message

    def _message_settled(self, message):
        self._outstanding_messages.pop(id(message), None)

    def ack_message(self, message):
        # only attempt to ack if the message connection is alive;
        # otherwise the message will already have been reclaimed by the broker
        try:
            if message.channel.connection:
                try:
                    message.ack()
                except (ConnectionError, OSError):
                    # The session vanished while the handler was finishing.
                    # The broker has reclaimed (and will redeliver) the
                    # message; losing this receipt must not kill the worker.
                    _log.debug(
                        'failed to ack message on a closed connection %s',
                        message.delivery_info.get('delivery_tag'), exc_info=True)
        finally:
            self._message_settled(message)

    def requeue_message(self, message):
        # only attempt to requeue if the message connection is alive;
        # otherwise the message will already have been reclaimed by the broker
        try:
            if message.channel.connection:
                try:
                    message.requeue()
                except (ConnectionError, OSError):
                    _log.debug(
                        'failed to requeue message on a closed connection %s',
                        message.delivery_info.get('delivery_tag'), exc_info=True)
        finally:
            self._message_settled(message)

    def _cancel_consumers_if_requested(self):
        provider_remove_events = self._pending_remove_providers.items()
        self._pending_remove_providers = {}

        for provider, removed_event in provider_remove_events:
            consumer = self._consumers.pop(provider, None)

            _log.debug('cancelling consumer [%s]: %s', provider, consumer)
            if consumer is not None:
                consumer.cancel()
            removed_event.send()

    def _build_consumer(self, provider, consumer_cls=None, channel=None):
        callbacks = [partial(self.handle_message, provider)]

        if consumer_cls is None:
            consumer_cls = self._consumer_factory
        if channel is None:
            channel = self._channel

        consumer = consumer_cls(
            queues=[provider.queue],
            callbacks=callbacks,
            accept=self.accept
        )
        consumer.qos(prefetch_count=self.prefetch_count)
        return consumer

    def _add_consumers_if_requested(self):
        provider_add_events = self._pending_add_providers.items()
        self._pending_add_providers = {}

        for provider, added_event in provider_add_events:
            try:
                if provider not in self._consumers:
                    consumer = self._build_consumer(provider)
                    # `consume` issues basic.consume on the shared channel and
                    # registers the new consumer tag for delivery dispatch.
                    consumer.consume()
                    self._consumers[provider] = consumer
                    _log.debug('added consumer [%s]: %s', provider, consumer)
            except Exception:
                _log.exception('failed to add consumer for %s', provider)
            finally:
                added_event.send()

    @property
    def connection(self):
        """ Provide the connection parameters for kombu's ConsumerMixin.

        The `Connection` object is a declaration of connection parameters
        that is lazily evaluated. It doesn't represent an established
        connection to the broker at this point.
        """
        heartbeat = self.container.config.get(
            HEARTBEAT_CONFIG_KEY, DEFAULT_HEARTBEAT
        )
        transport_options = self.container.config.get(
            TRANSPORT_OPTIONS_CONFIG_KEY, DEFAULT_TRANSPORT_OPTIONS
        )
        ssl = self.container.config.get(AMQP_SSL_CONFIG_KEY)
        login_method = self.container.config.get(LOGIN_METHOD_CONFIG_KEY)
        conn = Connection(self.amqp_uri,
                          transport_options=transport_options,
                          heartbeat=heartbeat,
                          ssl=ssl,
                          login_method=login_method
                          )

        return conn

    def handle_message(self, provider, body, message):
        ident = u"{}.handle_message[{}]".format(
            type(provider).__name__, message.delivery_info['routing_key']
        )
        self._track_message(message)
        try:
            self.container.spawn_managed_thread(
                partial(provider.handle_message, body, message), identifier=ident
            )
        except Exception:
            # No handler thread could be started; settle the delivery so the
            # broker can redeliver it instead of leaving the tracker stuck.
            self.requeue_message(message)
            raise

    def get_consumers(self, consumer_cls, channel):
        """ Kombu callback to set up consumers.

        Called after any (re)connection to the broker.
        """
        _log.debug('setting up consumers %s', self)

        # Remember the channel-bound factory so providers registered later
        # (subscription resume) can create consumers on the live session.
        self._consumer_factory = consumer_cls
        self._channel = channel

        for provider in self._providers:
            consumer = self._build_consumer(provider, consumer_cls, channel)
            self._consumers[provider] = consumer

        return self._consumers.values()

    def on_iteration(self):
        """ Kombu callback for each `drain_events` loop iteration."""
        self._cancel_consumers_if_requested()
        self._add_consumers_if_requested()

        if len(self._consumers) == 0:
            if self._outstanding_messages:
                # Every subscription is withdrawn but messages already
                # delivered are still being handled. Keep draining so their
                # acks/requeues are written on the original connection; only
                # request stop once those receipts have settled.
                _log.debug(
                    'waiting for %d in-flight message(s) to settle before '
                    'stopping %s', len(self._outstanding_messages), self)
                return

            _log.debug('requesting stop after iteration')
            self.should_stop = True

    def on_connection_error(self, exc, interval):
        _log.warning(
            "Error connecting to broker at {} ({}).\n"
            "Retrying in {} seconds."
            .format(sanitize_url(self.amqp_uri), exc, interval))

    def on_consume_ready(self, connection, channel, consumers, **kwargs):
        """ Kombu callback when consumers are ready to accept messages.

        Called after any (re)connection to the broker.
        """
        if not self._consumers_ready.ready():
            _log.debug('consumer started %s', self)
            self._consumers_ready.send(None)


class Consumer(Entrypoint, HeaderDecoder):

    queue_consumer = QueueConsumer()

    def __init__(self, queue, requeue_on_error=False, **kwargs):
        """
        Decorates a method as a message consumer.

        Messages from the queue will be deserialized depending on their content
        type and passed to the the decorated method.
        When the consumer method returns without raising any exceptions,
        the message will automatically be acknowledged.
        If any exceptions are raised during the consumption and
        `requeue_on_error` is True, the message will be requeued.

        If `requeue_on_error` is true, handlers will return the event to the
        queue if an error occurs while handling it. Defaults to false.

        Example::

            @consume(...)
            def handle_message(self, body):

                if not self.spam(body):
                    raise Exception('message will be requeued')

                self.shrub(body)

        Args:
            queue: The queue to consume from.
        """
        self.queue = queue
        self.requeue_on_error = requeue_on_error
        super(Consumer, self).__init__(**kwargs)

    def setup(self):
        self.queue_consumer.register_provider(self)

    def stop(self):
        self.queue_consumer.unregister_provider(self)

    def pause(self):
        """ Withdraw this subscription without stopping the service.

        The AMQP consumer is cancelled on its connection, but messages already
        delivered and still being handled are allowed to finish and acknowledge
        on that original session: the consume loop does not close the
        connection until those receipts settle. The worker process and
        container keep serving; call :meth:`resume` to re-establish the
        subscription in place.
        """
        self.stop()

    def resume(self):
        """ Re-establish a subscription previously withdrawn with :meth:`pause`.

        Registers the provider again with the QueueConsumer. If the consume
        loop is still running (for example because other providers share it),
        a new AMQP consumer is added on the live channel; if the loop wound
        down after the last withdrawal it is restarted in the same worker.
        Either way the subscription recovers without restarting the process.
        """
        self.setup()

    def handle_message(self, body, message):
        args = (body,)
        kwargs = {}

        context_data = self.unpack_message_headers(message)

        handle_result = partial(self.handle_result, message)
        try:
            self.container.spawn_worker(self, args, kwargs,
                                        context_data=context_data,
                                        handle_result=handle_result)
        except ContainerBeingKilled:
            self.queue_consumer.requeue_message(message)

    def handle_result(self, message, worker_ctx, result=None, exc_info=None):
        self.handle_message_processed(message, result, exc_info)
        return result, exc_info

    def handle_message_processed(self, message, result=None, exc_info=None):

        if exc_info is not None and self.requeue_on_error:
            self.queue_consumer.requeue_message(message)
        else:
            self.queue_consumer.ack_message(message)


consume = Consumer.decorator


class QueueConsumerStopped(Exception):
    pass
