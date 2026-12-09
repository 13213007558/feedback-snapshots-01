(patterns-worker)=

# Patterns and helpers

:::{note}
Available since `aio-pika>=1.7.0`
:::

[aio-pika](https://github.com/mosquito/aio-pika) includes some useful patterns for creating distributed systems.


## Master/Worker

Helper which implements Master/Worker pattern.
This applicable for balancing tasks between multiple workers.

The master creates tasks:

```{literalinclude} examples/master.py
:language: python
```


Worker code:

```{literalinclude} examples/worker.py
:language: python
```

The one or multiple workers executes tasks.


(patterns-rpc)=

## RPC

Helper which implements Remote Procedure Call pattern.
This applicable for balancing tasks between multiple workers.

The caller creates tasks and awaiting results:

```{literalinclude} examples/rpc-caller.py
:language: python
```


One or multiple callees executing tasks:

```{literalinclude} examples/rpc-callee.py
:language: python
```

(patterns-rpc-cutover)=

## RPC broker cutover

When traffic is moved from one RabbitMQ broker to another, matching replies
by `correlation_id` alone is unsafe: an id that repeats across the two
brokers lets a late reply from the old broker resolve a *different* request
issued against the new one.

{func}`aio_pika.patterns.cutover.CutoverRPCClient` keys every in-flight call
by the composite `(epoch, correlation_id)`, where the *epoch* identifies the
broker generation. Each broker side
({class}`aio_pika.patterns.cutover.AioPikaEndpoint`) owns its own exclusive
temporary reply queue, so old-broker replies never reach the new endpoint,
and replies whose epoch or id no longer match a pending call are counted and
discarded. `cutover()` flips new traffic onto the new endpoint first, then
waits for pre-cutover calls up to the drain deadline (default two seconds);
calls still unanswered at that point fail with an explicit
`asyncio.TimeoutError` instead of receiving someone else's result.

```{literalinclude} examples/cutover_rpc.py
:language: python
```

## Extending

Both patterns serialization behaviour might be changed by inheritance and
redefinition of methods {func}`aio_pika.patterns.base.serialize`
and {func}`aio_pika.patterns.base.deserialize`.


Following examples demonstrates it:

```{literalinclude} examples/extend-patterns.py
:language: python
```
