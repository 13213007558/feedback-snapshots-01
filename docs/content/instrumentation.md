<span id="instrumentation"></span>
# Instrumentation

!!! info "Added in 19.1"
    Gunicorn exposes optional instrumentation for the arbiter and workers using the
    statsD protocol over UDP. The `gunicorn.instrument.statsd` module turns
    Gunicorn into a statsD client.



UDP keeps Gunicorn isolated from slow statsD consumers, so metrics collection
does not impact request handling.

The statsD socket is non-blocking. When the statsD server or the network cannot
keep up and the kernel send buffer fills up, Gunicorn drops the metric instead
of blocking the worker that emits it. Dropped samples are not buffered or
replayed: an outage therefore shows up as a clear gap in the metrics, and once
the network recovers only metrics for requests handled after the recovery are
sent, so old peaks never appear as recovery-time data. If the socket cannot be
opened at all, Gunicorn keeps serving and reconnects from the same process when
the server becomes reachable again. A rate-limited warning reports how many
metrics were dropped while the connection was unavailable.

Tell Gunicorn where the statsD server is located:

```bash
gunicorn --statsd-host=localhost:8125 --statsd-prefix=service.app ...
```

For an IPv6 address, enclose the host in brackets, for example
`--statsd-host='[::1]:8125'`.

The `Statsd` logger subclasses `gunicorn.glogging.Logger` and tracks:

- `gunicorn.requests` &mdash; request rate per second
- `gunicorn.request.duration` &mdash; request duration histogram (milliseconds.md)
- `gunicorn.workers` &mdash; number of workers managed by the arbiter (gauge.md)
- `gunicorn.log.critical` &mdash; rate of critical log messages
- `gunicorn.log.error` &mdash; rate of error log messages
- `gunicorn.log.warning` &mdash; rate of warning log messages
- `gunicorn.log.exception` &mdash; rate of exceptional log messages

See the [`statsd_host`](reference/settings.md#statsd_host) setting for additional options.

[statsD](https://github.com/etsy/statsd)
