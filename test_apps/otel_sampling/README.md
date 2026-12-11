# OpenTelemetry sampling withdrawal — R079 acceptance probe

`check_sampling_withdrawal.py` is a dependency-only scenario check (no pytest
fixtures) for the R079 report "OpenTelemetry 现场采样撤回漏终态".

It exercises the two independent boundaries called out by the mechanism:

- **Trace spans vs. ASGI `send` messages stay independent.** A runtime sampling
  switch installs a new `OpenTelemetryInstrumentationMiddleware` generation and
  rebuilds the routing trie. `ASGIRouter.construct_routing_trie()` now clears the
  cached `handle_routing` resolutions, so new requests are served by the current
  generation instead of the withdrawn stack; each accepted request settles exactly
  one server span.
- **Withdrawal restores the bare response path.** An outer `SamplingSwitch` gate
  toggles a persistent OTel layer against the bare Litestar app while six slow
  downloads are in flight; a route with observation disabled (`/plain`) keeps
  answering; three aborted streams settle their spans and mark cancellation;
  three later long streams keep their own byte/statistics boundary; RSS delta and
  healthy P95 recovery are checked against the 12 MiB / 15% budgets.

Run with the project virtualenv (or the pinned task environment):

```bash
.venv/bin/python test_apps/otel_sampling/check_sampling_withdrawal.py
```

The script starts a real uvicorn loopback server on an ephemeral port and drives
it with raw sockets / `httpx`. It prints `REPORT <json>` and `CHECK_PASS` and
exits non-zero if any invariant fails.

The regression tests live next to the framework tests:

- `tests/unit/test_asgi/test_routing_generation_cache.py`
- `tests/unit/test_plugins/test_opentelemetry_sampling_withdrawal.py`
