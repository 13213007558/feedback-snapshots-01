from prometheus_client import CollectorRegistry, Counter, generate_latest
registry = CollectorRegistry()
Counter("baseline_events", "Baseline events.", registry=registry).inc()
assert b"baseline_events_total 1.0" in generate_latest(registry)
print("baseline OK")
