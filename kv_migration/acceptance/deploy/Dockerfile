# Independent write/read container image for the KV migration acceptance.
FROM python:3.12-slim

WORKDIR /app

# nats-py is the only runtime dependency; the migration package itself is copied
# in so the workloads run the exact code validated by the in-repo test suite.
RUN pip install --no-cache-dir nats-py==2.17.0

COPY kv_migration ./kv_migration

ENV PYTHONUNBUFFERED=1
