-- Legacy target: original column types, millisecond timestamp, loose bytea.
CREATE TABLE IF NOT EXISTS acq_legacy (
    business_seq bigint PRIMARY KEY,
    captured_at  timestamp(3) with time zone NOT NULL,
    payload      bytea NOT NULL,
    sensor       text NOT NULL,
    segment_id   text NOT NULL,
    attempt      integer NOT NULL DEFAULT 1,
    ingested_at  timestamp with time zone NOT NULL DEFAULT now()
);

-- Idempotent COPY retry guard keyed to the immutable business sequence.
CREATE UNIQUE INDEX IF NOT EXISTS uq_acq_legacy_seq
    ON acq_legacy (business_seq);
