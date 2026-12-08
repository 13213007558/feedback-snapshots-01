-- Staging target: finer microsecond timestamp and a strict binary payload
-- contract enforced by a CHECK on the framing envelope.
CREATE TABLE IF NOT EXISTS acq_staging (
    business_seq bigint PRIMARY KEY,
    captured_at  timestamp(6) with time zone NOT NULL,
    payload      bytea NOT NULL,
    sensor       text NOT NULL,
    segment_id   text NOT NULL,
    attempt      integer NOT NULL DEFAULT 1,
    ingested_at  timestamp with time zone NOT NULL DEFAULT now(),
    -- Strict binary field: every payload must carry the 0x5A ... 0xA5 frame.
    CONSTRAINT chk_payload_envelope
        CHECK (octet_length(payload) >= 2
               AND get_byte(payload, 0) = 90
               AND get_byte(payload, octet_length(payload) - 1) = 165)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_acq_staging_seq
    ON acq_staging (business_seq);
