-- Milestone 4: Versioned Telemetry Ingestion & Deduplication
-- PostgreSQL-only schema.

CREATE TABLE telemetry_events (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    channel TEXT NOT NULL,
    record_id BIGINT,
    event_id INTEGER NOT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL,
    source TEXT,
    event_type TEXT,
    hostname TEXT,
    username TEXT,
    process_name TEXT,
    command_line TEXT,
    source_ip TEXT,
    transport TEXT NOT NULL,
    raw_payload JSONB NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_telemetry_events_org_ts ON telemetry_events(org_id, event_timestamp DESC);
CREATE INDEX idx_telemetry_events_device_ts ON telemetry_events(device_id, event_timestamp DESC);
CREATE UNIQUE INDEX uq_telemetry_events_dedup
    ON telemetry_events(device_id, channel, record_id)
    WHERE record_id IS NOT NULL;

CREATE TABLE processed_batches (
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    batch_id TEXT NOT NULL,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    transport TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, batch_id)
);

CREATE INDEX idx_processed_batches_org ON processed_batches(org_id, processed_at DESC);
