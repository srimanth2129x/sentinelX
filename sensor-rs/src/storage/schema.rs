//! SQLite schema definitions, table creation, and PRAGMA configuration.

use rusqlite::Connection;
use time::OffsetDateTime;

/// Full DDL schema for the SentinelTwin local SQLite queue and accounting store.
pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS channel_epochs (
    channel TEXT NOT NULL,
    epoch_id INTEGER NOT NULL,
    base_record_id INTEGER NOT NULL CHECK (base_record_id >= 1),
    frozen_collection_watermark INTEGER,
    frozen_accounting_watermark INTEGER,
    frozen_delivery_watermark INTEGER,
    created_at TEXT NOT NULL,
    cleared_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'DRAINING', 'CLOSED')),
    PRIMARY KEY (channel, epoch_id)
);

CREATE TABLE IF NOT EXISTS channel_checkpoints (
    channel TEXT PRIMARY KEY,
    epoch_id INTEGER NOT NULL,
    collection_watermark INTEGER NOT NULL DEFAULT 0,
    accounting_watermark INTEGER NOT NULL DEFAULT 0,
    delivery_watermark INTEGER NOT NULL DEFAULT 0,
    last_acked_timestamp TEXT,
    last_acked_batch_id TEXT,
    pending_delivery_count INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (channel, epoch_id) REFERENCES channel_epochs(channel, epoch_id)
);

CREATE TABLE IF NOT EXISTS record_dispositions (
    channel TEXT NOT NULL,
    epoch_id INTEGER NOT NULL,
    record_id INTEGER NOT NULL,
    event_id INTEGER,
    event_timestamp TEXT,
    disposition TEXT NOT NULL CHECK (disposition IN (
        'QUEUED', 'INTENTIONALLY_FILTERED', 'QUARANTINED', 'RECORD_GAP_CONFIRMED', 'RETENTION_GAP_LOST'
    )),
    delivery_state TEXT NOT NULL CHECK (delivery_state IN ('NOT_REQUIRED', 'PENDING', 'ACKED')),
    committed_at TEXT NOT NULL,
    PRIMARY KEY (channel, epoch_id, record_id),
    FOREIGN KEY (channel, epoch_id) REFERENCES channel_epochs(channel, epoch_id)
);
CREATE INDEX IF NOT EXISTS idx_record_dispositions_lookup
    ON record_dispositions(channel, epoch_id, record_id);

CREATE TABLE IF NOT EXISTS event_queue (
    channel TEXT NOT NULL,
    epoch_id INTEGER NOT NULL,
    record_id INTEGER NOT NULL,
    event_id INTEGER NOT NULL,
    event_timestamp TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'IN_FLIGHT', 'ACKED', 'RESERVED_FOR_SPILL')),
    batch_id TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (channel, epoch_id, record_id),
    FOREIGN KEY (channel, epoch_id, record_id)
        REFERENCES record_dispositions(channel, epoch_id, record_id)
);
CREATE INDEX IF NOT EXISTS idx_queue_drain
    ON event_queue(status, channel, epoch_id, record_id);

CREATE TABLE IF NOT EXISTS filtered_accounting (
    channel TEXT NOT NULL,
    epoch_id INTEGER NOT NULL,
    record_id INTEGER NOT NULL,
    event_id INTEGER NOT NULL,
    filtered_at TEXT NOT NULL,
    PRIMARY KEY (channel, epoch_id, record_id),
    FOREIGN KEY (channel, epoch_id, record_id)
        REFERENCES record_dispositions(channel, epoch_id, record_id)
);

CREATE TABLE IF NOT EXISTS quarantine_records (
    channel TEXT NOT NULL,
    epoch_id INTEGER NOT NULL,
    record_id INTEGER NOT NULL,
    event_id INTEGER,
    event_timestamp TEXT,
    error_category TEXT NOT NULL,
    parser_error TEXT NOT NULL,
    raw_xml_bounded TEXT NOT NULL,
    raw_xml_bytes INTEGER NOT NULL,
    raw_xml_sha256 TEXT NOT NULL,
    raw_xml TEXT,
    error_reason TEXT,
    quarantined_at TEXT NOT NULL,
    PRIMARY KEY (channel, epoch_id, record_id),
    FOREIGN KEY (channel, epoch_id, record_id)
        REFERENCES record_dispositions(channel, epoch_id, record_id)
);

CREATE TABLE IF NOT EXISTS record_gaps (
    channel TEXT NOT NULL,
    epoch_id INTEGER NOT NULL,
    gap_start_record INTEGER NOT NULL,
    gap_end_record INTEGER NOT NULL,
    missing_count INTEGER NOT NULL,
    gap_reason TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    PRIMARY KEY (channel, epoch_id, gap_start_record, gap_end_record),
    CHECK (gap_start_record >= 1 AND gap_end_record >= gap_start_record),
    FOREIGN KEY (channel, epoch_id) REFERENCES channel_epochs(channel, epoch_id)
);
CREATE INDEX IF NOT EXISTS idx_record_gaps_lookup
    ON record_gaps(channel, epoch_id, gap_start_record, gap_end_record);

CREATE TABLE IF NOT EXISTS retention_gaps (
    channel TEXT NOT NULL,
    epoch_id INTEGER NOT NULL,
    overwritten_start_record INTEGER NOT NULL,
    overwritten_end_record INTEGER NOT NULL,
    lost_count INTEGER NOT NULL,
    detected_at TEXT NOT NULL,
    PRIMARY KEY (channel, epoch_id, overwritten_start_record, overwritten_end_record),
    CHECK (overwritten_start_record >= 1 AND overwritten_end_record >= overwritten_start_record),
    FOREIGN KEY (channel, epoch_id) REFERENCES channel_epochs(channel, epoch_id)
);
CREATE INDEX IF NOT EXISTS idx_retention_gaps_lookup
    ON retention_gaps(channel, epoch_id, overwritten_start_record, overwritten_end_record);

CREATE TABLE IF NOT EXISTS dispatch_ledger (
    batch_id TEXT PRIMARY KEY,
    channel TEXT NOT NULL,
    epoch_id INTEGER NOT NULL,
    first_record_id INTEGER NOT NULL,
    last_record_id INTEGER NOT NULL,
    total_events INTEGER NOT NULL CHECK (total_events > 0),
    payload_sha256 TEXT NOT NULL,
    row_identifiers_json TEXT DEFAULT '[]',
    dispatched_at TEXT NOT NULL,
    retry_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('IN_FLIGHT', 'ACKED', 'AMBIGUOUS')),
    FOREIGN KEY (channel, epoch_id) REFERENCES channel_epochs(channel, epoch_id)
);

CREATE TABLE IF NOT EXISTS spill_manifest (
    partition_id TEXT PRIMARY KEY,
    channel TEXT NOT NULL,
    epoch_id INTEGER NOT NULL,
    file_path TEXT NOT NULL UNIQUE,
    event_count INTEGER NOT NULL,
    first_record_id INTEGER NOT NULL,
    last_record_id INTEGER NOT NULL,
    sha256 TEXT,
    status TEXT NOT NULL CHECK (status IN (
        'PENDING', 'PREPARING', 'FINALIZED', 'PENDING_SEAL', 'SEALED', 'DRAINING', 'DRAINED', 'ABANDONED_AUDITED'
    )),
    created_at TEXT NOT NULL,
    FOREIGN KEY (channel, epoch_id) REFERENCES channel_epochs(channel, epoch_id)
);

CREATE TABLE IF NOT EXISTS pending_system_alerts (
    alert_id TEXT PRIMARY KEY,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'WARNING')),
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SENT'))
);
"#;

/// Configures SQLite PRAGMAs for the active database:
/// - WAL mode (write concurrency)
/// - PRAGMA synchronous = NORMAL (fast durable commits)
/// - PRAGMA busy_timeout = 5000 (wait up to 5s on lock)
/// - PRAGMA foreign_keys = ON (enforce integrity)
/// - PRAGMA temp_store = MEMORY
pub fn configure_pragmas(conn: &Connection) -> rusqlite::Result<()> {
    conn.busy_timeout(std::time::Duration::from_millis(5000))?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(())
}

/// Applies the schema DDL to create all necessary tables and indexes.
pub fn initialize_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SCHEMA)
}

/// Returns the current UTC timestamp formatted as RFC 3339.
pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}
