use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEventRecord {
    pub id: Uuid,
    pub org_id: Uuid,
    pub device_id: String,
    pub channel: String,
    pub record_id: Option<i64>,
    pub event_id: i32,
    pub event_timestamp: DateTime<Utc>,
    pub source: Option<String>,
    pub event_type: Option<String>,
    pub hostname: Option<String>,
    pub username: Option<String>,
    pub process_name: Option<String>,
    pub command_line: Option<String>,
    pub source_ip: Option<String>,
    pub transport: String,
    pub raw_payload: serde_json::Value,
    pub ingested_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleIngestOutcome {
    Ingested,
    DuplicateIgnored,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchIngestOutcome {
    pub duplicate_batch: bool,
    pub processed_events: usize,
    pub duplicate_events: usize,
    pub total_events: usize,
    pub ingested_indices: Vec<usize>,
}
