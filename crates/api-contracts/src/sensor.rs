use serde::{Deserialize, Serialize};

/// Exact 15 approved Windows Event IDs (11 Security + 4 Sysmon). Event ID 4738 is prohibited.
pub const WATCHED_EVENT_IDS: [i32; 15] = [
    4624, 4625, 4634, 4648, 4688, 4689, 4698, 4720, 4722, 4726, 4732, // Security
    1, 3, 11, 22, // Sysmon
];

/// Returns `true` only if `event_id` is in the 15 approved watched Event IDs.
pub fn is_watched_event_id(event_id: i32) -> bool {
    WATCHED_EVENT_IDS.contains(&event_id)
}

/// Legacy sensor health probe response (`GET /api/health`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthProbeResponse {
    pub status: String,
    pub service: String,
    pub timestamp: String,
}

/// Flat normalized Windows Security/Sysmon event payload emitted by `windows_sensor.py`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedEventPayload {
    pub timestamp: Option<String>,
    pub event_timestamp: Option<String>,
    #[serde(default = "default_channel")]
    pub channel: String,
    pub source: Option<String>,
    pub event_id: i32,
    pub record_id: Option<i64>,
    pub event_type: Option<String>,
    pub hostname: Option<String>,
    pub computer: Option<String>,
    pub device_id: Option<String>,
    pub username: Option<String>,
    pub process_name: Option<String>,
    pub parent_process: Option<String>,
    pub command_line: Option<String>,
    pub source_ip: Option<String>,
    pub transport: Option<String>,
    pub details: Option<serde_json::Value>,
}

fn default_channel() -> String {
    "Security".to_string()
}

/// Single-event ingestion response (`POST /api/events` & `POST /api/v1/events`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleEventIngestResponse {
    pub status: String,
    pub event_id: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_id: Option<i64>,
}

/// Offline/relay batch ingestion request (`POST /api/events/batch` & `POST /api/v1/events/batch`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchIngestRequest {
    pub batch_id: String,
    pub device_id: String,
    pub transport: Option<String>,
    pub events: Vec<NormalizedEventPayload>,
}

/// Offline/relay batch ingestion response (`201 processed`, `200 duplicate_ignored`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchIngestResponse {
    pub status: String,
    pub batch_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processed_events: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate_events: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_events: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}
