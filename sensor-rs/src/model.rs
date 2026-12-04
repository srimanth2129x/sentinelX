//! Core data types and outcomes for Stage 1 XML parsing and normalization.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet, VecDeque};

/// Maximum UTF-8 byte length persisted in `QuarantineRecord::raw_xml_bounded`.
pub const MAX_RAW_XML_BYTES: usize = 65_536;

/// Maximum UTF-8 char length persisted in `QuarantineRecord::parser_error`.
pub const MAX_PARSER_ERROR_CHARS: usize = 1024;

/// Default upper bound for `<System><Version>` on Stage 1 watched Security/Sysmon schemas.
pub const DEFAULT_MAX_SUPPORTED_VERSION: u32 = 5;

/// Composite identifier selecting a watched Windows Event Log stream event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WatchedEventKey {
    pub channel: &'static str,
    pub event_id: i32,
}

/// Terminal disposition classified by the Stage 1 parser/normalizer pipeline.
///
/// Maps directly to SentinelTwin Gate 2 checkpoint & delivery accounting rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FinalProcessingDisposition {
    PersistOrDeliver,
    IntentionallyFiltered,
    QuarantineMalformedXml,
    QuarantineMissingRequiredField,
    DuplicateIdempotent,
    DiagnosticUnsupportedVersion,
}

/// Specific failure/diagnostic category recorded on quarantined events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuarantineCategory {
    MalformedXml,
    HostileXml,
    UnexpectedXmlStructure,
    MissingRequiredField,
    UnsupportedEventVersion,
}

/// Canonical normalized telemetry payload emitted for backend `/api/events/batch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedEvent {
    pub timestamp: String,
    pub event_timestamp: String,
    pub channel: String,
    pub source: String,
    pub event_id: i32,
    pub record_id: i64,
    pub event_type: String,
    pub hostname: String,
    pub computer: String,
    pub device_id: String,
    pub username: String,
    pub user: String,
    pub process_name: String,
    pub parent_process: String,
    pub command_line: String,
    pub file_path: String,
    pub source_ip: Option<String>,
    pub destination_ip: String,
    pub destination_port: Option<i64>,
    pub logon_type: Option<String>,
    pub status: String,
    pub metadata: BTreeMap<String, String>,
}

/// Reconciled 10-domain-field quarantine payload matching the 11-column SQLite `quarantined_events` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub channel: String,
    pub record_id: Option<i64>,
    pub event_id: Option<i32>,
    pub event_timestamp: Option<String>,
    pub error_category: QuarantineCategory,
    pub parser_error: String,
    pub raw_xml_bounded: String,
    pub raw_xml_bytes: usize,
    pub raw_xml_sha256: String,
    pub quarantined_at: String,
}

/// Combined parser outcome separating normalized output from quarantine diagnostics and disposition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseOutcome {
    pub disposition: FinalProcessingDisposition,
    pub normalized_event: Option<NormalizedEvent>,
    pub quarantine_record: Option<QuarantineRecord>,
}

/// Caller-supplied runtime context required during XML parsing and fallback recovery.
#[derive(Debug, Clone)]
pub struct ParseContext<'a> {
    pub device_id: &'a str,
    pub os_hostname_fallback: &'a str,
    pub wevtapi_channel_hint: Option<&'a str>,
    pub wevtapi_record_id_hint: Option<i64>,
    /// Optional explicit watched `(channel, event_id)` filter override; `None` selects all 15 defaults.
    pub watched_events: Option<&'a [WatchedEventKey]>,
    /// Override for maximum accepted `<System><Version>`; defaults to `DEFAULT_MAX_SUPPORTED_VERSION`.
    pub max_supported_version: Option<u32>,
}

impl<'a> ParseContext<'a> {
    /// Constructs a context using default watched IDs and supported schema version bounds.
    pub fn new(device_id: &'a str, os_hostname_fallback: &'a str) -> Self {
        Self {
            device_id,
            os_hostname_fallback,
            wevtapi_channel_hint: None,
            wevtapi_record_id_hint: None,
            watched_events: None,
            max_supported_version: None,
        }
    }
}

/// Deduplication hook for detecting replayed `(channel, record_id)` pairs idempotently.
pub trait RecordDeduplicator {
    /// Returns `true` if `(channel, record_id)` was already processed; otherwise records it and returns `false`.
    fn check_and_record(&mut self, channel: &str, record_id: i64) -> bool;
}

/// Default bounded capacity for in-memory deduplication window (10,000 events ≈ 300-500 KB RAM).
pub const DEFAULT_DEDUP_CAPACITY: usize = 10_000;

/// Stage 1 in-memory deduplicator keyed by `(channel, record_id)` with a bounded FIFO capacity.
#[derive(Debug, Clone)]
pub struct InMemoryDeduplicator {
    seen: HashSet<(String, i64)>,
    order: VecDeque<(String, i64)>,
    capacity: usize,
}

impl Default for InMemoryDeduplicator {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryDeduplicator {
    /// Creates an in-memory deduplication tracker with the default capacity (10,000 items).
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_DEDUP_CAPACITY)
    }

    /// Creates an in-memory deduplication tracker with a custom maximum capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            seen: HashSet::with_capacity(cap),
            order: VecDeque::with_capacity(cap),
            capacity: cap,
        }
    }

    /// Returns the number of currently tracked event keys.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Returns true if the deduplicator contains no tracked event keys.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Returns the maximum capacity of the FIFO window.
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

impl RecordDeduplicator for InMemoryDeduplicator {
    fn check_and_record(&mut self, channel: &str, record_id: i64) -> bool {
        let key = (channel.to_string(), record_id);
        if self.seen.contains(&key) {
            return true;
        }

        while self.order.len() >= self.capacity {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.seen.remove(&oldest);
        }

        self.seen.insert(key.clone());
        self.order.push_back(key);
        false
    }
}

/// No-op deduplicator used by stateless single-event parsing.
pub(crate) struct NoopDeduplicator;

impl RecordDeduplicator for NoopDeduplicator {
    fn check_and_record(&mut self, _channel: &str, _record_id: i64) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_in_memory_deduplicator_bounded_capacity() {
        let mut dedup = InMemoryDeduplicator::with_capacity(5);
        assert_eq!(dedup.capacity(), 5);
        assert_eq!(dedup.len(), 0);
        assert!(dedup.is_empty());

        for i in 1..=5 {
            assert!(!dedup.check_and_record("Security", i));
        }
        assert_eq!(dedup.len(), 5);
        assert!(!dedup.is_empty());

        // Immediate duplicate check within window
        assert!(dedup.check_and_record("Security", 3));

        // Insert 6th element -> should evict 1
        assert!(!dedup.check_and_record("Security", 6));
        assert_eq!(dedup.len(), 5);

        // 1 was evicted, so check_and_record returns false and re-inserts
        assert!(!dedup.check_and_record("Security", 1));
        assert_eq!(dedup.len(), 5);

        // 2 was now evicted, returns false and re-inserts
        assert!(!dedup.check_and_record("Security", 2));
    }
}
