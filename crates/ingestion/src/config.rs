use thiserror::Error;

/// Configurable ingestion queue and payload bounds.
///
/// NOTE: Default values are provisional Milestone 4 limits and require load testing
/// before being treated as final production limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngestionConfig {
    pub queue_capacity: usize,
    pub worker_count: usize,
    pub max_batch_events: usize,
    pub max_event_payload_bytes: usize,
    /// Disabled by default; enables optional PyO3 intelligence evaluation after persistence.
    pub enable_analytics_bridge: bool,
    /// M6-A rollback toggle: false = Python/PyO3 MitreMapper (default), true = native Rust MitreMapper.
    pub use_native_mitre: bool,
    /// M6-B rollback toggle: false = Python/PyO3 RiskEngine (default), true = native Rust RiskEngine.
    pub use_native_risk: bool,
    /// M6-C rollback toggle: false = Python/PyO3 SignalCorrelator (default), true = native Rust SignalCorrelator.
    pub use_native_correlator: bool,
    /// M6-D rollback toggle: false = CyberDNA disabled/PyO3 fallback (default), true = native Rust CyberDNAEngine.
    pub use_native_cyberdna: bool,
    pub pyo3_max_concurrent_calls: usize,
    pub pyo3_call_timeout_ms: u64,
}

impl IngestionConfig {
    pub const PROVISIONAL_QUEUE_CAPACITY: usize = 1024;
    pub const PROVISIONAL_WORKER_COUNT: usize = 2;
    pub const PROVISIONAL_MAX_BATCH_EVENTS: usize = 500;
    pub const PROVISIONAL_MAX_EVENT_PAYLOAD_BYTES: usize = 1_048_576;
    pub const PROVISIONAL_PYO3_MAX_CONCURRENT_CALLS: usize = 2;
    pub const PROVISIONAL_PYO3_CALL_TIMEOUT_MS: u64 = 5_000;

    pub fn validate(&self) -> Result<(), IngestionConfigError> {
        if self.queue_capacity == 0 {
            return Err(IngestionConfigError("INGEST_QUEUE_CAPACITY must be > 0"));
        }
        if self.worker_count == 0 {
            return Err(IngestionConfigError("INGEST_WORKER_COUNT must be > 0"));
        }
        if self.max_batch_events == 0 {
            return Err(IngestionConfigError("MAX_BATCH_EVENTS must be > 0"));
        }
        if self.max_event_payload_bytes == 0 {
            return Err(IngestionConfigError("MAX_EVENT_PAYLOAD_BYTES must be > 0"));
        }
        if self.pyo3_max_concurrent_calls == 0 {
            return Err(IngestionConfigError("PYO3_MAX_CONCURRENT_CALLS must be > 0"));
        }
        if self.pyo3_call_timeout_ms == 0 {
            return Err(IngestionConfigError("PYO3_CALL_TIMEOUT_MS must be > 0"));
        }
        Ok(())
    }
}

impl Default for IngestionConfig {
    fn default() -> Self {
        Self {
            queue_capacity: Self::PROVISIONAL_QUEUE_CAPACITY,
            worker_count: Self::PROVISIONAL_WORKER_COUNT,
            max_batch_events: Self::PROVISIONAL_MAX_BATCH_EVENTS,
            max_event_payload_bytes: Self::PROVISIONAL_MAX_EVENT_PAYLOAD_BYTES,
            enable_analytics_bridge: false,
            use_native_mitre: false,
            use_native_risk: false,
            use_native_correlator: false,
            use_native_cyberdna: false,
            pyo3_max_concurrent_calls: Self::PROVISIONAL_PYO3_MAX_CONCURRENT_CALLS,
            pyo3_call_timeout_ms: Self::PROVISIONAL_PYO3_CALL_TIMEOUT_MS,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid ingestion configuration: {0}")]
pub struct IngestionConfigError(pub &'static str);
