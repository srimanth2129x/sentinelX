//! Backpressure state machine and emergency host disk guard logic.
//!
//! Subsystem owned by `spill-engine`.

use super::alerts::AlertSeverity;
use std::path::Path;

/// Soft capacity warning threshold (40,000 active events).
pub const ACTIVE_QUEUE_SOFT_WARNING: u64 = 40_000;

/// Cold spill trigger threshold (50,000 active events).
pub const ACTIVE_QUEUE_COLD_SPILL: u64 = 50_000;

/// Collector backpressure threshold for total spilled/queued events (500,000 events).
pub const BACKPRESSURE_TOTAL_EVENTS: u64 = 500_000;

/// Collector backpressure threshold for total spilled storage (2.0 GiB).
pub const BACKPRESSURE_STORAGE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2,147,483,648 bytes

/// Emergency host disk guard minimum free space threshold (500 MiB).
pub const EMERGENCY_MIN_FREE_DISK_BYTES: u64 = 500 * 1024 * 1024; // 524,288,000 bytes

/// Emergency host disk guard maximum spill directory size (2.5 GiB).
pub const EMERGENCY_MAX_SPILL_DIR_BYTES: u64 = (2.5 * 1024.0 * 1024.0 * 1024.0) as u64; // 2,684,354,560 bytes

/// Normal Win32 collection polling interval (1,000 ms).
pub const NORMAL_POLL_INTERVAL_MS: u64 = 1_000;

/// Throttled collection polling interval under backpressure (60,000 ms).
pub const THROTTLED_POLL_INTERVAL_MS: u64 = 60_000;

/// Operational state of the storage backpressure engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackpressureState {
    /// Normal operation: active queue < 40,000 events, normal 1s polling.
    Normal,
    /// Stage 2: Soft capacity warning at >= 40,000 events.
    CapacityWarning,
    /// Stage 3: Cold spill trigger at >= 50,000 events.
    SpillTriggered,
    /// Stage 4: Backpressure engaged (total spilled >= 2 GiB or total count >= 500k).
    BackpressureEngaged,
    /// Stage 5: Emergency host disk guard (< 500 MiB free disk or spill dir > 2.5 GiB).
    EmergencyDiskGuard,
}

impl BackpressureState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Normal => "NORMAL",
            Self::CapacityWarning => "CAPACITY_WARNING",
            Self::SpillTriggered => "SPILL_TRIGGERED",
            Self::BackpressureEngaged => "BACKPRESSURE_ENGAGED",
            Self::EmergencyDiskGuard => "EMERGENCY_DISK_GUARD",
        }
    }
}

/// Snapshot of runtime storage metrics used to evaluate backpressure policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageMetrics {
    /// Number of events currently in the active SQLite queue.
    pub active_queue_count: u64,
    /// Number of events stored in cold-spill partitions.
    pub total_spilled_count: u64,
    /// Total bytes consumed by cold-spill partition files on disk.
    pub total_spilled_bytes: u64,
    /// Free storage bytes available on the host volume.
    pub host_free_bytes: u64,
    /// Total bytes currently stored in the spill directory.
    pub spill_directory_bytes: u64,
}

impl Default for StorageMetrics {
    fn default() -> Self {
        Self {
            active_queue_count: 0,
            total_spilled_count: 0,
            total_spilled_bytes: 0,
            host_free_bytes: 100 * 1024 * 1024 * 1024, // 100 GiB safe default
            spill_directory_bytes: 0,
        }
    }
}

/// Decision output produced by evaluating backpressure policy against metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardDecision {
    /// Current operational state.
    pub state: BackpressureState,
    /// Whether the active queue should immediately trigger a cold-spill rotation.
    pub should_trigger_spill: bool,
    /// Whether event collection from Windows Event Log must be completely paused.
    pub collection_paused: bool,
    /// Recommended collection loop polling interval in milliseconds.
    pub poll_interval_ms: u64,
    /// Whether all local database file expansions must halt immediately.
    pub halt_db_expansion: bool,
    /// Telemetry alert type to emit, if any state boundary was crossed.
    pub alert_type: Option<&'static str>,
    /// Severity of the alert to emit.
    pub alert_severity: Option<AlertSeverity>,
    /// Human-readable diagnostic description of the decision.
    pub reason: String,
}

/// Backpressure controller configuring capacity and disk guard boundaries.
#[derive(Debug, Clone)]
pub struct BackpressureController {
    pub soft_warning_threshold: u64,
    pub cold_spill_threshold: u64,
    pub backpressure_event_threshold: u64,
    pub backpressure_bytes_threshold: u64,
    pub emergency_min_free_bytes: u64,
    pub emergency_max_spill_dir_bytes: u64,
}

impl Default for BackpressureController {
    fn default() -> Self {
        Self {
            soft_warning_threshold: ACTIVE_QUEUE_SOFT_WARNING,
            cold_spill_threshold: ACTIVE_QUEUE_COLD_SPILL,
            backpressure_event_threshold: BACKPRESSURE_TOTAL_EVENTS,
            backpressure_bytes_threshold: BACKPRESSURE_STORAGE_BYTES,
            emergency_min_free_bytes: EMERGENCY_MIN_FREE_DISK_BYTES,
            emergency_max_spill_dir_bytes: EMERGENCY_MAX_SPILL_DIR_BYTES,
        }
    }
}

impl BackpressureController {
    /// Creates a new controller with default production thresholds.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pure decision logic state machine evaluating storage metrics.
    ///
    /// Evaluated in strict priority order:
    /// 1. Emergency Host Disk Guard (free disk < 500 MiB or spill dir > 2.5 GiB)
    /// 2. Collector Backpressure (spilled bytes >= 2 GiB or total events >= 500k)
    /// 3. Cold Spill Triggered (active queue >= 50k)
    /// 4. Capacity Warning (active queue >= 40k)
    /// 5. Normal
    pub fn evaluate(&self, metrics: &StorageMetrics) -> GuardDecision {
        // Priority 1: Emergency Host Disk Guard
        if metrics.host_free_bytes < self.emergency_min_free_bytes {
            return GuardDecision {
                state: BackpressureState::EmergencyDiskGuard,
                should_trigger_spill: false,
                collection_paused: true,
                poll_interval_ms: 0,
                halt_db_expansion: true,
                alert_type: Some("EMERGENCY_HOST_DISK_GUARD_ENGAGED"),
                alert_severity: Some(AlertSeverity::Critical),
                reason: format!(
                    "Host volume free space {} bytes is below critical threshold of {} bytes",
                    metrics.host_free_bytes, self.emergency_min_free_bytes
                ),
            };
        }

        if metrics.spill_directory_bytes > self.emergency_max_spill_dir_bytes {
            return GuardDecision {
                state: BackpressureState::EmergencyDiskGuard,
                should_trigger_spill: false,
                collection_paused: true,
                poll_interval_ms: 0,
                halt_db_expansion: true,
                alert_type: Some("EMERGENCY_HOST_DISK_GUARD_ENGAGED"),
                alert_severity: Some(AlertSeverity::Critical),
                reason: format!(
                    "Spill directory size {} bytes exceeds emergency upper bound of {} bytes",
                    metrics.spill_directory_bytes, self.emergency_max_spill_dir_bytes
                ),
            };
        }

        let total_events = metrics
            .active_queue_count
            .saturating_add(metrics.total_spilled_count);

        // Priority 2: Collector Backpressure Engaged
        if metrics.total_spilled_bytes >= self.backpressure_bytes_threshold
            || total_events >= self.backpressure_event_threshold
        {
            let should_spill = metrics.active_queue_count >= self.cold_spill_threshold;
            return GuardDecision {
                state: BackpressureState::BackpressureEngaged,
                should_trigger_spill: should_spill,
                collection_paused: false,
                poll_interval_ms: THROTTLED_POLL_INTERVAL_MS,
                halt_db_expansion: false,
                alert_type: Some("SENSOR_COLLECTOR_BACKPRESSURE_ACTIVE"),
                alert_severity: Some(AlertSeverity::High),
                reason: format!(
                    "Backpressure active: total_events={}, total_spilled_bytes={}",
                    total_events, metrics.total_spilled_bytes
                ),
            };
        }

        // Priority 3: Cold Spill Triggered
        if metrics.active_queue_count >= self.cold_spill_threshold {
            return GuardDecision {
                state: BackpressureState::SpillTriggered,
                should_trigger_spill: true,
                collection_paused: false,
                poll_interval_ms: NORMAL_POLL_INTERVAL_MS,
                halt_db_expansion: false,
                alert_type: None,
                alert_severity: None,
                reason: format!(
                    "Active queue count {} reached cold spill threshold {}",
                    metrics.active_queue_count, self.cold_spill_threshold
                ),
            };
        }

        // Priority 4: Soft Capacity Warning
        if metrics.active_queue_count >= self.soft_warning_threshold {
            return GuardDecision {
                state: BackpressureState::CapacityWarning,
                should_trigger_spill: false,
                collection_paused: false,
                poll_interval_ms: NORMAL_POLL_INTERVAL_MS,
                halt_db_expansion: false,
                alert_type: Some("QUEUE_CAPACITY_WARNING"),
                alert_severity: Some(AlertSeverity::Warning),
                reason: format!(
                    "Active queue count {} reached soft warning threshold {}",
                    metrics.active_queue_count, self.soft_warning_threshold
                ),
            };
        }

        // Priority 5: Normal
        GuardDecision {
            state: BackpressureState::Normal,
            should_trigger_spill: false,
            collection_paused: false,
            poll_interval_ms: NORMAL_POLL_INTERVAL_MS,
            halt_db_expansion: false,
            alert_type: None,
            alert_severity: None,
            reason: "Normal operating capacity".to_string(),
        }
    }
}

/// Measures the total size in bytes of all files in a directory.
pub fn compute_directory_bytes(path: &Path) -> std::io::Result<u64> {
    if !path.exists() {
        return Ok(0);
    }
    let mut total = 0;
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_file() {
            total += meta.len();
        } else if meta.is_dir() {
            total += compute_directory_bytes(&entry.path())?;
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normal_state() {
        let controller = BackpressureController::new();
        let metrics = StorageMetrics {
            active_queue_count: 10_000,
            ..Default::default()
        };
        let decision = controller.evaluate(&metrics);
        assert_eq!(decision.state, BackpressureState::Normal);
        assert!(!decision.should_trigger_spill);
        assert!(!decision.collection_paused);
        assert_eq!(decision.poll_interval_ms, NORMAL_POLL_INTERVAL_MS);
        assert!(decision.alert_type.is_none());
    }

    #[test]
    fn test_capacity_warning_at_40k() {
        let controller = BackpressureController::new();
        let metrics = StorageMetrics {
            active_queue_count: 40_000,
            ..Default::default()
        };
        let decision = controller.evaluate(&metrics);
        assert_eq!(decision.state, BackpressureState::CapacityWarning);
        assert!(!decision.should_trigger_spill);
        assert_eq!(decision.alert_type, Some("QUEUE_CAPACITY_WARNING"));
        assert_eq!(decision.alert_severity, Some(AlertSeverity::Warning));
    }

    #[test]
    fn test_cold_spill_trigger_at_50k() {
        let controller = BackpressureController::new();
        let metrics = StorageMetrics {
            active_queue_count: 50_000,
            ..Default::default()
        };
        let decision = controller.evaluate(&metrics);
        assert_eq!(decision.state, BackpressureState::SpillTriggered);
        assert!(decision.should_trigger_spill);
        assert_eq!(decision.poll_interval_ms, NORMAL_POLL_INTERVAL_MS);
        assert!(!decision.collection_paused);
    }

    #[test]
    fn test_backpressure_engaged_on_event_count() {
        let controller = BackpressureController::new();
        let metrics = StorageMetrics {
            active_queue_count: 55_000,
            total_spilled_count: 450_000, // Total = 505,000 > 500,000
            ..Default::default()
        };
        let decision = controller.evaluate(&metrics);
        assert_eq!(decision.state, BackpressureState::BackpressureEngaged);
        assert_eq!(decision.poll_interval_ms, THROTTLED_POLL_INTERVAL_MS);
        assert_eq!(
            decision.alert_type,
            Some("SENSOR_COLLECTOR_BACKPRESSURE_ACTIVE")
        );
        assert_eq!(decision.alert_severity, Some(AlertSeverity::High));
        assert!(decision.should_trigger_spill);
    }

    #[test]
    fn test_backpressure_engaged_on_spill_bytes() {
        let controller = BackpressureController::new();
        let metrics = StorageMetrics {
            active_queue_count: 10_000,
            total_spilled_bytes: 2 * 1024 * 1024 * 1024, // 2.0 GiB
            ..Default::default()
        };
        let decision = controller.evaluate(&metrics);
        assert_eq!(decision.state, BackpressureState::BackpressureEngaged);
        assert_eq!(decision.poll_interval_ms, THROTTLED_POLL_INTERVAL_MS);
    }

    #[test]
    fn test_emergency_disk_guard_low_free_space() {
        let controller = BackpressureController::new();
        let metrics = StorageMetrics {
            host_free_bytes: 400 * 1024 * 1024, // 400 MiB < 500 MiB
            ..Default::default()
        };
        let decision = controller.evaluate(&metrics);
        assert_eq!(decision.state, BackpressureState::EmergencyDiskGuard);
        assert!(decision.collection_paused);
        assert!(decision.halt_db_expansion);
        assert_eq!(
            decision.alert_type,
            Some("EMERGENCY_HOST_DISK_GUARD_ENGAGED")
        );
        assert_eq!(decision.alert_severity, Some(AlertSeverity::Critical));
    }

    #[test]
    fn test_emergency_disk_guard_high_spill_dir() {
        let controller = BackpressureController::new();
        let metrics = StorageMetrics {
            spill_directory_bytes: 2_700_000_000, // > 2.5 GiB
            ..Default::default()
        };
        let decision = controller.evaluate(&metrics);
        assert_eq!(decision.state, BackpressureState::EmergencyDiskGuard);
        assert!(decision.collection_paused);
        assert!(decision.halt_db_expansion);
    }
}
