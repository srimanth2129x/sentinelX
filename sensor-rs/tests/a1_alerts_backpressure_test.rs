//! Sprint A1 Test Suite: Persistent Offline Alerts & Backpressure / Emergency Disk Guard Logic.
//!
//! Validates:
//! 1. Persistent system alert creation in `pending_system_alerts`.
//! 2. Alert survival across store restarts (crash simulation).
//! 3. Chronological alert querying, delivery marking (SENT), and pruning.
//! 4. 5-Stage Capacity & Overflow State Machine:
//!    - Stage 1: Normal (queue < 40k, 1s polling)
//!    - Stage 2: Soft Capacity Warning (queue >= 40k)
//!    - Stage 3: Cold Spill Triggered (queue >= 50k, should_trigger_spill = true)
//!    - Stage 4: Backpressure Engaged (spilled >= 2 GiB or >= 500k events, throttled 60s polling)
//!    - Stage 5: Emergency Host Disk Guard (< 500 MiB free disk or spill dir > 2.5 GiB, collection paused, halt DB expansion)
//! 5. Strict priority evaluation: Emergency Disk Guard overrides spill triggers.

use rusqlite::Connection;
use sentineltwin_sensor::storage::alerts::{
    AlertRecord, AlertSeverity, AlertStatus, count_pending_alerts, get_alert, get_pending_alerts,
    mark_alert_sent, persist_alert, prune_sent_alerts,
};
use sentineltwin_sensor::storage::backpressure::{
    BackpressureController, BackpressureState, StorageMetrics,
};
use sentineltwin_sensor::storage::schema::initialize_schema;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_db_path(prefix: &str) -> PathBuf {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("sentinel_alert_test_{}_{}", prefix, now));
    fs::create_dir_all(&dir).unwrap();
    dir.join("test_alerts.db")
}

fn cleanup_temp_db(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = fs::remove_dir_all(parent);
    }
}

fn setup_test_db(path: &Path) -> Connection {
    let conn = Connection::open(path).expect("Failed to open test database");
    initialize_schema(&conn).expect("Failed to initialize schema");
    conn
}

#[test]
fn test_alert_persistence_and_restart_survival() {
    let db_path = unique_temp_db_path("survival");
    let alert1_id;
    let alert2_id;
    let alert3_id;

    // Phase 1: Create alerts and close database
    {
        let conn = setup_test_db(&db_path);

        alert1_id = persist_alert(
            &conn,
            "LOST_PARTITION",
            AlertSeverity::Critical,
            r#"{"partition_id":"part-01","lost_count":50000}"#,
        )
        .unwrap();

        alert2_id = persist_alert(
            &conn,
            "QUEUE_CAPACITY_WARNING",
            AlertSeverity::Warning,
            r#"{"queue_count":42000}"#,
        )
        .unwrap();

        alert3_id = persist_alert(
            &conn,
            "SENSOR_COLLECTOR_BACKPRESSURE_ACTIVE",
            AlertSeverity::High,
            r#"{"spilled_bytes":2147483648}"#,
        )
        .unwrap();

        assert_eq!(count_pending_alerts(&conn).unwrap(), 3);
    } // Database closed, simulating process termination

    // Phase 2: Reopen database and verify alerts survived intact
    {
        let conn = Connection::open(&db_path).unwrap();

        assert_eq!(count_pending_alerts(&conn).unwrap(), 3);

        let a1: AlertRecord = get_alert(&conn, &alert1_id)
            .unwrap()
            .expect("Alert 1 missing");
        assert_eq!(a1.alert_type, "LOST_PARTITION");
        assert_eq!(a1.severity, AlertSeverity::Critical);
        assert_eq!(a1.status, AlertStatus::Pending);
        assert!(a1.details_json.contains("part-01"));

        let a2: AlertRecord = get_alert(&conn, &alert2_id)
            .unwrap()
            .expect("Alert 2 missing");
        assert_eq!(a2.alert_type, "QUEUE_CAPACITY_WARNING");
        assert_eq!(a2.severity, AlertSeverity::Warning);
        assert_eq!(a2.status, AlertStatus::Pending);

        let a3: AlertRecord = get_alert(&conn, &alert3_id)
            .unwrap()
            .expect("Alert 3 missing");
        assert_eq!(a3.alert_type, "SENSOR_COLLECTOR_BACKPRESSURE_ACTIVE");
        assert_eq!(a3.severity, AlertSeverity::High);

        // Retrieve ordered pending alerts with limit
        let pending = get_pending_alerts(&conn, 2).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].alert_id, alert1_id);
        assert_eq!(pending[1].alert_id, alert2_id);

        // Mark alert 1 as SENT
        let updated = mark_alert_sent(&conn, &alert1_id).unwrap();
        assert!(updated);
        assert_eq!(count_pending_alerts(&conn).unwrap(), 2);

        let a1_updated = get_alert(&conn, &alert1_id).unwrap().unwrap();
        assert_eq!(a1_updated.status, AlertStatus::Sent);

        // Prune SENT alerts
        let deleted = prune_sent_alerts(&conn, 10).unwrap();
        assert_eq!(deleted, 1);

        assert!(get_alert(&conn, &alert1_id).unwrap().is_none());
        assert_eq!(count_pending_alerts(&conn).unwrap(), 2);
    }

    cleanup_temp_db(&db_path);
}

#[test]
fn test_backpressure_stage_1_normal() {
    let controller = BackpressureController::new();
    let metrics = StorageMetrics {
        active_queue_count: 10_000,
        total_spilled_count: 0,
        total_spilled_bytes: 0,
        host_free_bytes: 100 * 1024 * 1024 * 1024, // 100 GiB
        spill_directory_bytes: 0,
    };

    let decision = controller.evaluate(&metrics);
    assert_eq!(decision.state, BackpressureState::Normal);
    assert!(!decision.should_trigger_spill);
    assert!(!decision.collection_paused);
    assert_eq!(decision.poll_interval_ms, 1_000);
    assert!(!decision.halt_db_expansion);
    assert_eq!(decision.alert_type, None);
    assert_eq!(decision.alert_severity, None);
}

#[test]
fn test_backpressure_stage_2_capacity_warning() {
    let controller = BackpressureController::new();
    let metrics = StorageMetrics {
        active_queue_count: 40_000, // Exactly at soft threshold
        total_spilled_count: 0,
        total_spilled_bytes: 0,
        host_free_bytes: 50 * 1024 * 1024 * 1024,
        spill_directory_bytes: 0,
    };

    let decision = controller.evaluate(&metrics);
    assert_eq!(decision.state, BackpressureState::CapacityWarning);
    assert!(!decision.should_trigger_spill);
    assert!(!decision.collection_paused);
    assert_eq!(decision.poll_interval_ms, 1_000);
    assert!(!decision.halt_db_expansion);
    assert_eq!(decision.alert_type, Some("QUEUE_CAPACITY_WARNING"));
    assert_eq!(decision.alert_severity, Some(AlertSeverity::Warning));
}

#[test]
fn test_backpressure_stage_3_cold_spill_trigger() {
    let controller = BackpressureController::new();
    let metrics = StorageMetrics {
        active_queue_count: 50_000, // Cold spill boundary
        total_spilled_count: 0,
        total_spilled_bytes: 0,
        host_free_bytes: 50 * 1024 * 1024 * 1024,
        spill_directory_bytes: 0,
    };

    let decision = controller.evaluate(&metrics);
    assert_eq!(decision.state, BackpressureState::SpillTriggered);
    assert!(
        decision.should_trigger_spill,
        "should_trigger_spill must be true when queue >= 50k"
    );
    assert!(!decision.collection_paused);
    assert_eq!(decision.poll_interval_ms, 1_000);
    assert!(!decision.halt_db_expansion);
    assert_eq!(decision.alert_type, None);
    assert_eq!(decision.alert_severity, None);
}

#[test]
fn test_backpressure_stage_4_backpressure_engaged_spilled_count() {
    let controller = BackpressureController::new();
    let metrics = StorageMetrics {
        active_queue_count: 20_000,
        total_spilled_count: 500_000, // 500k spilled events
        total_spilled_bytes: 500 * 1024 * 1024,
        host_free_bytes: 50 * 1024 * 1024 * 1024,
        spill_directory_bytes: 500 * 1024 * 1024,
    };

    let decision = controller.evaluate(&metrics);
    assert_eq!(decision.state, BackpressureState::BackpressureEngaged);
    assert!(!decision.should_trigger_spill);
    assert!(!decision.collection_paused);
    assert_eq!(
        decision.poll_interval_ms, 60_000,
        "Polling interval must be throttled to 60s under backpressure"
    );
    assert!(!decision.halt_db_expansion);
    assert_eq!(
        decision.alert_type,
        Some("SENSOR_COLLECTOR_BACKPRESSURE_ACTIVE")
    );
    assert_eq!(decision.alert_severity, Some(AlertSeverity::High));
}

#[test]
fn test_backpressure_stage_4_backpressure_engaged_storage_bytes() {
    let controller = BackpressureController::new();
    let metrics = StorageMetrics {
        active_queue_count: 10_000,
        total_spilled_count: 100_000,
        total_spilled_bytes: 2 * 1024 * 1024 * 1024, // Exactly 2.0 GiB
        host_free_bytes: 50 * 1024 * 1024 * 1024,
        spill_directory_bytes: 2 * 1024 * 1024 * 1024,
    };

    let decision = controller.evaluate(&metrics);
    assert_eq!(decision.state, BackpressureState::BackpressureEngaged);
    assert_eq!(decision.poll_interval_ms, 60_000);
    assert_eq!(
        decision.alert_type,
        Some("SENSOR_COLLECTOR_BACKPRESSURE_ACTIVE")
    );
}

#[test]
fn test_backpressure_stage_5_emergency_host_disk_guard_free_space() {
    let controller = BackpressureController::new();
    let metrics = StorageMetrics {
        active_queue_count: 60_000,
        total_spilled_count: 100_000,
        total_spilled_bytes: 1024 * 1024 * 1024,
        host_free_bytes: 400 * 1024 * 1024, // 400 MiB < 500 MiB threshold!
        spill_directory_bytes: 1024 * 1024 * 1024,
    };

    let decision = controller.evaluate(&metrics);
    assert_eq!(decision.state, BackpressureState::EmergencyDiskGuard);
    assert!(
        !decision.should_trigger_spill,
        "Spill trigger must be disabled under Emergency Host Disk Guard"
    );
    assert!(
        decision.collection_paused,
        "EvtNext collection must be paused under Emergency Host Disk Guard"
    );
    assert!(
        decision.halt_db_expansion,
        "All database file expansions must halt immediately"
    );
    assert_eq!(decision.poll_interval_ms, 0);
    assert_eq!(
        decision.alert_type,
        Some("EMERGENCY_HOST_DISK_GUARD_ENGAGED")
    );
    assert_eq!(decision.alert_severity, Some(AlertSeverity::Critical));
}

#[test]
fn test_backpressure_stage_5_emergency_host_disk_guard_spill_dir_cap() {
    let controller = BackpressureController::new();
    let metrics = StorageMetrics {
        active_queue_count: 10_000,
        total_spilled_count: 100_000,
        total_spilled_bytes: 2_700_000_000,       // 2.7 GB
        host_free_bytes: 50 * 1024 * 1024 * 1024, // Plenty of disk free
        spill_directory_bytes: 2_700_000_000,     // But spill dir > 2.5 GiB!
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
fn test_backpressure_priority_hierarchy() {
    // When multiple thresholds are violated simultaneously, Emergency Disk Guard has highest priority!
    let controller = BackpressureController::new();
    let metrics = StorageMetrics {
        active_queue_count: 80_000,                  // Stage 3 violation (>= 50k)
        total_spilled_count: 600_000,                // Stage 4 violation (>= 500k)
        total_spilled_bytes: 3 * 1024 * 1024 * 1024, // Stage 4 violation (>= 2 GiB)
        host_free_bytes: 200 * 1024 * 1024,          // Stage 5 violation (< 500 MiB)
        spill_directory_bytes: 3 * 1024 * 1024 * 1024,
    };

    let decision = controller.evaluate(&metrics);
    assert_eq!(
        decision.state,
        BackpressureState::EmergencyDiskGuard,
        "Stage 5 Emergency Disk Guard must override Stage 3 and Stage 4"
    );
    assert!(decision.collection_paused);
    assert!(decision.halt_db_expansion);
    assert!(!decision.should_trigger_spill);
}
