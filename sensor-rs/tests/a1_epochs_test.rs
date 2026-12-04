//! Sprint A1 Test Suite: Multi-Epoch Queueing, Log-Clearing Transitions & 4-Point Epoch Closure.
//!
//! Validates:
//! 1. Multi-channel isolation (Security, System, Sysmon).
//! 2. Multi-epoch lifecycle: ACTIVE -> DRAINING -> CLOSED.
//! 3. Preservation of unacknowledged pre-clearing events during epoch transition.
//! 4. Prevention of primary key collision between pre-clearing record 1 and post-clearing record 1.
//! 5. 4-point epoch closure condition enforcement:
//!    (a) Active queue count == 0
//!    (b) Spill manifest non-DRAINED count == 0 (accepting ABANDONED_AUDITED)
//!    (c) Dispatch ledger in-flight / ambiguous count == 0
//!    (d) Watermark convergence: frozen_delivery == frozen_accounting.

use sentineltwin_sensor::model::NormalizedEvent;
use sentineltwin_sensor::storage::{QueueStore, TerminalDisposition, Watermarks};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[allow(dead_code)]
fn unique_temp_db_path(prefix: &str) -> PathBuf {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("sentinel_epoch_test_{}_{}", prefix, now));
    fs::create_dir_all(&dir).unwrap();
    dir.join("test_epoch.db")
}

#[allow(dead_code)]
fn cleanup_temp_db(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = fs::remove_dir_all(parent);
    }
}

fn sample_normalized_event(channel: &str, record_id: i64, event_id: i32) -> NormalizedEvent {
    NormalizedEvent {
        timestamp: "2026-11-24T12:00:00Z".to_string(),
        event_timestamp: "2026-11-24T12:00:00Z".to_string(),
        channel: channel.to_string(),
        source: "Microsoft-Windows-Security-Auditing".to_string(),
        event_id,
        record_id,
        event_type: "LOGON_SUCCESS".to_string(),
        hostname: "SEC-TEST-NODE".to_string(),
        computer: "SEC-TEST-NODE.corp.internal".to_string(),
        device_id: "dev-test-node-01".to_string(),
        username: "jdoe".to_string(),
        user: "CORP\\jdoe".to_string(),
        process_name: "C:\\Windows\\System32\\svchost.exe".to_string(),
        parent_process: "C:\\Windows\\System32\\services.exe".to_string(),
        command_line: "svchost.exe -k LocalService".to_string(),
        file_path: String::new(),
        source_ip: Some("192.168.1.50".to_string()),
        destination_ip: "10.0.0.1".to_string(),
        destination_port: Some(443),
        logon_type: Some("10".to_string()),
        status: "0x0".to_string(),
        metadata: BTreeMap::new(),
    }
}

#[test]
fn test_multi_channel_epoch_isolation() {
    let mut store = QueueStore::open_in_memory().unwrap();

    // Initialize 3 independent channels
    store.begin_epoch("Security", 1, 1).unwrap();
    store.begin_epoch("System", 1, 100).unwrap();
    store
        .begin_epoch("Microsoft-Windows-Sysmon/Operational", 1, 1)
        .unwrap();

    assert_eq!(store.active_epoch("Security").unwrap(), Some(1));
    assert_eq!(store.active_epoch("System").unwrap(), Some(1));
    assert_eq!(
        store
            .active_epoch("Microsoft-Windows-Sysmon/Operational")
            .unwrap(),
        Some(1)
    );

    // Commit records in each channel
    let sec_ev = sample_normalized_event("Security", 1, 4624);
    store
        .commit_disposition(
            "Security",
            1,
            1,
            Some(4624),
            None,
            TerminalDisposition::Queued(&sec_ev),
        )
        .unwrap();

    let sys_ev = sample_normalized_event("System", 100, 7045);
    store
        .commit_disposition(
            "System",
            1,
            100,
            Some(7045),
            None,
            TerminalDisposition::Queued(&sys_ev),
        )
        .unwrap();

    // Transition Security to epoch 2
    store.transition_epoch("Security", 1, 2, 1).unwrap();

    // Verify Security is on epoch 2, while System and Sysmon remain on epoch 1
    assert_eq!(store.active_epoch("Security").unwrap(), Some(2));
    assert_eq!(store.active_epoch("System").unwrap(), Some(1));
    assert_eq!(
        store
            .active_epoch("Microsoft-Windows-Sysmon/Operational")
            .unwrap(),
        Some(1)
    );

    // Verify Security epoch 1 is DRAINING, System epoch 1 is ACTIVE
    assert_eq!(
        store.epoch_status("Security", 1).unwrap(),
        Some("DRAINING".to_string())
    );
    assert_eq!(
        store.epoch_status("Security", 2).unwrap(),
        Some("ACTIVE".to_string())
    );
    assert_eq!(
        store.epoch_status("System", 1).unwrap(),
        Some("ACTIVE".to_string())
    );
}

#[test]
fn test_log_clearing_transition_preserves_unacked_events() {
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    // Insert 3 records in Epoch 1
    for id in 1..=3 {
        let ev = sample_normalized_event("Security", id, 4624);
        store
            .commit_disposition(
                "Security",
                1,
                id,
                Some(4624),
                None,
                TerminalDisposition::Queued(&ev),
            )
            .unwrap();
    }

    // Acknowledge only record 1 (records 2 and 3 remain unacked)
    store.acknowledge_records("Security", 1, &[1]).unwrap();

    // Windows Event Log is cleared! EventRecordID resets to 1.
    // Transition to Epoch 2 with base_record_id = 1.
    let wm_new = store.transition_epoch("Security", 1, 2, 1).unwrap();
    assert_eq!(
        wm_new,
        Watermarks {
            collection: 0,
            accounting: 0,
            delivery: 0,
        }
    );

    // In Epoch 2, new record 1 arrives!
    // Must insert without primary key collision with Epoch 1's record 1!
    let ev_ep2_1 = sample_normalized_event("Security", 1, 4624);
    let wm_ep2_1 = store
        .commit_disposition(
            "Security",
            2,
            1,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev_ep2_1),
        )
        .unwrap();
    assert_eq!(wm_ep2_1.collection, 1);
    assert_eq!(wm_ep2_1.accounting, 1);

    // Verify both Epoch 1's unacked records (2, 3) and Epoch 2's record (1) are present
    let ep1_count = store.queue_count("Security", Some(1)).unwrap();
    let ep2_count = store.queue_count("Security", Some(2)).unwrap();
    let total_count = store.queue_count("Security", None).unwrap();

    assert_eq!(
        ep1_count, 3,
        "Epoch 1 records (1 acked, 2 unacked) must still exist"
    );
    assert_eq!(ep2_count, 1, "Epoch 2 record 1 must exist");
    assert_eq!(total_count, 4);
}

#[test]
fn test_epoch_closure_rejected_when_active_queue_has_pending_items() {
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    let ev1 = sample_normalized_event("Security", 1, 4624);
    store
        .commit_disposition(
            "Security",
            1,
            1,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev1),
        )
        .unwrap();

    // Transition epoch 1 to DRAINING without acknowledging record 1
    store.transition_epoch("Security", 1, 2, 1).unwrap();

    // Attempt to close epoch 1 -> must fail because active queue row is QUEUED
    let closed = store.close_drained_epoch("Security", 1).unwrap();
    assert!(
        !closed,
        "Epoch closure must be rejected when active queue has pending rows"
    );
    assert_eq!(
        store.epoch_status("Security", 1).unwrap(),
        Some("DRAINING".to_string())
    );
}

#[test]
fn test_epoch_closure_rejected_when_spill_partitions_pending() {
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    let ev1 = sample_normalized_event("Security", 1, 4624);
    store
        .commit_disposition(
            "Security",
            1,
            1,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev1),
        )
        .unwrap();

    // Acknowledge record 1
    store.acknowledge_records("Security", 1, &[1]).unwrap();

    // Prune from active queue so queue count is 0
    store
        .prune_acknowledged_records("Security", 1, &[1])
        .unwrap();

    // Transition to epoch 2
    store.transition_epoch("Security", 1, 2, 1).unwrap();

    // Insert a pending cold-spill manifest partition for epoch 1
    store
        .connection_mut()
        .execute(
            "INSERT INTO spill_manifest (
                partition_id, channel, epoch_id, file_path, event_count,
                first_record_id, last_record_id, sha256, status, created_at
             ) VALUES ('spill-01', 'Security', 1, 'C:\\spill\\test_spill.db', 100, 10, 109, 'hash', 'SEALED', datetime('now'))",
            [],
        )
        .unwrap();

    // Attempt closure -> must be rejected because spill_manifest status is SEALED (not DRAINED)
    let closed = store.close_drained_epoch("Security", 1).unwrap();
    assert!(
        !closed,
        "Epoch closure must be rejected when spill partitions are non-DRAINED"
    );

    // Mark spill partition as DRAINED
    store
        .connection_mut()
        .execute(
            "UPDATE spill_manifest SET status = 'DRAINED' WHERE partition_id = 'spill-01'",
            [],
        )
        .unwrap();

    // Now attempt closure -> condition 2 is satisfied and all watermarks converged!
    let closed2 = store.close_drained_epoch("Security", 1).unwrap();
    assert!(
        closed2,
        "Epoch closure must succeed once spill partition is DRAINED"
    );
    assert_eq!(
        store.epoch_status("Security", 1).unwrap(),
        Some("CLOSED".to_string())
    );
}

#[test]
fn test_epoch_closure_rejected_when_dispatch_ledger_in_flight() {
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    let ev1 = sample_normalized_event("Security", 1, 4624);
    store
        .commit_disposition(
            "Security",
            1,
            1,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev1),
        )
        .unwrap();
    store.acknowledge_records("Security", 1, &[1]).unwrap();
    store
        .prune_acknowledged_records("Security", 1, &[1])
        .unwrap();
    store.transition_epoch("Security", 1, 2, 1).unwrap();

    // Insert an IN_FLIGHT dispatch ledger row for epoch 1
    store
        .connection_mut()
        .execute(
            "INSERT INTO dispatch_ledger (
                batch_id, channel, epoch_id, first_record_id, last_record_id,
                total_events, payload_sha256, row_identifiers_json, dispatched_at, status
             ) VALUES ('batch-01', 'Security', 1, 1, 1, 1, 'sha', '[]', datetime('now'), 'IN_FLIGHT')",
            [],
        )
        .unwrap();

    // Closure must be rejected
    assert!(!store.close_drained_epoch("Security", 1).unwrap());

    // Even if status transitions to AMBIGUOUS, closure must still be rejected
    store
        .connection_mut()
        .execute(
            "UPDATE dispatch_ledger SET status = 'AMBIGUOUS' WHERE batch_id = 'batch-01'",
            [],
        )
        .unwrap();
    assert!(!store.close_drained_epoch("Security", 1).unwrap());

    // Resolve dispatch ledger to ACKED
    store
        .connection_mut()
        .execute(
            "UPDATE dispatch_ledger SET status = 'ACKED' WHERE batch_id = 'batch-01'",
            [],
        )
        .unwrap();

    // Closure must now succeed
    assert!(store.close_drained_epoch("Security", 1).unwrap());
    assert_eq!(
        store.epoch_status("Security", 1).unwrap(),
        Some("CLOSED".to_string())
    );
}

#[test]
fn test_epoch_closure_with_abandoned_audited_spill_partition() {
    // Definitive test for Sections 3.D & 4.E:
    // If a spill partition was lost/destroyed, marking it ABANDONED_AUDITED
    // and logging the gap to record_gaps allows epoch closure to succeed without hanging!
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    // Commit record 1 and acknowledge it
    let ev1 = sample_normalized_event("Security", 1, 4624);
    store
        .commit_disposition(
            "Security",
            1,
            1,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev1),
        )
        .unwrap();
    store.acknowledge_records("Security", 1, &[1]).unwrap();
    store
        .prune_acknowledged_records("Security", 1, &[1])
        .unwrap();

    // Transition to epoch 2
    store.transition_epoch("Security", 1, 2, 1).unwrap();

    // Add lost spill partition marked ABANDONED_AUDITED
    store
        .connection_mut()
        .execute(
            "INSERT INTO spill_manifest (
                partition_id, channel, epoch_id, file_path, event_count,
                first_record_id, last_record_id, sha256, status, created_at
             ) VALUES ('spill-lost-01', 'Security', 1, 'C:\\spill\\lost.db', 50, 2, 51, NULL, 'ABANDONED_AUDITED', datetime('now'))",
            [],
        )
        .unwrap();

    // Record the audited gap in record_gaps
    store
        .connection_mut()
        .execute(
            "INSERT INTO record_gaps (
                channel, epoch_id, gap_start_record, gap_end_record,
                missing_count, gap_reason, detected_at
             ) VALUES ('Security', 1, 2, 51, 50, 'LOST_PARTITION_CATASTROPHIC_EXTERNAL_REMOVAL', datetime('now'))",
            [],
        )
        .unwrap();

    // Watermark convergence: frozen watermarks are 1 == 1.
    // Spill manifest is ABANDONED_AUDITED (which is allowed by condition 2).
    let closed = store.close_drained_epoch("Security", 1).unwrap();
    assert!(
        closed,
        "Epoch closure must succeed when missing partition is ABANDONED_AUDITED"
    );
    assert_eq!(
        store.epoch_status("Security", 1).unwrap(),
        Some("CLOSED".to_string())
    );
}

#[test]
fn test_transition_epoch_invalid_parameters() {
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    // 1. Transition with new_epoch <= old_epoch -> must fail
    assert!(store.transition_epoch("Security", 1, 1, 1).is_err());
    assert!(store.transition_epoch("Security", 1, 0, 1).is_err());

    // 2. Transition with base_record_id < 1 -> must fail
    assert!(store.transition_epoch("Security", 1, 2, 0).is_err());

    // 3. Transition a non-existent or already transitioned epoch -> must fail
    assert!(store.transition_epoch("Security", 99, 100, 1).is_err());
}

#[test]
fn test_draining_epoch_out_of_order_resolution_and_closure() {
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    // Ingest record 1 and record 3, intentionally leaving record 2 missing (out of order)
    let ev1 = sample_normalized_event("Security", 1, 4624);
    let ev3 = sample_normalized_event("Security", 3, 4624);
    store
        .commit_disposition(
            "Security",
            1,
            1,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev1),
        )
        .unwrap();
    let wm3 = store
        .commit_disposition(
            "Security",
            1,
            3,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev3),
        )
        .unwrap();

    // Accounting is held at 1 because record 2 is missing; collection is 3
    assert_eq!(wm3.collection, 3);
    assert_eq!(wm3.accounting, 1);
    assert_eq!(wm3.delivery, 0);

    // Event log clearing occurs: transition epoch 1 -> epoch 2
    store.transition_epoch("Security", 1, 2, 1).unwrap();
    assert_eq!(
        store.epoch_status("Security", 1).unwrap(),
        Some("DRAINING".to_string())
    );
    assert_eq!(store.active_epoch("Security").unwrap(), Some(2));

    // Attempting to commit record 4 to draining epoch 1 must fail (exceeds frozen collection watermark 3)
    let ev4 = sample_normalized_event("Security", 4, 4624);
    let err_post = store.commit_disposition(
        "Security",
        1,
        4,
        Some(4624),
        None,
        TerminalDisposition::Queued(&ev4),
    );
    assert!(
        err_post.is_err(),
        "Must reject records > frozen_collection for draining epoch"
    );

    // Close must fail right now because accounting is 1 != collection 3
    assert!(!store.close_drained_epoch("Security", 1).unwrap());

    // Resolve out-of-order backlog: commit record 2 to draining epoch 1
    let ev2 = sample_normalized_event("Security", 2, 4624);
    let wm2_resolved = store
        .commit_disposition(
            "Security",
            1,
            2,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev2),
        )
        .unwrap();

    // Draining watermarks have now converged: accounting advanced from 1 to 3!
    assert_eq!(wm2_resolved.collection, 3);
    assert_eq!(wm2_resolved.accounting, 3);

    // Deliver and ACK all 3 records in draining epoch 1
    store
        .acknowledge_records("Security", 1, &[1, 2, 3])
        .unwrap();
    let pruned = store
        .prune_acknowledged_records("Security", 1, &[1, 2, 3])
        .unwrap();
    assert_eq!(pruned, 3);

    // Now evaluate 4-point epoch closure condition -> must succeed!
    let closed = store.close_drained_epoch("Security", 1).unwrap();
    assert!(closed, "Draining epoch with resolved backlog must close");
    assert_eq!(
        store.epoch_status("Security", 1).unwrap(),
        Some("CLOSED".to_string())
    );

    // Verify F-05: Accounting pruning is permitted on CLOSED epoch
    let deleted_accounting = store.prune_closed_epoch_accounting("Security", 1).unwrap();
    assert_eq!(deleted_accounting, 3);

    // Accounting pruning is rejected on ACTIVE epoch 2
    let err_active_prune = store.prune_closed_epoch_accounting("Security", 2);
    assert!(
        err_active_prune.is_err(),
        "Must reject accounting prune on active epoch"
    );
}

#[test]
fn test_emergency_disk_guard_rejects_inserts_but_permits_prune() {
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    let ev1 = sample_normalized_event("Security", 1, 4624);
    store
        .commit_disposition(
            "Security",
            1,
            1,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev1),
        )
        .unwrap();

    // Engage emergency host disk guard (< 500 MiB free space)
    store.set_halt_expansion(true);
    assert!(store.is_expansion_halted());

    // Commits to event queue or gaps must be rejected
    let ev2 = sample_normalized_event("Security", 2, 4624);
    let err_commit = store.commit_disposition(
        "Security",
        1,
        2,
        Some(4624),
        None,
        TerminalDisposition::Queued(&ev2),
    );
    assert!(
        err_commit.is_err(),
        "Must reject commit_disposition during disk guard"
    );

    let err_gap = store.commit_gap(
        "Security",
        1,
        2,
        5,
        sentineltwin_sensor::storage::GapKind::SequenceJump,
        "test gap",
    );
    assert!(err_gap.is_err(), "Must reject commit_gap during disk guard");

    // Drainage and space reclamation operations MUST succeed during disk guard
    store.acknowledge_records("Security", 1, &[1]).unwrap();
    let pruned = store
        .prune_acknowledged_records("Security", 1, &[1])
        .unwrap();
    assert_eq!(
        pruned, 1,
        "Must allow pruning acknowledged records during disk guard"
    );

    // Once space is recovered and guard is released, inserts succeed again
    store.set_halt_expansion(false);
    assert!(!store.is_expansion_halted());

    let wm2 = store
        .commit_disposition(
            "Security",
            1,
            2,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev2),
        )
        .unwrap();
    assert_eq!(wm2.collection, 2);
}
