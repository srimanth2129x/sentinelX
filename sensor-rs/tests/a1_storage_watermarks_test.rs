//! Sprint A1 Test Suite: Storage Foundation, Three-Watermark Accounting & Terminal Dispositions.
//!
//! Validates:
//! 1. SQLite WAL mode, PRAGMA synchronous = NORMAL, busy_timeout = 5000, schema initialization.
//! 2. Multi-epoch watermark tracking (W_collection, W_accounting, W_delivery).
//! 3. Initial record B > 1 handling with automatic retention_gaps accounting.
//! 4. Contiguous W_accounting advancement vs out-of-order record insertion.
//! 5. Non-blocking W_delivery advancement over non-eligible dispositions (FILTERED, QUARANTINED, GAPS).
//! 6. Sequence gaps (record_gaps) and retention gaps (retention_gaps) contiguity bridging.
//! 7. Idempotent deduplication and duplicate rejection.
//! 8. Crash recovery, store re-opening, and in-flight record reset.

use sentineltwin_sensor::model::{NormalizedEvent, QuarantineCategory, QuarantineRecord};
use sentineltwin_sensor::storage::{GapKind, QueueStore, TerminalDisposition, Watermarks};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_db_path(prefix: &str) -> PathBuf {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("sentinel_test_{}_{}", prefix, now));
    fs::create_dir_all(&dir).unwrap();
    dir.join("test_queue.db")
}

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

fn sample_quarantine_record(channel: &str, record_id: i64, event_id: i32) -> QuarantineRecord {
    QuarantineRecord {
        channel: channel.to_string(),
        record_id: Some(record_id),
        event_id: Some(event_id),
        event_timestamp: Some("2026-11-24T12:00:00Z".to_string()),
        error_category: QuarantineCategory::MalformedXml,
        parser_error: "Unclosed XML tag <Data> at byte offset 42".to_string(),
        raw_xml_bounded: "<Event><System><EventID>4624</EventID></System><Data>".to_string(),
        raw_xml_bytes: 54,
        raw_xml_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .to_string(),
        quarantined_at: "2026-11-24T12:00:01Z".to_string(),
    }
}

#[test]
fn test_storage_init_wal_mode_and_pragmas() {
    let db_path = unique_temp_db_path("pragmas");
    {
        let store = QueueStore::open(&db_path).expect("QueueStore open should succeed");
        assert_eq!(
            store.journal_mode().unwrap().to_lowercase(),
            "wal",
            "SQLite must operate in WAL journal mode"
        );
        assert_eq!(
            store.synchronous().unwrap(),
            1,
            "SQLite synchronous mode must be NORMAL (1)"
        );

        // Verify all 10 schema tables exist
        let conn = store.connection();
        let expected_tables = [
            "channel_epochs",
            "channel_checkpoints",
            "record_dispositions",
            "event_queue",
            "filtered_accounting",
            "quarantine_records",
            "record_gaps",
            "retention_gaps",
            "spill_manifest",
            "pending_system_alerts",
            "dispatch_ledger",
        ];

        for table in &expected_tables {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                    [table],
                    |row| row.get(0),
                )
                .expect("Failed to query sqlite_master");
            assert!(exists, "Expected table {} was not created", table);
        }
    }

    // Reopen the database from disk and verify it initializes cleanly
    {
        let store = QueueStore::open(&db_path).expect("Reopening QueueStore should succeed");
        assert_eq!(store.journal_mode().unwrap().to_lowercase(), "wal");
    }

    cleanup_temp_db(&db_path);
}

#[test]
fn test_channel_initialization_base_one() {
    let mut store = QueueStore::open_in_memory().unwrap();
    let wm = store.begin_epoch("Security", 1, 1).unwrap();

    assert_eq!(
        wm,
        Watermarks {
            collection: 0,
            accounting: 0,
            delivery: 0,
        }
    );

    // Verify retention_gaps count is zero
    let gap_count: i64 = store
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM retention_gaps WHERE channel = 'Security'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(gap_count, 0, "No retention gaps expected for base = 1");
}

#[test]
fn test_channel_initialization_non_one_starting_record() {
    // When log starts at record B = 5001, [1, 5000] are recorded as retention gap,
    // and watermarks are initialized to B - 1 = 5000.
    let mut store = QueueStore::open_in_memory().unwrap();
    let wm = store.begin_epoch("Security", 1, 5001).unwrap();

    assert_eq!(
        wm,
        Watermarks {
            collection: 5000,
            accounting: 5000,
            delivery: 5000,
        }
    );

    // Verify retention_gaps contains exactly [1, 5000]
    let (start, end, lost_count): (i64, i64, i64) = store
        .connection()
        .query_row(
            "SELECT overwritten_start_record, overwritten_end_record, lost_count
             FROM retention_gaps WHERE channel = 'Security' AND epoch_id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();

    assert_eq!(start, 1);
    assert_eq!(end, 5000);
    assert_eq!(lost_count, 5000);

    // Insert record 5001 as Queued
    let ev5001 = sample_normalized_event("Security", 5001, 4624);
    let wm2 = store
        .commit_disposition(
            "Security",
            1,
            5001,
            Some(4624),
            Some(&ev5001.event_timestamp),
            TerminalDisposition::Queued(&ev5001),
        )
        .unwrap();

    assert_eq!(
        wm2,
        Watermarks {
            collection: 5001,
            accounting: 5001,
            delivery: 5000, // pending ACK
        }
    );

    // Acknowledge record 5001 -> W_delivery advances to 5001
    let wm3 = store.acknowledge_records("Security", 1, &[5001]).unwrap();
    assert_eq!(
        wm3,
        Watermarks {
            collection: 5001,
            accounting: 5001,
            delivery: 5001,
        }
    );
}

#[test]
fn test_sequential_record_advancement() {
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    // Commit 1, 2, 3 in order
    for rec_id in 1..=3 {
        let ev = sample_normalized_event("Security", rec_id, 4624);
        let wm = store
            .commit_disposition(
                "Security",
                1,
                rec_id,
                Some(4624),
                Some(&ev.event_timestamp),
                TerminalDisposition::Queued(&ev),
            )
            .unwrap();

        assert_eq!(wm.collection, rec_id);
        assert_eq!(wm.accounting, rec_id);
        assert_eq!(wm.delivery, 0); // Not yet ACKed
    }

    assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 3);

    // Acknowledge record 1
    let wm_ack1 = store.acknowledge_records("Security", 1, &[1]).unwrap();
    assert_eq!(
        wm_ack1,
        Watermarks {
            collection: 3,
            accounting: 3,
            delivery: 1,
        }
    );

    // Acknowledge records 2 and 3
    let wm_ack2 = store.acknowledge_records("Security", 1, &[2, 3]).unwrap();
    assert_eq!(
        wm_ack2,
        Watermarks {
            collection: 3,
            accounting: 3,
            delivery: 3,
        }
    );

    // Prune acknowledged records
    let pruned = store
        .prune_acknowledged_records("Security", 1, &[1, 2, 3])
        .unwrap();
    assert_eq!(pruned, 3);
    assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 0);
}

#[test]
fn test_out_of_order_record_insertion() {
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    // 1. Commit record 1
    let ev1 = sample_normalized_event("Security", 1, 4624);
    let wm1 = store
        .commit_disposition(
            "Security",
            1,
            1,
            Some(4624),
            Some(&ev1.event_timestamp),
            TerminalDisposition::Queued(&ev1),
        )
        .unwrap();
    assert_eq!(wm1.collection, 1);
    assert_eq!(wm1.accounting, 1);

    // 2. Commit record 3 (out of order, record 2 missing)
    let ev3 = sample_normalized_event("Security", 3, 4625);
    let wm3 = store
        .commit_disposition(
            "Security",
            1,
            3,
            Some(4625),
            Some(&ev3.event_timestamp),
            TerminalDisposition::Queued(&ev3),
        )
        .unwrap();
    assert_eq!(wm3.collection, 3);
    assert_eq!(
        wm3.accounting, 1,
        "W_accounting must stall at 1 due to missing record 2"
    );

    // 3. Commit record 4
    let ev4 = sample_normalized_event("Security", 4, 4688);
    let wm4 = store
        .commit_disposition(
            "Security",
            1,
            4,
            Some(4688),
            Some(&ev4.event_timestamp),
            TerminalDisposition::Queued(&ev4),
        )
        .unwrap();
    assert_eq!(wm4.collection, 4);
    assert_eq!(wm4.accounting, 1, "W_accounting must remain stalled at 1");

    // 4. Fill the hole: commit missing record 2
    let ev2 = sample_normalized_event("Security", 2, 4634);
    let wm2 = store
        .commit_disposition(
            "Security",
            1,
            2,
            Some(4634),
            Some(&ev2.event_timestamp),
            TerminalDisposition::Queued(&ev2),
        )
        .unwrap();
    assert_eq!(wm2.collection, 4);
    assert_eq!(
        wm2.accounting, 4,
        "W_accounting must advance contiguously to 4 once hole is filled"
    );

    // Acknowledge all records [1, 2, 3, 4]
    let wm_acked = store
        .acknowledge_records("Security", 1, &[1, 2, 3, 4])
        .unwrap();
    assert_eq!(
        wm_acked,
        Watermarks {
            collection: 4,
            accounting: 4,
            delivery: 4,
        }
    );
}

#[test]
fn test_delivery_watermark_non_blocking_over_filtered_and_quarantined() {
    // Definitive test of Section 2:
    // Non-deliverable events (FILTERED, QUARANTINED) MUST NOT stall W_delivery!
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    // Record 1: Watched (4624) -> QUEUED
    let ev1 = sample_normalized_event("Security", 1, 4624);
    store
        .commit_disposition(
            "Security",
            1,
            1,
            Some(4624),
            Some(&ev1.event_timestamp),
            TerminalDisposition::Queued(&ev1),
        )
        .unwrap();

    // Record 2: Unwatched (4672) -> INTENTIONALLY_FILTERED
    store
        .commit_disposition(
            "Security",
            1,
            2,
            Some(4672),
            Some("2026-11-24T12:00:01Z"),
            TerminalDisposition::Filtered { event_id: 4672 },
        )
        .unwrap();

    // Record 3: Corrupt XML -> QUARANTINED
    let q3 = sample_quarantine_record("Security", 3, 4688);
    store
        .commit_disposition(
            "Security",
            1,
            3,
            Some(4688),
            Some("2026-11-24T12:00:02Z"),
            TerminalDisposition::Quarantined(&q3),
        )
        .unwrap();

    // Record 4: Watched (4688) -> QUEUED
    let ev4 = sample_normalized_event("Security", 4, 4688);
    let wm4 = store
        .commit_disposition(
            "Security",
            1,
            4,
            Some(4688),
            Some(&ev4.event_timestamp),
            TerminalDisposition::Queued(&ev4),
        )
        .unwrap();

    assert_eq!(wm4.collection, 4);
    assert_eq!(wm4.accounting, 4);
    assert_eq!(wm4.delivery, 0);

    // Verify filtered_accounting has record 2
    let filtered_exists: bool = store
        .connection()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM filtered_accounting WHERE channel = 'Security' AND record_id = 2)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(filtered_exists);

    // Verify quarantine_records has record 3
    let quarantine_exists: bool = store
        .connection()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM quarantine_records WHERE channel = 'Security' AND record_id = 3)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(quarantine_exists);

    // Now acknowledge record 1:
    // W_delivery MUST advance past 1, past 2 (FILTERED), and past 3 (QUARANTINED) up to 3!
    // It must stop at 3 because record 4 is QUEUED and not yet ACKed.
    let wm_ack1 = store.acknowledge_records("Security", 1, &[1]).unwrap();
    assert_eq!(
        wm_ack1,
        Watermarks {
            collection: 4,
            accounting: 4,
            delivery: 3, // Non-deliverable records 2 and 3 do NOT block!
        }
    );

    // Now acknowledge record 4
    let wm_ack4 = store.acknowledge_records("Security", 1, &[4]).unwrap();
    assert_eq!(
        wm_ack4,
        Watermarks {
            collection: 4,
            accounting: 4,
            delivery: 4,
        }
    );
}

#[test]
fn test_sequence_gap_advances_watermarks() {
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();

    // Commit records 1 and 2
    let ev1 = sample_normalized_event("Security", 1, 4624);
    let ev2 = sample_normalized_event("Security", 2, 4624);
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
    store
        .commit_disposition(
            "Security",
            1,
            2,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev2),
        )
        .unwrap();

    // Record Win32 sequence jump: records 3..10 missing
    let wm_gap = store
        .commit_gap(
            "Security",
            1,
            3,
            10,
            GapKind::SequenceJump,
            "Win32 EvtNext sequence jump",
        )
        .unwrap();
    assert_eq!(wm_gap.collection, 10);
    assert_eq!(wm_gap.accounting, 10);

    // Commit record 11 as Queued
    let ev11 = sample_normalized_event("Security", 11, 4624);
    let wm11 = store
        .commit_disposition(
            "Security",
            1,
            11,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev11),
        )
        .unwrap();
    assert_eq!(wm11.collection, 11);
    assert_eq!(wm11.accounting, 11);
    assert_eq!(wm11.delivery, 0);

    // Acknowledge records [1, 2]:
    // Delivery should jump across gap 3..10 directly to 10!
    let wm_ack = store.acknowledge_records("Security", 1, &[1, 2]).unwrap();
    assert_eq!(
        wm_ack,
        Watermarks {
            collection: 11,
            accounting: 11,
            delivery: 10,
        }
    );

    // Acknowledge record 11
    let wm_ack11 = store.acknowledge_records("Security", 1, &[11]).unwrap();
    assert_eq!(
        wm_ack11,
        Watermarks {
            collection: 11,
            accounting: 11,
            delivery: 11,
        }
    );
}

#[test]
fn test_retention_gap_advances_watermarks() {
    let mut store = QueueStore::open_in_memory().unwrap();
    store.begin_epoch("System", 1, 1).unwrap();

    let ev1 = sample_normalized_event("System", 1, 7045);
    store
        .commit_disposition(
            "System",
            1,
            1,
            Some(7045),
            None,
            TerminalDisposition::Queued(&ev1),
        )
        .unwrap();

    // Overwrite detected: records 2..5 overwritten by circular log wrap
    let wm_gap = store
        .commit_gap(
            "System",
            1,
            2,
            5,
            GapKind::RetentionLoss,
            "Circular log wrap detected by EvtLogOldestRecordNumber",
        )
        .unwrap();
    assert_eq!(wm_gap.collection, 5);
    assert_eq!(wm_gap.accounting, 5);

    // Acknowledge record 1 -> delivery advances to 5 (over the retention gap)
    let wm_ack = store.acknowledge_records("System", 1, &[1]).unwrap();
    assert_eq!(
        wm_ack,
        Watermarks {
            collection: 5,
            accounting: 5,
            delivery: 5,
        }
    );
}

#[test]
fn test_duplicate_record_rejection_and_idempotency() {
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

    // 1. Attempt duplicate insert of record 1 with Queued disposition -> must fail
    let dup_res = store.commit_disposition(
        "Security",
        1,
        1,
        Some(4624),
        None,
        TerminalDisposition::Queued(&ev1),
    );
    assert!(
        dup_res.is_err(),
        "Duplicate record insert must fail with constraint error"
    );

    // 2. DuplicateIdempotent replay of an existing record -> must succeed without modifying watermarks
    let idemp_res = store.commit_disposition(
        "Security",
        1,
        1,
        Some(4624),
        None,
        TerminalDisposition::DuplicateIdempotent,
    );
    assert!(idemp_res.is_ok(), "DuplicateIdempotent replay must succeed");
    assert_eq!(
        idemp_res.unwrap(),
        Watermarks {
            collection: 1,
            accounting: 1,
            delivery: 0,
        }
    );

    // 3. DuplicateIdempotent replay of a NON-EXISTENT record -> must fail
    let bad_idemp = store.commit_disposition(
        "Security",
        1,
        99,
        Some(4624),
        None,
        TerminalDisposition::DuplicateIdempotent,
    );
    assert!(
        bad_idemp.is_err(),
        "DuplicateIdempotent of unseen record must be rejected"
    );
}

#[test]
fn test_restart_recovery_and_in_flight_reset() {
    let db_path = unique_temp_db_path("restart_recovery");
    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        for i in 1..=5 {
            let ev = sample_normalized_event("Security", i, 4624);
            store
                .commit_disposition(
                    "Security",
                    1,
                    i,
                    Some(4624),
                    None,
                    TerminalDisposition::Queued(&ev),
                )
                .unwrap();
        }

        // Simulate forwarder taking records 1..3 into IN_FLIGHT state
        store
            .connection_mut()
            .execute(
                "UPDATE event_queue SET status = 'IN_FLIGHT', batch_id = 'batch-test-crash-01'
                 WHERE channel = 'Security' AND epoch_id = 1 AND record_id IN (1, 2, 3)",
                [],
            )
            .unwrap();

        // Check in-flight count before crash
        let in_flight_before: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM event_queue WHERE status = 'IN_FLIGHT'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(in_flight_before, 3);
    } // Store closed, simulating crash / reboot

    // Reopen store after restart
    {
        let mut store = QueueStore::open(&db_path).unwrap();
        let wm = store.watermarks("Security").unwrap();
        assert_eq!(
            wm,
            Watermarks {
                collection: 5,
                accounting: 5,
                delivery: 0,
            }
        );

        // Reset in-flight records on startup
        let reset_count = store.reset_in_flight_records("Security").unwrap();
        assert_eq!(reset_count, 3);

        // Verify zero IN_FLIGHT records remain
        let in_flight_after: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM event_queue WHERE status = 'IN_FLIGHT'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(in_flight_after, 0);

        // Verify all 5 records are QUEUED
        let queued_count: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM event_queue WHERE status = 'QUEUED'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(queued_count, 5);
    }

    cleanup_temp_db(&db_path);
}
