//! Sprint A1 Test Suite: Cold Spill Lifecycle, SHA-256 Integrity, & Orphan Reconciler.
//!
//! Validates:
//! 1. Cold spill partition creation via attached SQLite database.
//! 2. Durability: PRAGMA wal_checkpoint(TRUNCATE) and DETACH before hashing.
//! 3. Streaming SHA-256 digest from byte 0 to EOF and manifest sealing.
//! 4. SHA-256 tamper/corruption detection.
//! 5. Startup orphan spill reconciler:
//!    - Case A: Orphan with rows in active queue -> deleted to prevent duplicate processing.
//!    - Case B: Orphan with rows removed from queue -> reconstructed, hashed, and sealed.
//! 6. Missing partition (catastrophic loss): marked ABANDONED_AUDITED, logged to `record_gaps`,
//!    alert queued in `pending_system_alerts`, watermarks able to progress.
//! 7. Corrupted partition: moved to `corrupt/` folder, marked ABANDONED_AUDITED, logged to `record_gaps`.
//! 8. Crash recovery across all stages (before spill, during copy, after delete before seal).

use rusqlite::{Connection, params};
use sentineltwin_sensor::model::NormalizedEvent;
use sentineltwin_sensor::storage::alerts::{count_pending_alerts, get_pending_alerts};
use sentineltwin_sensor::storage::reconciler::{is_sqlite_db_valid, reconcile_orphan_spills};
use sentineltwin_sensor::storage::spill::{
    compute_file_sha256, create_cold_spill_partition, get_spill_partition, mark_partition_drained,
    read_spill_events, validate_spill_partition_integrity, verify_partition_sha256,
};
use sentineltwin_sensor::storage::{QueueStore, TerminalDisposition};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("sentinel_spill_test_{}_{}", prefix, now));
    fs::create_dir_all(&dir).unwrap();
    dir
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
fn test_cold_spill_partition_creation_and_sealing() {
    let test_dir = unique_temp_dir("create_spill");
    let db_path = test_dir.join("main_queue.db");
    let spill_dir = test_dir.join("spill");

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        // Commit 25 events to active queue
        for i in 1..=25 {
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

        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 25);

        // Perform cold spill
        let spill_res =
            create_cold_spill_partition(store.connection_mut(), &spill_dir, "Security", 50)
                .unwrap()
                .expect("Expected partition record to be returned");

        assert_eq!(spill_res.channel, "Security");
        assert_eq!(spill_res.epoch_id, 1);
        assert_eq!(spill_res.event_count, 25);
        assert_eq!(spill_res.first_record_id, 1);
        assert_eq!(spill_res.last_record_id, 25);
        assert_eq!(spill_res.status, "SEALED");
        assert!(spill_res.sha256.is_some());

        // Verify active queue count in main DB was reduced to 0
        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 0);

        // Verify file exists on disk
        let partition_path = Path::new(&spill_res.file_path);
        assert!(partition_path.exists());

        // Verify SHA-256 integrity
        let hash = spill_res.sha256.as_ref().unwrap();
        assert!(verify_partition_sha256(partition_path, hash).unwrap());

        // Verify standalone file passes PRAGMA quick_check
        assert!(is_sqlite_db_valid(partition_path));

        // Read all events from the standalone partition
        let events = read_spill_events(partition_path).unwrap();
        assert_eq!(events.len(), 25);

        // Verify manifest row via query
        let part_record = get_spill_partition(store.connection(), &spill_res.partition_id)
            .unwrap()
            .unwrap();
        assert_eq!(part_record.status, "SEALED");
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_cold_spill_sha256_integrity_byte_zero_to_eof() {
    let test_dir = unique_temp_dir("sha_integrity");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        for i in 1..=10 {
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

        let spill_res =
            create_cold_spill_partition(store.connection_mut(), &spill_dir, "Security", 100)
                .unwrap()
                .unwrap();

        let partition_path = Path::new(&spill_res.file_path);
        let sealed_hash = spill_res.sha256.unwrap();

        // 1. Unaltered file matches exact checksum
        assert_eq!(compute_file_sha256(partition_path).unwrap(), sealed_hash);
        assert!(verify_partition_sha256(partition_path, &sealed_hash).unwrap());

        // 2. Corrupt exactly 1 byte at byte offset 100
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(partition_path)
            .unwrap();
        use std::io::Seek;
        file.seek(std::io::SeekFrom::Start(100)).unwrap();
        file.write_all(b"\xFF").unwrap();
        drop(file);

        // 3. Verification must fail now
        assert!(
            !verify_partition_sha256(partition_path, &sealed_hash).unwrap(),
            "Tampered partition file must fail SHA-256 verification"
        );
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_reconciler_orphan_partition_case_a_rows_in_active_queue() {
    // Case A: A crash occurred during staged spill before commit.
    // The partition file exists on disk, but events are STILL in main.event_queue.
    // Active queue is authoritative -> orphan file must be deleted to prevent duplicate ingestion.
    let test_dir = unique_temp_dir("orphan_case_a");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        // Active queue has records 1..5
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

        // Manually create an orphan spill DB containing records 1..5
        let orphan_path = spill_dir.join("sensor_spill_Security_100_01.db");
        {
            let orphan_conn = Connection::open(&orphan_path).unwrap();
            orphan_conn
                .execute(
                    "CREATE TABLE event_queue (
                        channel TEXT NOT NULL,
                        epoch_id INTEGER NOT NULL,
                        record_id INTEGER NOT NULL,
                        event_id INTEGER NOT NULL,
                        event_timestamp TEXT NOT NULL,
                        status TEXT NOT NULL,
                        batch_id TEXT,
                        retry_count INTEGER NOT NULL,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (channel, epoch_id, record_id)
                    )",
                    [],
                )
                .unwrap();

            for i in 1..=5 {
                orphan_conn.execute(
                    "INSERT INTO event_queue VALUES ('Security', 1, ?1, 4624, '2026-11-24T12:00:00Z', 'QUEUED', NULL, 0, '{}', datetime('now'))",
                    [i],
                ).unwrap();
            }
        }

        assert!(orphan_path.exists());

        // Run reconciler pass
        let report = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(
            report.orphans_deleted, 1,
            "Orphan must be deleted because rows exist in active queue"
        );
        assert_eq!(report.orphans_recovered, 0);

        // Verify orphan file was deleted from disk
        assert!(!orphan_path.exists());

        // Verify active queue in main DB still has all 5 records
        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 5);
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_reconciler_orphan_partition_case_b_rows_removed_from_active_queue() {
    // Case B: A crash occurred after rows were deleted from active queue,
    // but before spill_manifest was committed / sealed.
    // Partition file exists with 10 records, but main.event_queue has 0 records.
    // Reconciler MUST discover the file, compute its SHA256, and insert a manifest row as SEALED!
    let test_dir = unique_temp_dir("orphan_case_b");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        // Main event_queue is EMPTY
        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 0);

        // Create orphan file on disk with records 10..19
        let orphan_path = spill_dir.join("sensor_spill_Security_200_02.db");
        {
            let orphan_conn = Connection::open(&orphan_path).unwrap();
            orphan_conn
                .execute(
                    "CREATE TABLE event_queue (
                        channel TEXT NOT NULL,
                        epoch_id INTEGER NOT NULL,
                        record_id INTEGER NOT NULL,
                        event_id INTEGER NOT NULL,
                        event_timestamp TEXT NOT NULL,
                        status TEXT NOT NULL,
                        batch_id TEXT,
                        retry_count INTEGER NOT NULL,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (channel, epoch_id, record_id)
                    )",
                    [],
                )
                .unwrap();

            for i in 10..=19 {
                orphan_conn.execute(
                    "INSERT INTO event_queue VALUES ('Security', 1, ?1, 4624, '2026-11-24T12:00:00Z', 'QUEUED', NULL, 0, '{\"sample\":\"event\"}', datetime('now'))",
                    [i],
                ).unwrap();
            }
        }

        assert!(orphan_path.exists());

        // Run reconciler
        let report = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(
            report.orphans_recovered, 1,
            "Orphan partition must be recovered into manifest as SEALED"
        );
        assert_eq!(report.orphans_deleted, 0);

        // Verify orphan file remains on disk
        assert!(orphan_path.exists());

        // Verify manifest now has a SEALED partition row
        let (count, first_id, last_id, status, sha): (i64, i64, i64, String, String) = store
            .connection()
            .query_row(
                "SELECT event_count, first_record_id, last_record_id, status, sha256
                 FROM spill_manifest WHERE channel = 'Security' AND epoch_id = 1",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();

        assert_eq!(count, 10);
        assert_eq!(first_id, 10);
        assert_eq!(last_id, 19);
        assert_eq!(status, "SEALED");
        assert_eq!(sha, compute_file_sha256(&orphan_path).unwrap());
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_reconciler_corrupt_orphan_quarantined() {
    let test_dir = unique_temp_dir("corrupt_orphan");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        // Create a 0-byte orphan DB file and a garbage byte orphan DB file
        let bad1 = spill_dir.join("sensor_spill_empty.db");
        File::create(&bad1).unwrap();

        let bad2 = spill_dir.join("sensor_spill_garbage.db");
        let mut f2 = File::create(&bad2).unwrap();
        f2.write_all(b"NOT_A_VALID_SQLITE_HEADER").unwrap();

        // Run reconciler
        let report = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(report.corrupted_quarantined, 2);

        // Verify bad files were moved out of spill_dir into spill_dir/corrupt/
        assert!(!bad1.exists());
        assert!(!bad2.exists());
        assert!(
            spill_dir
                .join("corrupt")
                .join("sensor_spill_empty.db")
                .exists()
        );
        assert!(
            spill_dir
                .join("corrupt")
                .join("sensor_spill_garbage.db")
                .exists()
        );
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_missing_sealed_partition_lost_partition_accounting() {
    // Definitive test for Sections 3.D & 4.E:
    // If a SEALED partition file is deleted/missing from disk, the reconciler detects it:
    // 1. Marks partition ABANDONED_AUDITED
    // 2. Records span in record_gaps
    // 3. Persists critical LOST_PARTITION alert into pending_system_alerts
    // 4. Watermarks advance contiguously across the gap without deadlocking!
    let test_dir = unique_temp_dir("missing_partition");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        for i in 1..=20 {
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

        // Spill all 20 events into a partition
        let spill_res =
            create_cold_spill_partition(store.connection_mut(), &spill_dir, "Security", 50)
                .unwrap()
                .unwrap();
        let partition_file = PathBuf::from(&spill_res.file_path);
        assert!(partition_file.exists());

        // Catastrophic destruction: delete the partition file from disk!
        fs::remove_file(&partition_file).unwrap();
        assert!(!partition_file.exists());

        // Run reconciler pass
        let report = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(report.lost_partitions_audited, 1);

        // Verify manifest status updated to ABANDONED_AUDITED
        let part = get_spill_partition(store.connection(), &spill_res.partition_id)
            .unwrap()
            .unwrap();
        assert_eq!(part.status, "ABANDONED_AUDITED");

        // Verify record_gaps table has the missing span [1, 20]
        let (start, end, count, reason): (i64, i64, i64, String) = store
            .connection()
            .query_row(
                "SELECT gap_start_record, gap_end_record, missing_count, gap_reason
                 FROM record_gaps WHERE channel = 'Security' AND epoch_id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();

        assert_eq!(start, 1);
        assert_eq!(end, 20);
        assert_eq!(count, 20);
        assert!(reason.contains("LOST_PARTITION"));

        // Verify emergency alert persisted in pending_system_alerts
        assert_eq!(count_pending_alerts(store.connection()).unwrap(), 1);
        let alerts = get_pending_alerts(store.connection(), 10).unwrap();
        assert_eq!(alerts[0].alert_type, "LOST_PARTITION");

        // Now verify watermarks can advance over the audited gap:
        // Commit record 21
        let ev21 = sample_normalized_event("Security", 21, 4624);
        let wm21 = store
            .commit_disposition(
                "Security",
                1,
                21,
                Some(4624),
                None,
                TerminalDisposition::Queued(&ev21),
            )
            .unwrap();

        // W_accounting advanced past the lost partition to 21!
        assert_eq!(wm21.collection, 21);
        assert_eq!(wm21.accounting, 21);

        // Acknowledge record 21 -> W_delivery advances past the lost partition directly to 21!
        let wm_ack21 = store.acknowledge_records("Security", 1, &[21]).unwrap();
        assert_eq!(wm_ack21.delivery, 21);
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_spill_partition_draining_lifecycle() {
    let test_dir = unique_temp_dir("drain_spill");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");

    {
        let mut store = QueueStore::open(&db_path).unwrap();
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

        let spill_res =
            create_cold_spill_partition(store.connection_mut(), &spill_dir, "Security", 10)
                .unwrap()
                .unwrap();

        assert_eq!(spill_res.status, "SEALED");

        // Forwarder drains the partition over network
        let updated = mark_partition_drained(store.connection(), &spill_res.partition_id).unwrap();
        assert!(updated);

        let part = get_spill_partition(store.connection(), &spill_res.partition_id)
            .unwrap()
            .unwrap();
        assert_eq!(part.status, "DRAINED");
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_crash_before_or_during_spill_copy_active_queue_preserved() {
    // Crash scenario: A crash occurred while copying rows to the standalone spill DB.
    // The manifest has status 'PREPARING', and the partition file on disk is partial/corrupt.
    // CRITICAL INVARIANT: The original rows in main.event_queue were NEVER touched!
    // Reconciler MUST delete the partial partition file, clean up manifest, and preserve main.event_queue.
    let test_dir = unique_temp_dir("crash_mid_copy");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        // Enqueue 10 events into main.event_queue
        for i in 1..=10 {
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
        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 10);

        // Simulate crash mid-copy:
        // 1. Manifest row inserted as PREPARING
        let part_file = spill_dir.join("sensor_spill_partial.db");
        store
            .connection()
            .execute(
                "INSERT INTO spill_manifest (
                    partition_id, channel, epoch_id, file_path, event_count,
                    first_record_id, last_record_id, sha256, status, created_at
                 ) VALUES ('part_prep_1', 'Security', 1, ?1, 10, 1, 10, NULL, 'PREPARING', datetime('now'))",
                [part_file.to_string_lossy().to_string()],
            )
            .unwrap();

        // 2. Partial file on disk with only 3 records
        {
            let partial_conn = Connection::open(&part_file).unwrap();
            partial_conn
                .execute(
                    "CREATE TABLE event_queue (
                        channel TEXT NOT NULL, epoch_id INTEGER NOT NULL, record_id INTEGER NOT NULL,
                        event_id INTEGER NOT NULL, event_timestamp TEXT NOT NULL, status TEXT NOT NULL,
                        batch_id TEXT, retry_count INTEGER NOT NULL, payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL, PRIMARY KEY (channel, epoch_id, record_id)
                    )",
                    [],
                )
                .unwrap();
            for i in 1..=3 {
                partial_conn.execute(
                    "INSERT INTO event_queue VALUES ('Security', 1, ?1, 4624, '2026-11-24T12:00:00Z', 'QUEUED', NULL, 0, '{}', datetime('now'))",
                    [i],
                ).unwrap();
            }
        }
        assert!(part_file.exists());

        // Run reconciler pass (simulating sensor startup recovery)
        let report = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(
            report.orphans_deleted, 1,
            "Partial unfinalized partition must be deleted"
        );

        // Verify partial file was removed from disk
        assert!(!part_file.exists());

        // Verify manifest row was cleaned up
        let part_lookup = get_spill_partition(store.connection(), "part_prep_1").unwrap();
        assert!(part_lookup.is_none());

        // CRITICAL: Verify all 10 records remain 100% intact in main.event_queue
        assert_eq!(
            store.queue_count("Security", Some(1)).unwrap(),
            10,
            "Active queue records must be completely preserved"
        );
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_crash_after_spill_finalization_reconciler_completes_atomic_transfer() {
    // Crash scenario: Spill partition was completely written, validated, closed, and SHA-256 calculated.
    // Manifest row was committed as 'FINALIZED' in main.db.
    // Crash occurred BEFORE Step 7 transfer transaction deleted active queue rows.
    // Reconciler on startup MUST:
    // 1. Verify spill partition integrity and SHA-256 on disk.
    // 2. Execute atomic transfer in main.db (delete active rows, mark manifest SEALED).
    // 3. Guarantee zero data loss and zero duplicate records!
    let test_dir = unique_temp_dir("crash_finalized");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        for i in 1..=15 {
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
        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 15);

        // Manually create valid standalone spill database with records 1..15
        let part_file = spill_dir.join("sensor_spill_finalized_test.db");
        {
            let part_conn = Connection::open(&part_file).unwrap();
            part_conn
                .execute(
                    "CREATE TABLE event_queue (
                        channel TEXT NOT NULL, epoch_id INTEGER NOT NULL, record_id INTEGER NOT NULL,
                        event_id INTEGER NOT NULL, event_timestamp TEXT NOT NULL, status TEXT NOT NULL,
                        batch_id TEXT, retry_count INTEGER NOT NULL, payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL, PRIMARY KEY (channel, epoch_id, record_id)
                    )",
                    [],
                )
                .unwrap();
            for i in 1..=15 {
                part_conn.execute(
                    "INSERT INTO event_queue VALUES ('Security', 1, ?1, 4624, '2026-11-24T12:00:00Z', 'QUEUED', NULL, 0, '{\"sample\":\"event\"}', datetime('now'))",
                    [i],
                ).unwrap();
            }
        }
        let sha256 = compute_file_sha256(&part_file).unwrap();

        // Commit manifest row as FINALIZED
        store.connection().execute(
            "INSERT INTO spill_manifest (
                partition_id, channel, epoch_id, file_path, event_count,
                first_record_id, last_record_id, sha256, status, created_at
             ) VALUES ('part_fin_1', 'Security', 1, ?1, 15, 1, 15, ?2, 'FINALIZED', datetime('now'))",
            params![part_file.to_string_lossy().to_string(), sha256],
        ).unwrap();

        // At this point:
        // Records 1..15 exist in main.event_queue AND in the finalized spill file.
        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 15);

        // Run reconciler pass
        let report = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(
            report.pending_sealed, 1,
            "Finalized partition must be sealed during recovery"
        );

        // Verify manifest transitioned to SEALED
        let part = get_spill_partition(store.connection(), "part_fin_1")
            .unwrap()
            .unwrap();
        assert_eq!(part.status, "SEALED");
        assert_eq!(part.sha256.as_deref(), Some(sha256.as_str()));

        // Verify active queue in main.db had rows cleanly deleted (transfer complete)
        assert_eq!(
            store.queue_count("Security", Some(1)).unwrap(),
            0,
            "Active queue rows must be cleanly removed after sealed transfer"
        );

        // Verify all 15 events can be read from the sealed partition
        let events = read_spill_events(&part_file).unwrap();
        assert_eq!(events.len(), 15);
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_crash_after_ownership_intent_with_corrupt_spill_active_queue_preserved() {
    // Crash scenario: Manifest was marked FINALIZED, but the spill file on disk
    // was corrupted or tampered with before transfer completed.
    // INVARIANT: Because active queue NEVER deleted its rows, NO DATA IS LOST!
    // Reconciler detects corruption, quarantines bad file, removes manifest row,
    // and preserves active queue.
    let test_dir = unique_temp_dir("crash_corrupt_finalized");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        for i in 1..=8 {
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
        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 8);

        // Create corrupt file on disk
        let part_file = spill_dir.join("sensor_spill_corrupt_fin.db");
        {
            let mut f = File::create(&part_file).unwrap();
            f.write_all(b"CORRUPT_DATABASE_BYTES").unwrap();
        }

        // Insert FINALIZED manifest row
        store.connection().execute(
            "INSERT INTO spill_manifest (
                partition_id, channel, epoch_id, file_path, event_count,
                first_record_id, last_record_id, sha256, status, created_at
             ) VALUES ('part_corrupt_1', 'Security', 1, ?1, 8, 1, 8, 'fake_sha', 'FINALIZED', datetime('now'))",
            [part_file.to_string_lossy().to_string()],
        ).unwrap();

        // Run reconciler pass
        let report = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(report.corrupted_quarantined, 1);

        // Corrupt file moved to corrupt/ folder
        assert!(!part_file.exists());
        assert!(
            spill_dir
                .join("corrupt")
                .join("sensor_spill_corrupt_fin.db")
                .exists()
        );

        // Manifest row cleaned up
        assert!(
            get_spill_partition(store.connection(), "part_corrupt_1")
                .unwrap()
                .is_none()
        );

        // CRITICAL: Active queue STILL has all 8 original events untouched!
        assert_eq!(
            store.queue_count("Security", Some(1)).unwrap(),
            8,
            "Original active queue rows must be completely preserved when spill file is corrupt"
        );
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_simulated_rollback_during_source_cleanup_reconciler_recovers() {
    // Simulates an error/rollback during Step 7 local transfer transaction in main.db:
    // The transaction aborts: active queue retains records, manifest remains FINALIZED.
    // On restart, the reconciler discovers the FINALIZED entry and re-executes the transfer cleanly.
    let test_dir = unique_temp_dir("rollback_cleanup");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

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

        // Create standalone partition
        let part_file = spill_dir.join("sensor_spill_rb_test.db");
        {
            let part_conn = Connection::open(&part_file).unwrap();
            part_conn
                .execute(
                    "CREATE TABLE event_queue (
                    channel TEXT NOT NULL, epoch_id INTEGER NOT NULL, record_id INTEGER NOT NULL,
                    event_id INTEGER NOT NULL, event_timestamp TEXT NOT NULL, status TEXT NOT NULL,
                    batch_id TEXT, retry_count INTEGER NOT NULL, payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL, PRIMARY KEY (channel, epoch_id, record_id)
                )",
                    [],
                )
                .unwrap();
            for i in 1..=5 {
                part_conn.execute(
                    "INSERT INTO event_queue VALUES ('Security', 1, ?1, 4624, '2026-11-24T12:00:00Z', 'QUEUED', NULL, 0, '{}', datetime('now'))",
                    [i],
                ).unwrap();
            }
        }
        let sha256 = compute_file_sha256(&part_file).unwrap();

        // Mark FINALIZED
        store
            .connection()
            .execute(
                "INSERT INTO spill_manifest (
                partition_id, channel, epoch_id, file_path, event_count,
                first_record_id, last_record_id, sha256, status, created_at
             ) VALUES ('part_rb_1', 'Security', 1, ?1, 5, 1, 5, ?2, 'FINALIZED', datetime('now'))",
                params![part_file.to_string_lossy().to_string(), sha256],
            )
            .unwrap();

        // Simulate aborted transaction in main.db (e.g. simulated connection drop mid-cleanup)
        {
            let tx = store.connection_mut().transaction().unwrap();
            tx.execute("DELETE FROM event_queue WHERE record_id = 1", [])
                .unwrap();
            // Explicitly drop without committing -> simulated transaction rollback!
            drop(tx);
        }

        // Active queue still has all 5 records
        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 5);

        // Run reconciler pass on restart
        let report = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(report.pending_sealed, 1);

        // Sealed successfully
        let part = get_spill_partition(store.connection(), "part_rb_1")
            .unwrap()
            .unwrap();
        assert_eq!(part.status, "SEALED");
        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 0);
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_restart_recovery_across_all_spill_transitions() {
    // Tests deterministic state recovery across the entire spill lifecycle:
    // 1. PREPARING -> cleaned up safely if interrupted.
    // 2. FINALIZED -> atomically advanced to SEALED if valid, or cleaned up if invalid.
    // 3. SEALED -> verified and preserved for FIFO draining.
    // 4. DRAINED -> ignored by reconciler.
    let test_dir = unique_temp_dir("lifecycle_transitions");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        // A. Sealed partition
        let p1 = spill_dir.join("part1.db");
        {
            let c = Connection::open(&p1).unwrap();
            c.execute("CREATE TABLE event_queue (channel TEXT, epoch_id INTEGER, record_id INTEGER, PRIMARY KEY (channel, epoch_id, record_id))", []).unwrap();
        }
        let sha1 = compute_file_sha256(&p1).unwrap();
        store.connection().execute(
            "INSERT INTO spill_manifest VALUES ('p1', 'Security', 1, ?1, 1, 1, 1, ?2, 'SEALED', datetime('now'))",
            params![p1.to_string_lossy().to_string(), sha1],
        ).unwrap();

        // B. Drained partition
        let p2 = spill_dir.join("part2.db");
        store.connection().execute(
            "INSERT INTO spill_manifest VALUES ('p2', 'Security', 1, ?1, 1, 2, 2, 'sha2', 'DRAINED', datetime('now'))",
            params![p2.to_string_lossy().to_string()],
        ).unwrap();

        // Run reconciler pass
        let report = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(report.sealed_verified, 1);
        assert_eq!(report.orphans_deleted, 0);
        assert_eq!(report.orphans_recovered, 0);
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_spill_validation_fails_on_single_payload_field_mismatch() {
    let test_dir = unique_temp_dir("val_payload_mismatch");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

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

        // Transition rows to RESERVED_FOR_SPILL
        store
            .connection()
            .execute(
                "UPDATE event_queue SET status = 'RESERVED_FOR_SPILL' WHERE channel = 'Security' AND epoch_id = 1",
                [],
            )
            .unwrap();

        // Attach partition database
        let spill_file = spill_dir.join("spill_tampered_payload.db");
        let norm_path = spill_file.to_string_lossy().replace('\\', "/");
        store
            .connection()
            .execute(
                &format!("ATTACH DATABASE '{}' AS spill_part", norm_path),
                [],
            )
            .unwrap();

        store
            .connection()
            .execute(
                "CREATE TABLE spill_part.event_queue (
                    channel TEXT NOT NULL, epoch_id INTEGER NOT NULL, record_id INTEGER NOT NULL,
                    event_id INTEGER NOT NULL, event_timestamp TEXT NOT NULL, status TEXT NOT NULL,
                    batch_id TEXT, retry_count INTEGER NOT NULL, payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL, PRIMARY KEY (channel, epoch_id, record_id)
                )",
                [],
            )
            .unwrap();

        // Copy events
        store
            .connection()
            .execute(
                "INSERT INTO spill_part.event_queue (
                    channel, epoch_id, record_id, event_id, event_timestamp,
                    status, batch_id, retry_count, payload_json, created_at
                 ) SELECT channel, epoch_id, record_id, event_id, event_timestamp,
                          'QUEUED', batch_id, retry_count, payload_json, created_at
                 FROM main.event_queue",
                [],
            )
            .unwrap();

        // Mutate a single payload field on record_id = 3
        store
            .connection()
            .execute(
                "UPDATE spill_part.event_queue
                 SET payload_json = '{\"tampered\": true}'
                 WHERE record_id = 3",
                [],
            )
            .unwrap();

        // Validation MUST fail due to EXCEPT discrepancy
        let val_res =
            validate_spill_partition_integrity(store.connection(), "Security", 1, 1, 5, 5);
        assert!(
            val_res.is_err(),
            "Deterministic validation must reject payload mismatch"
        );

        // Detach database
        store
            .connection()
            .execute("DETACH DATABASE spill_part", [])
            .unwrap();

        // Revert reservation back to QUEUED
        store
            .connection()
            .execute(
                "UPDATE event_queue SET status = 'QUEUED' WHERE status = 'RESERVED_FOR_SPILL'",
                [],
            )
            .unwrap();

        // Verify all 5 original events remain intact with original payload in active queue
        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 5);
        let orig_payload: String = store
            .connection()
            .query_row(
                "SELECT payload_json FROM event_queue WHERE record_id = 3",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(orig_payload.contains("SEC-TEST-NODE"));
        assert!(!orig_payload.contains("tampered"));
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_spill_validation_fails_on_missing_record_in_spill() {
    let test_dir = unique_temp_dir("val_missing_record");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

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

        store
            .connection()
            .execute(
                "UPDATE event_queue SET status = 'RESERVED_FOR_SPILL' WHERE channel = 'Security' AND epoch_id = 1",
                [],
            )
            .unwrap();

        let spill_file = spill_dir.join("spill_missing_row.db");
        let norm_path = spill_file.to_string_lossy().replace('\\', "/");
        store
            .connection()
            .execute(
                &format!("ATTACH DATABASE '{}' AS spill_part", norm_path),
                [],
            )
            .unwrap();

        store
            .connection()
            .execute(
                "CREATE TABLE spill_part.event_queue (
                    channel TEXT NOT NULL, epoch_id INTEGER NOT NULL, record_id INTEGER NOT NULL,
                    event_id INTEGER NOT NULL, event_timestamp TEXT NOT NULL, status TEXT NOT NULL,
                    batch_id TEXT, retry_count INTEGER NOT NULL, payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL, PRIMARY KEY (channel, epoch_id, record_id)
                )",
                [],
            )
            .unwrap();

        // Copy only 4 of the 5 events (skip record_id = 4)
        store
            .connection()
            .execute(
                "INSERT INTO spill_part.event_queue (
                    channel, epoch_id, record_id, event_id, event_timestamp,
                    status, batch_id, retry_count, payload_json, created_at
                 ) SELECT channel, epoch_id, record_id, event_id, event_timestamp,
                          'QUEUED', batch_id, retry_count, payload_json, created_at
                 FROM main.event_queue
                 WHERE record_id != 4",
                [],
            )
            .unwrap();

        // Validation MUST fail because count is 4 instead of 5
        let val_res =
            validate_spill_partition_integrity(store.connection(), "Security", 1, 1, 5, 5);
        assert!(
            val_res.is_err(),
            "Deterministic validation must reject missing row in spill"
        );

        store
            .connection()
            .execute("DETACH DATABASE spill_part", [])
            .unwrap();
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_spill_validation_fails_on_duplicate_record_in_spill() {
    let test_dir = unique_temp_dir("val_duplicate_record");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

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

        store
            .connection()
            .execute(
                "UPDATE event_queue SET status = 'RESERVED_FOR_SPILL' WHERE channel = 'Security' AND epoch_id = 1",
                [],
            )
            .unwrap();

        let spill_file = spill_dir.join("spill_extra_row.db");
        let norm_path = spill_file.to_string_lossy().replace('\\', "/");
        store
            .connection()
            .execute(
                &format!("ATTACH DATABASE '{}' AS spill_part", norm_path),
                [],
            )
            .unwrap();

        store
            .connection()
            .execute(
                "CREATE TABLE spill_part.event_queue (
                    channel TEXT NOT NULL, epoch_id INTEGER NOT NULL, record_id INTEGER NOT NULL,
                    event_id INTEGER NOT NULL, event_timestamp TEXT NOT NULL, status TEXT NOT NULL,
                    batch_id TEXT, retry_count INTEGER NOT NULL, payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL, PRIMARY KEY (channel, epoch_id, record_id)
                )",
                [],
            )
            .unwrap();

        // Copy all 5 events
        store
            .connection()
            .execute(
                "INSERT INTO spill_part.event_queue (
                    channel, epoch_id, record_id, event_id, event_timestamp,
                    status, batch_id, retry_count, payload_json, created_at
                 ) SELECT channel, epoch_id, record_id, event_id, event_timestamp,
                          'QUEUED', batch_id, retry_count, payload_json, created_at
                 FROM main.event_queue",
                [],
            )
            .unwrap();

        // Insert an extra 6th record in spill partition
        store
            .connection()
            .execute(
                "INSERT INTO spill_part.event_queue VALUES (
                    'Security', 1, 99, 4624, '2026-11-24T12:00:00Z', 'QUEUED', NULL, 0, '{}', '2026-11-24T12:00:00Z'
                )",
                [],
            )
            .unwrap();

        // Validation MUST fail because count is 6 instead of 5
        let val_res =
            validate_spill_partition_integrity(store.connection(), "Security", 1, 1, 5, 5);
        assert!(
            val_res.is_err(),
            "Deterministic validation must reject unexpected row count in spill"
        );

        store
            .connection()
            .execute("DETACH DATABASE spill_part", [])
            .unwrap();
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_concurrent_forwarder_isolation_during_spill_reservation() {
    let test_dir = unique_temp_dir("forwarder_isolation");
    let db_path = test_dir.join("main.db");

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        // Insert 10 events
        for i in 1..=10 {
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

        // Simulate spill reserving records 1..=5
        let reserved_count = store
            .connection()
            .execute(
                "UPDATE event_queue
                 SET status = 'RESERVED_FOR_SPILL'
                 WHERE channel = 'Security' AND epoch_id = 1 AND record_id >= 1 AND record_id <= 5",
                [],
            )
            .unwrap();
        assert_eq!(reserved_count, 5);

        // Simulate forwarder worker querying for next available QUEUED records
        let available_for_dispatch: Vec<i64> = {
            let mut stmt = store
                .connection()
                .prepare(
                    "SELECT record_id FROM event_queue
                     WHERE channel = 'Security' AND status = 'QUEUED'
                     ORDER BY record_id ASC LIMIT 5",
                )
                .unwrap();
            stmt.query_map([], |row| row.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };

        // The forwarder MUST only see records 6..=10. The reserved records 1..=5 are 100% isolated!
        assert_eq!(available_for_dispatch, vec![6, 7, 8, 9, 10]);

        // Forwarder dispatches batch and sets them to IN_FLIGHT
        store
            .connection()
            .execute(
                "UPDATE event_queue
                 SET status = 'IN_FLIGHT', batch_id = 'batch-fwd-01'
                 WHERE record_id IN (6, 7, 8, 9, 10)",
                [],
            )
            .unwrap();

        // Simulate spill completing transfer: deletes only RESERVED_FOR_SPILL records
        let deleted_spill = store
            .connection()
            .execute(
                "DELETE FROM event_queue WHERE status = 'RESERVED_FOR_SPILL'",
                [],
            )
            .unwrap();
        assert_eq!(deleted_spill, 5);

        // Verify forwarder's in-flight records 6..=10 were completely untouched by spill deletion
        let in_flight_count: usize = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM event_queue WHERE status = 'IN_FLIGHT'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(in_flight_count, 5);

        // Reconnect/restart: reset in-flight records back to QUEUED
        store.reset_in_flight_records("Security").unwrap();
        assert_eq!(store.queue_count("Security", Some(1)).unwrap(), 5);
    }

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_spill_preserves_interleaved_in_flight_record() {
    let test_dir = unique_temp_dir("interleaved_in_flight");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();
    let mut store = QueueStore::open(&db_path).unwrap();
    store.begin_epoch("Security", 1, 1).unwrap();
    for id in 1..=3 {
        let event = sample_normalized_event("Security", id, 4624);
        store
            .commit_disposition(
                "Security",
                1,
                id,
                Some(4624),
                None,
                TerminalDisposition::Queued(&event),
            )
            .unwrap();
    }
    store.connection().execute(
        "UPDATE event_queue SET status = 'IN_FLIGHT' WHERE channel = 'Security' AND epoch_id = 1 AND record_id = 2",
        [],
    ).unwrap();

    let spill = create_cold_spill_partition(store.connection_mut(), &spill_dir, "Security", 2)
        .unwrap()
        .expect("queued records should spill");
    assert_eq!(spill.event_count, 2);
    assert_eq!(store.connection().query_row(
        "SELECT status FROM event_queue WHERE channel = 'Security' AND epoch_id = 1 AND record_id = 2",
        [],
        |row| row.get::<_, String>(0),
    ).unwrap(), "IN_FLIGHT");
    assert_eq!(
        read_spill_events(Path::new(&spill.file_path))
            .unwrap()
            .len(),
        2
    );
    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_reconciler_idempotency_repeated_execution() {
    let test_dir = unique_temp_dir("reconciler_idempotency");
    let db_path = test_dir.join("main.db");
    let spill_dir = test_dir.join("spill");
    fs::create_dir_all(&spill_dir).unwrap();

    {
        let mut store = QueueStore::open(&db_path).unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        // 1. Valid sealed partition on disk
        let p_valid = spill_dir.join("part_valid.db");
        {
            let c = Connection::open(&p_valid).unwrap();
            c.execute(
                "CREATE TABLE event_queue (channel TEXT, epoch_id INTEGER, record_id INTEGER, PRIMARY KEY (channel, epoch_id, record_id))",
                [],
            ).unwrap();
        }
        let sha_valid = compute_file_sha256(&p_valid).unwrap();
        store.connection().execute(
            "INSERT INTO spill_manifest VALUES ('p_valid', 'Security', 1, ?1, 1, 1, 1, ?2, 'SEALED', datetime('now'))",
            params![p_valid.to_string_lossy().to_string(), sha_valid],
        ).unwrap();

        // 2. Missing sealed partition (file intentionally absent to simulate loss)
        let p_missing = spill_dir.join("part_missing.db");
        store.connection().execute(
            "INSERT INTO spill_manifest VALUES ('p_missing', 'Security', 1, ?1, 10, 2, 11, 'dummy_sha', 'SEALED', datetime('now'))",
            params![p_missing.to_string_lossy().to_string()],
        ).unwrap();

        // 3. Drained partition
        let p_drained = spill_dir.join("part_drained.db");
        store.connection().execute(
            "INSERT INTO spill_manifest VALUES ('p_drained', 'Security', 1, ?1, 5, 12, 16, 'sha_dr', 'DRAINED', datetime('now'))",
            params![p_drained.to_string_lossy().to_string()],
        ).unwrap();

        // --- FIRST RECONCILER RUN ---
        let report1 = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(report1.sealed_verified, 1);
        assert_eq!(report1.lost_partitions_audited, 1);

        // Verify 1 gap recorded and 1 alert recorded
        let gaps1: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM record_gaps", [], |r| r.get(0))
            .unwrap();
        assert_eq!(gaps1, 1);
        let alerts1 = count_pending_alerts(store.connection()).unwrap();
        assert_eq!(alerts1, 1);

        // --- SECOND RECONCILER RUN (Idempotency Check) ---
        let report2 = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(report2.sealed_verified, 1);
        assert_eq!(
            report2.lost_partitions_audited, 0,
            "Already abandoned partition must not be treated as newly missing"
        );
        assert_eq!(report2.orphans_recovered, 0);
        assert_eq!(report2.orphans_deleted, 0);

        // Gap count must remain exactly 1 (no duplicate gap insertion)
        let gaps2: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM record_gaps", [], |r| r.get(0))
            .unwrap();
        assert_eq!(gaps2, 1);

        // Alert count must remain exactly 1 (no duplicate alert insertion)
        let alerts2 = count_pending_alerts(store.connection()).unwrap();
        assert_eq!(alerts2, 1);

        // --- THIRD RECONCILER RUN (Continued Idempotency Check) ---
        let report3 = reconcile_orphan_spills(store.connection_mut(), &spill_dir).unwrap();
        assert_eq!(report3.sealed_verified, 1);
        assert_eq!(report3.lost_partitions_audited, 0);

        let gaps3: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM record_gaps", [], |r| r.get(0))
            .unwrap();
        assert_eq!(gaps3, 1);
        let alerts3 = count_pending_alerts(store.connection()).unwrap();
        assert_eq!(alerts3, 1);
    }

    let _ = fs::remove_dir_all(&test_dir);
}
