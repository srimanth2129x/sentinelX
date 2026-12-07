//! Startup orphan-spill discovery and reconciliation.
//!
//! Subsystem owned by `spill-engine`.

use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::schema::now_rfc3339;
use super::spill::{
    compute_file_sha256, generate_partition_id, mark_partition_abandoned_audited, spill_status,
    verify_partition_sha256,
};

/// Summary report produced by the startup spill reconciler pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconciliationReport {
    /// Incomplete orphan partition files deleted because active queue holds the events.
    pub orphans_deleted: usize,
    /// Orphan partition files reconstructed and sealed because events were already removed from active queue.
    pub orphans_recovered: usize,
    /// Corrupted partition files isolated into the `corrupt/` quarantine folder.
    pub corrupted_quarantined: usize,
    /// Missing or destroyed partitions recorded as audited gaps in `record_gaps`.
    pub lost_partitions_audited: usize,
    /// Missing sealed partitions detected on disk during reconciliation pass.
    pub sealed_missing: usize,
    /// Existing sealed partitions whose checksum integrity was confirmed.
    pub sealed_verified: usize,
    /// Unsealed partitions (e.g. crash during seal) that were verified and sealed.
    pub pending_sealed: usize,
}

/// Checks if an SQLite database file is non-empty and passes `PRAGMA quick_check`.
pub fn is_sqlite_db_valid(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    if meta.len() == 0 {
        return false;
    }
    let Ok(conn) = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return false;
    };

    let check: Result<String, _> = conn.query_row("PRAGMA quick_check", [], |row| row.get(0));
    matches!(check, Ok(ref s) if s.eq_ignore_ascii_case("ok"))
}

/// Moves a corrupt database file into `<spill_dir>/corrupt/<filename>`.
pub fn quarantine_corrupt_file(file_path: &Path, spill_dir: &Path) -> std::io::Result<PathBuf> {
    let corrupt_dir = spill_dir.join("corrupt");
    std::fs::create_dir_all(&corrupt_dir)?;
    let filename = file_path
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_else(|| "corrupt_unknown.db".to_string());
    let dest = corrupt_dir.join(&filename);
    let _ = std::fs::rename(file_path, &dest);
    Ok(dest)
}

struct OrphanMeta {
    channel: String,
    epoch_id: i64,
    min_id: i64,
    max_id: i64,
    count: i64,
}

/// Reconciles all cold-spill partitions on disk with the SQLite `spill_manifest` table.
///
/// Executes upon sensor startup before collection begins:
/// 1. Discovers orphan `.db` files not present in `spill_manifest`.
///    - If rows exist in `main.event_queue`: deletes orphan file (crash occurred before active queue deletion).
///    - If rows DO NOT exist in `main.event_queue`: reconstructs metadata, verifies standalone SHA-256, and seals partition.
/// 2. Verifies integrity of manifested partitions:
///    - If partition missing on disk: marks `ABANDONED_AUDITED`, records span in `record_gaps`, and persists alert.
///    - If partition corrupt: quarantines file, marks `ABANDONED_AUDITED`, records span in `record_gaps`, and persists alert.
///    - If pending seal: verifies `PRAGMA quick_check`, computes SHA-256, and seals partition.
///    - If sealed: confirms SHA-256 matches manifest.
pub fn reconcile_orphan_spills(
    conn: &mut Connection,
    spill_dir: &Path,
) -> rusqlite::Result<ReconciliationReport> {
    let mut report = ReconciliationReport::default();

    if !spill_dir.exists() {
        return Ok(report);
    }

    // 1. Gather all manifested file paths
    struct ManifestEntry {
        partition_id: String,
        channel: String,
        epoch_id: i64,
        file_path: String,
        event_count: i64,
        first_record_id: i64,
        last_record_id: i64,
        sha256: Option<String>,
        status: String,
    }

    let (manifested_paths, active_manifest_entries) = {
        let mut stmt = conn.prepare(
            "SELECT partition_id, channel, epoch_id, file_path, event_count,
                    first_record_id, last_record_id, sha256, status
             FROM spill_manifest",
        )?;

        let manifest_rows = stmt.query_map([], |row| {
            Ok(ManifestEntry {
                partition_id: row.get(0)?,
                channel: row.get(1)?,
                epoch_id: row.get(2)?,
                file_path: row.get(3)?,
                event_count: row.get(4)?,
                first_record_id: row.get(5)?,
                last_record_id: row.get(6)?,
                sha256: row.get(7)?,
                status: row.get(8)?,
            })
        })?;

        let mut paths = HashSet::new();
        let mut entries = Vec::new();

        for entry in manifest_rows {
            let entry = entry?;
            let canonical_str = Path::new(&entry.file_path)
                .to_string_lossy()
                .to_string()
                .replace('\\', "/");
            paths.insert(canonical_str);
            entries.push(entry);
        }

        (paths, entries)
    };

    // 2. Discover on-disk files in spill_dir (ignoring 'corrupt' subfolder)
    let dir_entries = std::fs::read_dir(spill_dir)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;

    for entry in dir_entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }

        let is_db = path
            .extension()
            .map(|ext| ext.eq_ignore_ascii_case("db"))
            .unwrap_or(false);
        if !is_db {
            continue;
        }

        let path_str = path.to_string_lossy().to_string();
        let canonical_str = path_str.replace('\\', "/");

        // If file is not in spill_manifest, it is an orphan!
        if !manifested_paths.contains(&canonical_str) {
            // Check file validity
            if !is_sqlite_db_valid(&path) {
                let _ = quarantine_corrupt_file(&path, spill_dir);
                report.corrupted_quarantined += 1;
                continue;
            }

            // Inspect contents of orphan partition
            let orphan_res: rusqlite::Result<Option<OrphanMeta>> = {
                let orphan_conn = Connection::open_with_flags(
                    &path,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;

                let has_table: bool = orphan_conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='event_queue')",
                    [],
                    |row| row.get(0),
                )?;

                if !has_table {
                    Ok(None)
                } else {
                    orphan_conn
                        .query_row(
                            "SELECT channel, epoch_id, MIN(record_id), MAX(record_id), COUNT(*)
                             FROM event_queue
                             GROUP BY channel, epoch_id
                             LIMIT 1",
                            [],
                            |row| {
                                Ok(Some(OrphanMeta {
                                    channel: row.get(0)?,
                                    epoch_id: row.get(1)?,
                                    min_id: row.get(2)?,
                                    max_id: row.get(3)?,
                                    count: row.get(4)?,
                                }))
                            },
                        )
                        .optional()?
                        .flatten()
                        .map(Some)
                        .ok_or_else(|| rusqlite::Error::QueryReturnedNoRows)
                        .or(Ok(None))
                }
            };

            match orphan_res {
                Ok(Some(meta)) if meta.count > 0 => {
                    // Check if rows are present in main.event_queue
                    let active_matches: usize = conn.query_row(
                        "SELECT COUNT(*) FROM event_queue
                         WHERE channel = ?1 AND epoch_id = ?2
                            AND record_id >= ?3 AND record_id <= ?4
                            ",
                        params![meta.channel, meta.epoch_id, meta.min_id, meta.max_id],
                        |row| row.get(0),
                    )?;

                    // An orphan is disposable only when the active queue contains the
                    // complete partition.  A non-zero range count may include unrelated
                    // IN_FLIGHT/ACKED records and must never destroy the spill file.
                    if active_matches as i64 == meta.count {
                        // Case A: Rows still exist in active queue. Crash was before delete/commit.
                        // Active queue is authoritative -> delete duplicate orphan file.
                        let _ = std::fs::remove_file(&path);
                        report.orphans_deleted += 1;
                    } else {
                        // Case B: Rows were removed from active queue prior to crash.
                        // Reconstruct manifest row as SEALED.
                        let sha = compute_file_sha256(&path).unwrap_or_default();
                        let part_id = generate_partition_id(&meta.channel, meta.epoch_id);
                        let now = now_rfc3339();

                        conn.execute(
                            "INSERT INTO main.spill_manifest (
                                partition_id, channel, epoch_id, file_path, event_count,
                                first_record_id, last_record_id, sha256, status, created_at
                             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'SEALED', ?9)",
                            params![
                                part_id,
                                meta.channel,
                                meta.epoch_id,
                                path_str,
                                meta.count,
                                meta.min_id,
                                meta.max_id,
                                sha,
                                now,
                            ],
                        )?;
                        report.orphans_recovered += 1;
                    }
                }
                _ => {
                    // Empty or invalid table structure
                    let _ = quarantine_corrupt_file(&path, spill_dir);
                    report.corrupted_quarantined += 1;
                }
            }
        }
    }

    // 3. Reconcile manifested partitions against disk
    for entry in active_manifest_entries {
        // Skip terminal drained or already abandoned partitions
        if entry.status == spill_status::DRAINED || entry.status == spill_status::ABANDONED_AUDITED
        {
            continue;
        }

        let file_path = PathBuf::from(&entry.file_path);

        // A. Handle unsealed staging states (PREPARING, FINALIZED, PENDING)
        if entry.status == spill_status::PREPARING
            || entry.status == spill_status::FINALIZED
            || entry.status == spill_status::PENDING
            || entry.status == spill_status::PENDING_SEAL
        {
            let active_matches: usize = conn.query_row(
                "SELECT COUNT(*) FROM main.event_queue
                  WHERE channel = ?1 AND epoch_id = ?2
                    AND record_id >= ?3 AND record_id <= ?4
                    ",
                params![
                    entry.channel,
                    entry.epoch_id,
                    entry.first_record_id,
                    entry.last_record_id
                ],
                |row| row.get(0),
            )?;

            if active_matches as i64 == entry.event_count {
                // Active queue STILL holds the records!
                // If status is FINALIZED and file is valid with matching SHA256 -> complete transfer
                if (entry.status == spill_status::FINALIZED
                    || entry.status == spill_status::PENDING_SEAL)
                    && file_path.exists()
                    && is_sqlite_db_valid(&file_path)
                {
                    let part_count: i64 = match Connection::open_with_flags(
                        &file_path,
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                    ) {
                        Ok(pconn) => pconn
                            .query_row("SELECT COUNT(*) FROM event_queue", [], |r| r.get(0))
                            .unwrap_or(-1),
                        Err(_) => -1,
                    };

                    // Never complete transfer on partial row-count match
                    if part_count == entry.event_count {
                        let sha = compute_file_sha256(&file_path).unwrap_or_default();
                        let matches = match &entry.sha256 {
                            // PENDING_SEAL deliberately has no digest yet.  A valid,
                            // complete partition is sealed by calculating its first
                            // digest; never compare it to the marker string.
                            Some(expected) if expected == "PENDING_SEAL" => !sha.is_empty(),
                            Some(expected) => sha.eq_ignore_ascii_case(expected.trim()),
                            None => !sha.is_empty(),
                        };
                        if matches {
                            let tx = conn.transaction_with_behavior(
                                rusqlite::TransactionBehavior::Immediate,
                            )?;
                            tx.execute(
                                "DELETE FROM main.event_queue
                             WHERE channel = ?1 AND epoch_id = ?2
                                AND record_id >= ?3 AND record_id <= ?4
                                AND status IN ('RESERVED_FOR_SPILL', 'QUEUED')",
                                params![
                                    entry.channel,
                                    entry.epoch_id,
                                    entry.first_record_id,
                                    entry.last_record_id
                                ],
                            )?;
                            tx.execute(
                                "UPDATE main.spill_manifest
                             SET sha256 = ?1, status = 'SEALED'
                             WHERE partition_id = ?2",
                                params![sha, entry.partition_id],
                            )?;
                            tx.commit()?;
                            report.pending_sealed += 1;
                            continue;
                        }
                    }
                }

                // Either PREPARING, or FINALIZED with missing/corrupt file:
                // Active queue is the durable copy. Clean up unfinalized/corrupt file & manifest entry.
                if file_path.exists() {
                    if !is_sqlite_db_valid(&file_path) {
                        let _ = quarantine_corrupt_file(&file_path, spill_dir);
                        report.corrupted_quarantined += 1;
                    } else {
                        let _ = std::fs::remove_file(&file_path);
                    }
                }
                conn.execute(
                    "UPDATE main.event_queue SET status = 'QUEUED'
                     WHERE channel = ?1 AND epoch_id = ?2
                       AND record_id >= ?3 AND record_id <= ?4
                       AND status = 'RESERVED_FOR_SPILL'",
                    params![
                        entry.channel,
                        entry.epoch_id,
                        entry.first_record_id,
                        entry.last_record_id
                    ],
                )?;
                conn.execute(
                    "DELETE FROM main.spill_manifest WHERE partition_id = ?1",
                    [&entry.partition_id],
                )?;
                report.orphans_deleted += 1;
                continue;
            } else {
                // Active queue already removed rows -> partition must exist and be valid!
                if !file_path.exists() {
                    mark_partition_abandoned_audited(
                        conn,
                        &entry.partition_id,
                        "LOST_PARTITION_CATASTROPHIC_EXTERNAL_REMOVAL",
                    )?;
                    report.lost_partitions_audited += 1;
                    continue;
                }
                if !is_sqlite_db_valid(&file_path) {
                    let _ = quarantine_corrupt_file(&file_path, spill_dir);
                    mark_partition_abandoned_audited(
                        conn,
                        &entry.partition_id,
                        "LOST_PARTITION_CORRUPT_DATABASE_FILE",
                    )?;
                    report.corrupted_quarantined += 1;
                    report.lost_partitions_audited += 1;
                    continue;
                }
                let part_count: i64 = match Connection::open_with_flags(
                    &file_path,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                ) {
                    Ok(pconn) => pconn
                        .query_row("SELECT COUNT(*) FROM event_queue", [], |r| r.get(0))
                        .unwrap_or(-1),
                    Err(_) => -1,
                };
                if part_count != entry.event_count {
                    let _ = quarantine_corrupt_file(&file_path, spill_dir);
                    mark_partition_abandoned_audited(
                        conn,
                        &entry.partition_id,
                        "LOST_PARTITION_PARTIAL_ROW_COUNT",
                    )?;
                    report.corrupted_quarantined += 1;
                    report.lost_partitions_audited += 1;
                    continue;
                }
                let sha = match compute_file_sha256(&file_path) {
                    Ok(sha) if !sha.is_empty() => sha,
                    _ => {
                        // A transient read failure must not turn a valid partition
                        // into a sealed manifest with an empty digest.
                        continue;
                    }
                };
                conn.execute(
                    "UPDATE main.spill_manifest SET sha256 = ?1, status = 'SEALED' WHERE partition_id = ?2",
                    params![sha, entry.partition_id],
                )?;
                report.pending_sealed += 1;
                continue;
            }
        }

        // B. Handle SEALED partitions
        if !file_path.exists() {
            // LOST_PARTITION: Catastrophic removal on disk
            mark_partition_abandoned_audited(
                conn,
                &entry.partition_id,
                "LOST_PARTITION_CATASTROPHIC_EXTERNAL_REMOVAL",
            )?;
            report.lost_partitions_audited += 1;
            report.sealed_missing += 1;
            continue;
        }

        if !is_sqlite_db_valid(&file_path) {
            let _ = quarantine_corrupt_file(&file_path, spill_dir);
            mark_partition_abandoned_audited(
                conn,
                &entry.partition_id,
                "LOST_PARTITION_CORRUPT_DATABASE_FILE",
            )?;
            report.corrupted_quarantined += 1;
            report.lost_partitions_audited += 1;
            continue;
        }

        if let Some(expected_sha) = entry.sha256 {
            let matches = verify_partition_sha256(&file_path, &expected_sha).unwrap_or(false);
            if matches {
                report.sealed_verified += 1;
            } else {
                // Hash mismatch! Corrupted file
                let _ = quarantine_corrupt_file(&file_path, spill_dir);
                mark_partition_abandoned_audited(
                    conn,
                    &entry.partition_id,
                    "LOST_PARTITION_SHA256_MISMATCH_TAMPERED",
                )?;
                report.corrupted_quarantined += 1;
                report.lost_partitions_audited += 1;
            }
        } else {
            // Sealed but missing SHA256 -> recompute and store
            let sha = compute_file_sha256(&file_path).unwrap_or_default();
            conn.execute(
                "UPDATE spill_manifest SET sha256 = ?1 WHERE partition_id = ?2",
                params![sha, entry.partition_id],
            )?;
            report.sealed_verified += 1;
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::schema::{configure_pragmas, initialize_schema};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_test_dir() -> PathBuf {
        let mut dir = std::env::temp_dir();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        dir.push(format!("sentinel_reconciler_test_{}", nanos));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_orphan_deleted_when_active_queue_authoritative() {
        let dir = temp_test_dir();
        let main_db = dir.join("main.db");
        let spill_dir = dir.join("spill");
        std::fs::create_dir_all(&spill_dir).unwrap();

        let mut conn = Connection::open(&main_db).unwrap();
        configure_pragmas(&conn).unwrap();
        initialize_schema(&conn).unwrap();

        conn.execute(
            "INSERT INTO channel_epochs (channel, epoch_id, base_record_id, created_at, status)
             VALUES ('Security', 1, 1, '2026-11-24T00:00:00Z', 'ACTIVE')",
            [],
        )
        .unwrap();

        // Active queue has record 1
        conn.execute(
            "INSERT INTO record_dispositions (channel, epoch_id, record_id, event_id, disposition, delivery_state, committed_at)
             VALUES ('Security', 1, 1, 4624, 'QUEUED', 'PENDING', '2026-11-24T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO event_queue (channel, epoch_id, record_id, event_id, event_timestamp, status, payload_json, created_at)
             VALUES ('Security', 1, 1, 4624, '2026-11-24T00:00:00Z', 'QUEUED', '{}', '2026-11-24T00:00:00Z')",
            [],
        )
        .unwrap();

        // Create orphan file on disk that contains record 1 (unmanifested)
        let orphan_file = spill_dir.join("sensor_spill_Security_orphan_1.db");
        {
            let orphan_conn = Connection::open(&orphan_file).unwrap();
            orphan_conn
                .execute(
                    "CREATE TABLE event_queue (
                    channel TEXT, epoch_id INTEGER, record_id INTEGER, event_id INTEGER,
                    event_timestamp TEXT, status TEXT, batch_id TEXT, retry_count INTEGER,
                    payload_json TEXT, created_at TEXT,
                    PRIMARY KEY (channel, epoch_id, record_id)
                 )",
                    [],
                )
                .unwrap();
            orphan_conn.execute(
                "INSERT INTO event_queue (channel, epoch_id, record_id, event_id, event_timestamp, status, payload_json, created_at)
                 VALUES ('Security', 1, 1, 4624, '2026-11-24T00:00:00Z', 'QUEUED', '{}', '2026-11-24T00:00:00Z')",
                [],
            ).unwrap();
        }

        assert!(orphan_file.exists());

        let report = reconcile_orphan_spills(&mut conn, &spill_dir).unwrap();
        assert_eq!(report.orphans_deleted, 1);
        assert!(!orphan_file.exists(), "orphan file should be deleted");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_orphan_recovered_when_active_queue_missing_rows() {
        let dir = temp_test_dir();
        let main_db = dir.join("main.db");
        let spill_dir = dir.join("spill");
        std::fs::create_dir_all(&spill_dir).unwrap();

        let mut conn = Connection::open(&main_db).unwrap();
        configure_pragmas(&conn).unwrap();
        initialize_schema(&conn).unwrap();

        conn.execute(
            "INSERT INTO channel_epochs (channel, epoch_id, base_record_id, created_at, status)
             VALUES ('Security', 1, 1, '2026-11-24T00:00:00Z', 'ACTIVE')",
            [],
        )
        .unwrap();

        // Main queue is EMPTY (records 100-105 were deleted before crash)
        let orphan_file = spill_dir.join("sensor_spill_Security_orphan_recovered.db");
        {
            let orphan_conn = Connection::open(&orphan_file).unwrap();
            orphan_conn
                .execute(
                    "CREATE TABLE event_queue (
                    channel TEXT, epoch_id INTEGER, record_id INTEGER, event_id INTEGER,
                    event_timestamp TEXT, status TEXT, batch_id TEXT, retry_count INTEGER,
                    payload_json TEXT, created_at TEXT,
                    PRIMARY KEY (channel, epoch_id, record_id)
                 )",
                    [],
                )
                .unwrap();
            for r in 100..=105 {
                orphan_conn.execute(
                    "INSERT INTO event_queue (channel, epoch_id, record_id, event_id, event_timestamp, status, payload_json, created_at)
                     VALUES ('Security', 1, ?1, 4624, '2026-11-24T00:00:00Z', 'QUEUED', '{}', '2026-11-24T00:00:00Z')",
                    [r],
                ).unwrap();
            }
        }

        let report = reconcile_orphan_spills(&mut conn, &spill_dir).unwrap();
        assert_eq!(report.orphans_recovered, 1);
        assert!(
            orphan_file.exists(),
            "orphan file should remain as it was sealed"
        );

        let manifest_count: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM spill_manifest WHERE status = 'SEALED'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(manifest_count, 1);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_lost_partition_audited_on_startup() {
        let dir = temp_test_dir();
        let main_db = dir.join("main.db");
        let spill_dir = dir.join("spill");
        std::fs::create_dir_all(&spill_dir).unwrap();

        let mut conn = Connection::open(&main_db).unwrap();
        configure_pragmas(&conn).unwrap();
        initialize_schema(&conn).unwrap();

        conn.execute(
            "INSERT INTO channel_epochs (channel, epoch_id, base_record_id, created_at, status)
             VALUES ('Security', 1, 1, '2026-11-24T00:00:00Z', 'ACTIVE')",
            [],
        )
        .unwrap();

        // Manifest points to missing file
        let missing_path = spill_dir.join("non_existent_part.db");
        conn.execute(
            "INSERT INTO spill_manifest (partition_id, channel, epoch_id, file_path, event_count, first_record_id, last_record_id, sha256, status, created_at)
             VALUES ('part_missing_99', 'Security', 1, ?1, 50, 100, 149, 'abc', 'SEALED', '2026-11-24T00:00:00Z')",
            [missing_path.to_string_lossy().to_string()],
        )
        .unwrap();

        let report = reconcile_orphan_spills(&mut conn, &spill_dir).unwrap();
        assert_eq!(report.lost_partitions_audited, 1);

        // Manifest must be ABANDONED_AUDITED
        let status: String = conn
            .query_row(
                "SELECT status FROM spill_manifest WHERE partition_id = 'part_missing_99'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status, spill_status::ABANDONED_AUDITED);

        // Gap must exist in record_gaps
        let gap_count: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM record_gaps WHERE channel = 'Security' AND gap_start_record = 100 AND gap_end_record = 149",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(gap_count, 1);

        // Alert must exist
        let alert_count: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM pending_system_alerts WHERE alert_type = 'LOST_PARTITION'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(alert_count, 1);

        let _ = std::fs::remove_dir_all(dir);
    }
}
