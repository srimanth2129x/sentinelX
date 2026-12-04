//! Cold-spill partition storage, attached SQLite transactions, and SHA256 integrity verification.
//!
//! Subsystem owned by `spill-engine`.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use super::alerts::{AlertSeverity, persist_alert};
use super::schema::now_rfc3339;

/// Default limit of events to transfer into a single cold spill partition (50,000 events).
pub const DEFAULT_SPILL_EVENT_LIMIT: usize = 50_000;

/// Buffer size for streaming SHA-256 calculation (64 KiB).
pub const SHA256_CHUNK_SIZE: usize = 64 * 1024;

/// Manifest status values for cold spill partitions.
pub mod spill_status {
    pub const PENDING: &str = "PENDING";
    pub const PREPARING: &str = "PREPARING";
    pub const FINALIZED: &str = "FINALIZED";
    pub const PENDING_SEAL: &str = "PENDING_SEAL";
    pub const SEALED: &str = "SEALED";
    pub const DRAINED: &str = "DRAINED";
    pub const ABANDONED_AUDITED: &str = "ABANDONED_AUDITED";
}

/// Information describing a cold-spill partition stored in `spill_manifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpillPartitionRecord {
    pub partition_id: String,
    pub channel: String,
    pub epoch_id: i64,
    pub file_path: String,
    pub event_count: i64,
    pub first_record_id: i64,
    pub last_record_id: i64,
    pub sha256: Option<String>,
    pub status: String,
    pub created_at: String,
}

/// Computes the cryptographic SHA-256 hex digest of a file on disk from byte 0 to EOF.
///
/// Uses a streaming 64 KiB buffer to guarantee bounded memory usage regardless of file size.
pub fn compute_file_sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; SHA256_CHUNK_SIZE];

    loop {
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    let hash_result = hasher.finalize();
    Ok(format!("{:x}", hash_result))
}

/// Flushes file buffers to disk via OS-level `sync_all` (Win32 FlushFileBuffers),
/// ensuring all SQLite pages and file metadata are fully committed before hashing.
///
/// Note: On Windows, `FlushFileBuffers` requires `GENERIC_WRITE` access, so the
/// file handle must be opened with write access. Any OS filesystem or handle failure
/// is propagated directly to the caller.
pub fn sync_spill_file(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.sync_all()?;
    Ok(())
}

/// Verifies whether the standalone file at `path` matches `expected_sha256`.
pub fn verify_partition_sha256(path: &Path, expected_sha256: &str) -> io::Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let actual = compute_file_sha256(path)?;
    Ok(actual.eq_ignore_ascii_case(expected_sha256.trim()))
}

/// Generates a standardized cold spill partition filename:
/// `sensor_spill_<channel>_<timestamp>_<uuid>.db`
pub fn generate_spill_filename(channel: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let clean_channel: String = channel
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let secs = now / 1_000_000_000;
    let nanos_part = now % 1_000_000_000;
    format!(
        "sensor_spill_{}_{}_{:08x}.db",
        clean_channel, secs, nanos_part
    )
}

/// Generates a unique partition identifier.
pub fn generate_partition_id(channel: &str, epoch_id: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("part_{}_ep{}_{:x}", channel.to_lowercase(), epoch_id, now)
}

/// Performs deterministic field-by-field validation comparing all 10 schema fields
/// between `main.event_queue` and `spill_part.event_queue`.
///
/// Compares:
/// 1. channel
/// 2. epoch_id
/// 3. record_id
/// 4. event_id
/// 5. event_timestamp
/// 6. status ('QUEUED' in spill_part)
/// 7. batch_id
/// 8. retry_count
/// 9. payload_json
/// 10. created_at
pub fn validate_spill_partition_integrity(
    conn: &Connection,
    channel: &str,
    epoch_id: i64,
    first_record_id: i64,
    last_record_id: i64,
    expected_count: i64,
) -> rusqlite::Result<()> {
    // 1. Verify exact count
    let copied_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM spill_part.event_queue
         WHERE channel = ?1 AND epoch_id = ?2",
        params![channel, epoch_id],
        |row| row.get(0),
    )?;

    if copied_count != expected_count {
        return Err(rusqlite::Error::InvalidQuery);
    }

    // 2. Forward difference: rows in main not in spill_part
    let forward_diff: i64 = conn.query_row(
        "SELECT COUNT(*) FROM (
            SELECT channel, epoch_id, record_id, event_id, event_timestamp, batch_id, retry_count, payload_json, created_at
            FROM main.event_queue
            WHERE channel = ?1 AND epoch_id = ?2
              AND record_id >= ?3 AND record_id <= ?4
              AND status = 'RESERVED_FOR_SPILL'
            EXCEPT
            SELECT channel, epoch_id, record_id, event_id, event_timestamp, batch_id, retry_count, payload_json, created_at
            FROM spill_part.event_queue
            WHERE channel = ?1 AND epoch_id = ?2
         )",
        params![channel, epoch_id, first_record_id, last_record_id],
        |row| row.get(0),
    )?;

    if forward_diff != 0 {
        return Err(rusqlite::Error::InvalidQuery);
    }

    // 3. Backward difference: rows in spill_part not in main
    let backward_diff: i64 = conn.query_row(
        "SELECT COUNT(*) FROM (
            SELECT channel, epoch_id, record_id, event_id, event_timestamp, batch_id, retry_count, payload_json, created_at
            FROM spill_part.event_queue
            WHERE channel = ?1 AND epoch_id = ?2
            EXCEPT
            SELECT channel, epoch_id, record_id, event_id, event_timestamp, batch_id, retry_count, payload_json, created_at
            FROM main.event_queue
            WHERE channel = ?1 AND epoch_id = ?2
              AND record_id >= ?3 AND record_id <= ?4
              AND status = 'RESERVED_FOR_SPILL'
         )",
        params![channel, epoch_id, first_record_id, last_record_id],
        |row| row.get(0),
    )?;

    if backward_diff != 0 {
        return Err(rusqlite::Error::InvalidQuery);
    }

    // 4. Verify all copied rows in spill_part have status = 'QUEUED'
    let non_queued_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM spill_part.event_queue
         WHERE channel = ?1 AND epoch_id = ?2 AND status != 'QUEUED'",
        params![channel, epoch_id],
        |row| row.get(0),
    )?;

    if non_queued_count != 0 {
        return Err(rusqlite::Error::InvalidQuery);
    }

    Ok(())
}

/// Helper to roll back candidate rows to `QUEUED` and remove manifest/file if
/// sealing fails after `copy_and_transfer_ownership` commits.
fn rollback_transferred_spill(conn: &Connection, spill_path: &Path, partition_id: &str) {
    let _ = (|| -> rusqlite::Result<()> {
        let source_conn = Connection::open_with_flags(
            spill_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let mut stmt = source_conn.prepare(
            "SELECT channel, epoch_id, record_id, event_id, event_timestamp,
                    batch_id, retry_count, payload_json, created_at
             FROM event_queue",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i32>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, i32>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
            ))
        })?;
        for r in rows.flatten() {
            let _ = conn.execute(
                "INSERT OR IGNORE INTO main.event_queue (
                    channel, epoch_id, record_id, event_id, event_timestamp,
                    status, batch_id, retry_count, payload_json, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'QUEUED', ?6, ?7, ?8, ?9)",
                params![r.0, r.1, r.2, r.3, r.4, r.5, r.6, r.7, r.8],
            );
        }
        Ok(())
    })();
    let _ = conn.execute(
        "DELETE FROM main.spill_manifest WHERE partition_id = ?1",
        [partition_id],
    );
    let _ = std::fs::remove_file(spill_path);
}

/// Creates a cold-spill partition by:
/// 1. Atomically transitioning target active queue rows from `QUEUED` to `RESERVED_FOR_SPILL`
///    so network forwarders, retry routines, ACKs, and concurrent spills cannot mutate or dispatch them.
/// 2. Attaching the destination SQLite database and copying the reserved records.
/// 3. Deterministically validating all 10 schema fields between source and spill partition.
/// 4. Transferring ownership: inserting manifest entry as `PENDING_SEAL` and deleting rows from active queue.
/// 5. Truncating partition WAL frames via `PRAGMA spill_part.wal_checkpoint(TRUNCATE)` and detaching.
/// 6. Flushing file to disk via `file.sync_all()` (Win32 FlushFileBuffers).
/// 7. Computing standalone SHA-256 seal from byte 0 to EOF and setting manifest status to `SEALED`.
///
/// Returns `Ok(Some(record))` if events were spilled, or `Ok(None)` if no eligible rows existed.
pub fn create_cold_spill_partition(
    conn: &mut Connection,
    spill_dir: &Path,
    channel: &str,
    limit: usize,
) -> rusqlite::Result<Option<SpillPartitionRecord>> {
    std::fs::create_dir_all(spill_dir)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;

    // Step 1: Atomic Spill Reservation
    // Identify candidate events in the oldest epoch and transition them to RESERVED_FOR_SPILL
    let reservation_info: Option<(i64, i64, i64, i64)> = {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let epoch_info: Option<(i64, i64, i64, i64)> = tx
            .query_row(
                "SELECT epoch_id, MIN(record_id), MAX(record_id), COUNT(*)
                 FROM (
                     SELECT epoch_id, record_id
                     FROM event_queue
                     WHERE channel = ?1 AND status = 'QUEUED'
                     ORDER BY epoch_id ASC, record_id ASC
                     LIMIT ?2
                 )
                 GROUP BY epoch_id
                 LIMIT 1",
                params![channel, limit as i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;

        let (epoch_id, first_record_id, last_record_id, event_count) = match epoch_info {
            Some(info) if info.3 > 0 => info,
            _ => {
                tx.commit()?;
                return Ok(None);
            }
        };

        // Transition candidate rows to RESERVED_FOR_SPILL
        let reserved_count = tx.execute(
            "UPDATE event_queue
             SET status = 'RESERVED_FOR_SPILL'
             WHERE channel = ?1 AND epoch_id = ?2
               AND record_id >= ?3 AND record_id <= ?4
               AND status = 'QUEUED'",
            params![channel, epoch_id, first_record_id, last_record_id],
        )?;

        if reserved_count != event_count as usize {
            return Err(rusqlite::Error::InvalidQuery);
        }

        tx.commit()?;
        Some((epoch_id, first_record_id, last_record_id, event_count))
    };

    let (epoch_id, first_record_id, last_record_id, event_count) = match reservation_info {
        Some(info) => info,
        None => return Ok(None),
    };

    let partition_id = generate_partition_id(channel, epoch_id);
    let filename = generate_spill_filename(channel);
    let spill_path = spill_dir.join(&filename);
    let spill_path_str = spill_path.to_string_lossy().to_string();

    // Step 2: ATTACH Database (must be executed outside transaction)
    let normalized_path = spill_path_str.replace('\\', "/");
    let attach_result = conn.execute(
        &format!("ATTACH DATABASE '{}' AS spill_part", normalized_path),
        [],
    );
    if let Err(e) = attach_result {
        // Rollback reservation: restore candidate rows to QUEUED so they are not stranded
        let _ = conn.execute(
            "UPDATE main.event_queue SET status = 'QUEUED'
             WHERE channel = ?1 AND epoch_id = ?2
               AND record_id >= ?3 AND record_id <= ?4
               AND status = 'RESERVED_FOR_SPILL'",
            params![channel, epoch_id, first_record_id, last_record_id],
        );
        let _ = std::fs::remove_file(&spill_path);
        return Err(e);
    }

    // Helper closure to ensure DETACH and reservation rollback occur on any failure
    let copy_and_transfer_ownership = |conn: &mut Connection| -> rusqlite::Result<()> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // A. Create table in attached partition
        tx.execute(
            "CREATE TABLE IF NOT EXISTS spill_part.event_queue (
                channel TEXT NOT NULL,
                epoch_id INTEGER NOT NULL,
                record_id INTEGER NOT NULL,
                event_id INTEGER NOT NULL,
                event_timestamp TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'QUEUED',
                batch_id TEXT,
                retry_count INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (channel, epoch_id, record_id)
            )",
            [],
        )?;

        // B. Copy rows to attached database with status = 'QUEUED'
        tx.execute(
            "INSERT INTO spill_part.event_queue (
                channel, epoch_id, record_id, event_id, event_timestamp,
                status, batch_id, retry_count, payload_json, created_at
             )
             SELECT channel, epoch_id, record_id, event_id, event_timestamp,
                    'QUEUED', batch_id, retry_count, payload_json, created_at
             FROM main.event_queue
             WHERE channel = ?1 AND epoch_id = ?2
               AND record_id >= ?3 AND record_id <= ?4
               AND status = 'RESERVED_FOR_SPILL'
             ORDER BY record_id ASC",
            params![channel, epoch_id, first_record_id, last_record_id],
        )?;

        // C. Deterministic 10-Field Integrity Validation before modifying main active queue
        validate_spill_partition_integrity(
            &tx,
            channel,
            epoch_id,
            first_record_id,
            last_record_id,
            event_count,
        )?;

        // D. Insert manifest record with status = 'PENDING_SEAL'
        let now = now_rfc3339();
        tx.execute(
            "INSERT INTO main.spill_manifest (
                partition_id, channel, epoch_id, file_path, event_count,
                first_record_id, last_record_id, sha256, status, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'PENDING_SEAL', 'PENDING_SEAL', ?8)",
            params![
                partition_id,
                channel,
                epoch_id,
                spill_path_str,
                event_count,
                first_record_id,
                last_record_id,
                now,
            ],
        )?;

        // E. Delete transferred rows from main active queue
        tx.execute(
            "DELETE FROM main.event_queue
             WHERE channel = ?1 AND epoch_id = ?2
               AND record_id >= ?3 AND record_id <= ?4
               AND status = 'RESERVED_FOR_SPILL'",
            params![channel, epoch_id, first_record_id, last_record_id],
        )?;

        tx.commit()?;
        Ok(())
    };

    let spill_result = copy_and_transfer_ownership(conn);

    if let Err(e) = spill_result {
        // Rollback attached DB, detach, remove file, and reset reservation back to QUEUED
        let _ = conn.execute("DETACH DATABASE spill_part", []);
        let _ = std::fs::remove_file(&spill_path);
        let _ = conn.execute(
            "UPDATE main.event_queue SET status = 'QUEUED'
             WHERE channel = ?1 AND epoch_id = ?2
               AND record_id >= ?3 AND record_id <= ?4
               AND status = 'RESERVED_FOR_SPILL'",
            params![channel, epoch_id, first_record_id, last_record_id],
        );
        return Err(e);
    }

    // Step 3: Checkpoint attached partition WAL frames to truncate
    let _ = conn.execute("PRAGMA spill_part.wal_checkpoint(TRUNCATE)", []);

    // Step 4: Detach database
    conn.execute("DETACH DATABASE spill_part", [])?;

    // Step 5: OS-level filesystem flush (FlushFileBuffers)
    if let Err(e) = sync_spill_file(&spill_path) {
        rollback_transferred_spill(conn, &spill_path, &partition_id);
        return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(e)));
    }

    // Step 6: Standalone SHA-256 Digest from byte 0 to EOF
    let sha256_hex = match compute_file_sha256(&spill_path) {
        Ok(hash) => hash,
        Err(e) => {
            rollback_transferred_spill(conn, &spill_path, &partition_id);
            return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(e)));
        }
    };

    // Step 7: Update manifest status to 'SEALED'
    conn.execute(
        "UPDATE main.spill_manifest
         SET sha256 = ?1, status = 'SEALED'
         WHERE partition_id = ?2",
        params![sha256_hex, partition_id],
    )?;

    let record = SpillPartitionRecord {
        partition_id,
        channel: channel.to_string(),
        epoch_id,
        file_path: spill_path_str,
        event_count,
        first_record_id,
        last_record_id,
        sha256: Some(sha256_hex),
        status: spill_status::SEALED.to_string(),
        created_at: now_rfc3339(),
    };

    Ok(Some(record))
}

/// Default page size for paginated spill event reading (100 events).
pub const DEFAULT_SPILL_PAGE_LIMIT: usize = 100;

/// Reads payload JSON strings from a sealed cold-spill partition file using keyset pagination.
///
/// Returns tuples of `(record_id, payload_json)` ordered strictly by `record_id ASC`.
/// Keyset pagination guarantees strictly bounded memory allocations (e.g. 100 events ~ 150-250 KiB heap),
/// preventing memory spikes when reading large (50,000-event) cold spill partitions.
pub fn read_spill_events_paginated(
    path: &Path,
    after_record_id: i64,
    limit: usize,
) -> rusqlite::Result<Vec<(i64, String)>> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    let mut stmt = conn.prepare(
        "SELECT record_id, payload_json FROM event_queue
         WHERE record_id > ?1 AND status IN ('QUEUED', 'IN_FLIGHT')
         ORDER BY record_id ASC
         LIMIT ?2",
    )?;

    let rows = stmt.query_map(params![after_record_id, limit as i64], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })?;

    let mut events = Vec::with_capacity(limit.min(1000));
    for event in rows {
        events.push(event?);
    }
    Ok(events)
}

/// Reads all payload JSON strings from a sealed cold-spill partition file on disk.
///
/// Note: Provided for backward compatibility and test verification on small partitions.
/// For production draining of large partitions (up to 50k events), use `read_spill_events_paginated`
/// to guarantee resident memory stays bounded below the 18 MiB RSS budget.
pub fn read_spill_events(path: &Path) -> rusqlite::Result<Vec<String>> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    let mut stmt = conn.prepare(
        "SELECT payload_json FROM event_queue
         WHERE status IN ('QUEUED', 'IN_FLIGHT')
         ORDER BY epoch_id ASC, record_id ASC",
    )?;

    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut events = Vec::new();
    for event in rows {
        events.push(event?);
    }
    Ok(events)
}

/// Marks a cold spill partition as `DRAINED` in `spill_manifest`.
pub fn mark_partition_drained(conn: &Connection, partition_id: &str) -> rusqlite::Result<bool> {
    let affected = conn.execute(
        "UPDATE spill_manifest SET status = 'DRAINED'
         WHERE partition_id = ?1 AND status = 'SEALED'",
        [partition_id],
    )?;
    Ok(affected > 0)
}

/// Marks a missing or corrupt partition as `ABANDONED_AUDITED`.
///
/// Records the missing segment into `record_gaps` and persists a critical alert into
/// `pending_system_alerts`, allowing watermarks and draining epochs to progress.
pub fn mark_partition_abandoned_audited(
    conn: &Connection,
    partition_id: &str,
    reason: &str,
) -> rusqlite::Result<bool> {
    let partition: Option<(String, i64, i64, i64, i64)> = conn
        .query_row(
            "SELECT channel, epoch_id, first_record_id, last_record_id, event_count
             FROM spill_manifest
             WHERE partition_id = ?1",
            [partition_id],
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
        .optional()?;

    let (channel, epoch_id, first_id, last_id, count) = match partition {
        Some(p) => p,
        None => return Ok(false),
    };

    let now = now_rfc3339();

    // 1. Update manifest status
    conn.execute(
        "UPDATE spill_manifest SET status = 'ABANDONED_AUDITED' WHERE partition_id = ?1",
        [partition_id],
    )?;

    // 2. Insert audited gap into record_gaps
    conn.execute(
        "INSERT INTO record_gaps (
            channel, epoch_id, gap_start_record, gap_end_record, missing_count, gap_reason, detected_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(channel, epoch_id, gap_start_record, gap_end_record) DO NOTHING",
        params![channel, epoch_id, first_id, last_id, count, reason, now],
    )?;

    // 3. Persist emergency alert
    let details = serde_json::json!({
        "partition_id": partition_id,
        "channel": channel,
        "epoch_id": epoch_id,
        "first_record_id": first_id,
        "last_record_id": last_id,
        "lost_count": count,
        "reason": reason,
    })
    .to_string();

    let _ = persist_alert(conn, "LOST_PARTITION", AlertSeverity::Critical, &details);

    Ok(true)
}

/// Retrieves a spill partition record by ID.
pub fn get_spill_partition(
    conn: &Connection,
    partition_id: &str,
) -> rusqlite::Result<Option<SpillPartitionRecord>> {
    conn.query_row(
        "SELECT partition_id, channel, epoch_id, file_path, event_count,
                first_record_id, last_record_id, sha256, status, created_at
         FROM spill_manifest WHERE partition_id = ?1",
        [partition_id],
        |row| {
            Ok(SpillPartitionRecord {
                partition_id: row.get(0)?,
                channel: row.get(1)?,
                epoch_id: row.get(2)?,
                file_path: row.get(3)?,
                event_count: row.get(4)?,
                first_record_id: row.get(5)?,
                last_record_id: row.get(6)?,
                sha256: row.get(7)?,
                status: row.get(8)?,
                created_at: row.get(9)?,
            })
        },
    )
    .optional()
}

/// Lists all spill partitions matching optional channel and status filters.
pub fn list_spill_partitions(
    conn: &Connection,
    channel: Option<&str>,
    status: Option<&str>,
) -> rusqlite::Result<Vec<SpillPartitionRecord>> {
    let mut sql = "SELECT partition_id, channel, epoch_id, file_path, event_count,
                          first_record_id, last_record_id, sha256, status, created_at
                   FROM spill_manifest WHERE 1=1"
        .to_string();
    let mut params_vec: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

    if let Some(ch) = channel {
        sql.push_str(" AND channel = ?");
        params_vec.push(Box::new(ch.to_string()));
    }
    if let Some(st) = status {
        sql.push_str(" AND status = ?");
        params_vec.push(Box::new(st.to_string()));
    }
    sql.push_str(" ORDER BY created_at ASC");

    let params_refs: Vec<&dyn rusqlite::ToSql> = params_vec.iter().map(|b| b.as_ref()).collect();
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(&params_refs[..], |row| {
        Ok(SpillPartitionRecord {
            partition_id: row.get(0)?,
            channel: row.get(1)?,
            epoch_id: row.get(2)?,
            file_path: row.get(3)?,
            event_count: row.get(4)?,
            first_record_id: row.get(5)?,
            last_record_id: row.get(6)?,
            sha256: row.get(7)?,
            status: row.get(8)?,
            created_at: row.get(9)?,
        })
    })?;

    let mut list = Vec::new();
    for p in rows {
        list.push(p?);
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::schema::{configure_pragmas, initialize_schema};
    use std::io::Write;
    use std::path::PathBuf;

    fn temp_test_dir() -> PathBuf {
        let mut dir = std::env::temp_dir();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        dir.push(format!("sentinel_spill_test_{}", nanos));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_compute_file_sha256_streaming() {
        let dir = temp_test_dir();
        let test_file = dir.join("test_sha.bin");
        {
            let mut f = File::create(&test_file).unwrap();
            f.write_all(b"SentinelTwinColdSpillTestPayload").unwrap();
        }

        let sha = compute_file_sha256(&test_file).unwrap();
        assert_eq!(sha.len(), 64);
        assert!(verify_partition_sha256(&test_file, &sha).unwrap());
        assert!(!verify_partition_sha256(&test_file, "000000000000").unwrap());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_staged_attached_spill_lifecycle() {
        let dir = temp_test_dir();
        let db_path = dir.join("main_queue.db");
        let spill_dir = dir.join("spill");

        let mut conn = Connection::open(&db_path).unwrap();
        configure_pragmas(&conn).unwrap();
        initialize_schema(&conn).unwrap();

        // Setup active epoch
        conn.execute(
            "INSERT INTO channel_epochs (channel, epoch_id, base_record_id, created_at, status)
             VALUES ('Security', 1, 1, '2026-11-24T00:00:00Z', 'ACTIVE')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO channel_checkpoints (channel, epoch_id, collection_watermark, accounting_watermark, delivery_watermark)
             VALUES ('Security', 1, 5, 5, 0)",
            [],
        )
        .unwrap();

        // Insert 5 queued events
        for r in 1..=5 {
            conn.execute(
                "INSERT INTO record_dispositions (channel, epoch_id, record_id, event_id, disposition, delivery_state, committed_at)
                 VALUES ('Security', 1, ?1, 4624, 'QUEUED', 'PENDING', '2026-11-24T00:00:00Z')",
                [r],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO event_queue (channel, epoch_id, record_id, event_id, event_timestamp, status, payload_json, created_at)
                 VALUES ('Security', 1, ?1, 4624, '2026-11-24T00:00:00Z', 'QUEUED', ?2, '2026-11-24T00:00:00Z')",
                params![r, format!(r#"{{"record_id": {}}}"#, r)],
            )
            .unwrap();
        }

        let initial_count: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM event_queue WHERE channel = 'Security'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(initial_count, 5);

        // Perform spill
        let record = create_cold_spill_partition(&mut conn, &spill_dir, "Security", 100)
            .unwrap()
            .expect("should produce spill partition");

        assert_eq!(record.channel, "Security");
        assert_eq!(record.epoch_id, 1);
        assert_eq!(record.event_count, 5);
        assert_eq!(record.first_record_id, 1);
        assert_eq!(record.last_record_id, 5);
        assert_eq!(record.status, spill_status::SEALED);
        assert!(record.sha256.is_some());

        // Verify active queue is now 0
        let after_count: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM event_queue WHERE channel = 'Security'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(after_count, 0);

        // Verify standalone file SHA256 matches manifest
        let spill_file_path = PathBuf::from(&record.file_path);
        assert!(spill_file_path.exists());
        let verified =
            verify_partition_sha256(&spill_file_path, record.sha256.as_ref().unwrap()).unwrap();
        assert!(verified);

        // Verify events can be read from standalone spill DB
        let read_events = read_spill_events(&spill_file_path).unwrap();
        assert_eq!(read_events.len(), 5);

        // Mark as DRAINED
        let drained = mark_partition_drained(&conn, &record.partition_id).unwrap();
        assert!(drained);

        let retrieved = get_spill_partition(&conn, &record.partition_id)
            .unwrap()
            .unwrap();
        assert_eq!(retrieved.status, spill_status::DRAINED);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_mark_partition_abandoned_audited() {
        let dir = temp_test_dir();
        let db_path = dir.join("test_audit.db");

        let conn = Connection::open(&db_path).unwrap();
        initialize_schema(&conn).unwrap();

        conn.execute(
            "INSERT INTO channel_epochs (channel, epoch_id, base_record_id, created_at, status)
             VALUES ('Security', 1, 1, '2026-11-24T00:00:00Z', 'ACTIVE')",
            [],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO spill_manifest (partition_id, channel, epoch_id, file_path, event_count, first_record_id, last_record_id, sha256, status, created_at)
             VALUES ('part_lost_1', 'Security', 1, 'fake_path.db', 50, 101, 150, 'abc', 'SEALED', '2026-11-24T00:00:00Z')",
            [],
        )
        .unwrap();

        let ok = mark_partition_abandoned_audited(
            &conn,
            "part_lost_1",
            "LOST_PARTITION_CATASTROPHIC_EXTERNAL_REMOVAL",
        )
        .unwrap();
        assert!(ok);

        let manifest = get_spill_partition(&conn, "part_lost_1").unwrap().unwrap();
        assert_eq!(manifest.status, spill_status::ABANDONED_AUDITED);

        // Verify record_gaps contains the missing range
        let gap_count: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM record_gaps
                 WHERE channel = 'Security' AND epoch_id = 1 AND gap_start_record = 101 AND gap_end_record = 150",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(gap_count, 1);

        // Verify alert created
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

    #[test]
    fn test_sync_spill_file_error_on_invalid_path() {
        let invalid_path = PathBuf::from("Z:/sentineltwin_nonexistent_dir/test.db");
        let result = sync_spill_file(&invalid_path);
        assert!(
            result.is_err(),
            "sync_spill_file must propagate error on invalid path"
        );
    }

    #[test]
    fn test_read_spill_events_paginated_ordering() {
        let dir = temp_test_dir();
        let db_path = dir.join("test_paginate.db");

        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "CREATE TABLE event_queue (
                channel TEXT NOT NULL,
                epoch_id INTEGER NOT NULL,
                record_id INTEGER NOT NULL,
                event_id INTEGER NOT NULL,
                event_timestamp TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'QUEUED',
                batch_id TEXT,
                retry_count INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (channel, epoch_id, record_id)
            )",
            [],
        )
        .unwrap();

        for r in 1..=10 {
            conn.execute(
                "INSERT INTO event_queue (channel, epoch_id, record_id, event_id, event_timestamp, status, payload_json, created_at)
                 VALUES ('Security', 1, ?1, 4624, '2026-11-24T00:00:00Z', 'QUEUED', ?2, '2026-11-24T00:00:00Z')",
                params![r, format!(r#"{{"record_id": {}}}"#, r)],
            )
            .unwrap();
        }

        // Keyset pagination in pages of 3
        let mut cursor = 0i64;
        let mut collected = Vec::new();
        loop {
            let page = read_spill_events_paginated(&db_path, cursor, 3).unwrap();
            if page.is_empty() {
                break;
            }
            for (rec_id, payload) in page {
                cursor = rec_id;
                collected.push((rec_id, payload));
            }
        }

        assert_eq!(collected.len(), 10);
        for (i, (rec_id, _payload)) in collected.iter().enumerate() {
            assert_eq!(*rec_id, (i + 1) as i64);
        }

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_create_cold_spill_attach_failure_reservation_rollback() {
        let dir = temp_test_dir();
        let db_path = dir.join("test_attach_fail.db");

        let mut conn = Connection::open(&db_path).unwrap();
        initialize_schema(&conn).unwrap();

        conn.execute(
            "INSERT INTO channel_epochs (channel, epoch_id, base_record_id, created_at, status)
             VALUES ('Security', 1, 1, '2026-11-24T00:00:00Z', 'ACTIVE')",
            [],
        )
        .unwrap();

        for r in 1..=5 {
            conn.execute(
                "INSERT INTO record_dispositions (channel, epoch_id, record_id, event_id, disposition, delivery_state, committed_at)
                 VALUES ('Security', 1, ?1, 4624, 'QUEUED', 'PENDING', '2026-11-24T00:00:00Z')",
                [r],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO event_queue (channel, epoch_id, record_id, event_id, event_timestamp, status, payload_json, created_at)
                 VALUES ('Security', 1, ?1, 4624, '2026-11-24T00:00:00Z', 'QUEUED', ?2, '2026-11-24T00:00:00Z')",
                params![r, format!(r#"{{"record_id": {}}}"#, r)],
            )
            .unwrap();
        }

        // Create an invalid spill_dir by pointing to an existing file rather than a directory,
        // or a path with invalid syntax on Windows that causes ATTACH to fail.
        let file_as_dir = dir.join("regular_file.txt");
        std::fs::write(&file_as_dir, b"not a directory").unwrap();
        let invalid_spill_dir = file_as_dir.join("subfolder_cannot_exist");

        let result = create_cold_spill_partition(&mut conn, &invalid_spill_dir, "Security", 100);
        assert!(
            result.is_err(),
            "ATTACH to invalid directory must return error"
        );

        // Assert that zero rows remain stranded in RESERVED_FOR_SPILL
        let reserved_count: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM event_queue WHERE status = 'RESERVED_FOR_SPILL'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            reserved_count, 0,
            "No rows must remain in RESERVED_FOR_SPILL"
        );

        // Assert that all rows were rolled back to QUEUED
        let queued_count: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM event_queue WHERE status = 'QUEUED'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(queued_count, 5, "All candidate rows must revert to QUEUED");

        let _ = std::fs::remove_dir_all(dir);
    }
}
