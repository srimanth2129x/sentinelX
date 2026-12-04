//! Terminal disposition handling, atomic commits, gap recording, and batch acknowledgements.

use super::schema::now_rfc3339;
use super::watermarks::{
    Watermarks, advance_frozen_accounting_and_delivery, advance_watermarks,
    update_collection_watermark,
};
use crate::model::{NormalizedEvent, QuarantineRecord};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

/// Classification of missing sequence gaps in the Windows Event Log stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapKind {
    /// Non-contiguous sequence jump observed during normal collection.
    SequenceJump,
    /// Circular log overwrite detected via `EvtLogOldestRecordNumber`.
    RetentionLoss,
}

/// One record-level terminal disposition produced by the parser/classifier or gap detector.
pub enum TerminalDisposition<'a> {
    /// Deliverable event matched by collection criteria, queued for backend transmission.
    Queued(&'a NormalizedEvent),
    /// Unwatched event, excluded intentionally from transmission.
    Filtered { event_id: i32 },
    /// Corrupt XML or schema violation quarantined for security auditing.
    Quarantined(&'a QuarantineRecord),
    /// Non-contiguous sequence jump observed.
    RecordGap {
        start: i64,
        end: i64,
        reason: &'a str,
    },
    /// Circular log overwrite detected.
    RetentionGap { start: i64, end: i64 },
    /// Idempotent replay of an already-durable record.
    DuplicateIdempotent,
}

/// Checks whether a record has already been committed to `record_dispositions`.
pub fn disposition_exists(
    conn: &Connection,
    channel: &str,
    epoch_id: i64,
    record_id: i64,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM record_dispositions
            WHERE channel = ?1 AND epoch_id = ?2 AND record_id = ?3
         )",
        params![channel, epoch_id, record_id],
        |row| row.get(0),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EpochState {
    Active,
    Draining,
}

fn validate_epoch_for_commit(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
    record_id: i64,
) -> rusqlite::Result<EpochState> {
    let epoch_info: Option<(String, Option<i64>)> = tx
        .query_row(
            "SELECT status, frozen_collection_watermark FROM channel_epochs
             WHERE channel = ?1 AND epoch_id = ?2",
            params![channel, epoch_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    match epoch_info {
        Some((status, frozen_col)) => {
            if status == "ACTIVE" {
                let is_active: bool = tx.query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM channel_checkpoints
                        WHERE channel = ?1 AND epoch_id = ?2
                     )",
                    params![channel, epoch_id],
                    |r| r.get(0),
                )?;
                if is_active {
                    Ok(EpochState::Active)
                } else {
                    Err(rusqlite::Error::InvalidParameterName(
                        "epoch is marked ACTIVE in channel_epochs but is not the active checkpoint"
                            .to_string(),
                    ))
                }
            } else if status == "DRAINING" {
                let Some(frozen_col) = frozen_col else {
                    return Err(rusqlite::Error::InvalidParameterName(
                        "draining epoch is missing frozen_collection_watermark".to_string(),
                    ));
                };
                if record_id > frozen_col {
                    return Err(rusqlite::Error::InvalidParameterName(format!(
                        "record_id {} exceeds frozen_collection_watermark {} for draining epoch",
                        record_id, frozen_col
                    )));
                }
                Ok(EpochState::Draining)
            } else {
                Err(rusqlite::Error::InvalidParameterName(format!(
                    "epoch {} is in status {} and cannot accept commits",
                    epoch_id, status
                )))
            }
        }
        None => Err(rusqlite::Error::InvalidParameterName(
            "record does not belong to a valid epoch".to_string(),
        )),
    }
}

/// Atomically commits a single event's terminal disposition and synchronously updates watermarks.
pub fn commit_disposition(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
    record_id: i64,
    _event_id: Option<i32>,
    event_timestamp: Option<&str>,
    disposition: TerminalDisposition<'_>,
) -> rusqlite::Result<Watermarks> {
    if record_id < 1 {
        return Err(rusqlite::Error::InvalidParameterName(
            "record_id must be positive".to_string(),
        ));
    }

    if matches!(&disposition, TerminalDisposition::DuplicateIdempotent) {
        if disposition_exists(tx, channel, epoch_id, record_id)? {
            return super::watermarks::read_watermarks(tx, channel);
        }
        return Err(rusqlite::Error::InvalidParameterName(
            "duplicate disposition has no previously committed record".to_string(),
        ));
    }

    let epoch_state = validate_epoch_for_commit(tx, channel, epoch_id, record_id)?;
    let now = now_rfc3339();

    match disposition {
        TerminalDisposition::Queued(event) => {
            if event.channel != channel || event.record_id != record_id {
                return Err(rusqlite::Error::InvalidParameterName(
                    "normalized event identity does not match disposition key".to_string(),
                ));
            }
            let payload =
                serde_json::to_string(event).map_err(|_| rusqlite::Error::InvalidQuery)?;
            tx.execute(
                "INSERT INTO record_dispositions
                    (channel, epoch_id, record_id, event_id, event_timestamp, disposition, delivery_state, committed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'QUEUED', 'PENDING', ?6)",
                params![channel, epoch_id, record_id, event.event_id, event.event_timestamp, now],
            )?;
            tx.execute(
                "INSERT INTO event_queue
                    (channel, epoch_id, record_id, event_id, event_timestamp, status, payload_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'QUEUED', ?6, ?7)",
                params![channel, epoch_id, record_id, event.event_id, event.event_timestamp, payload, now],
            )?;
            if matches!(epoch_state, EpochState::Active) {
                update_collection_watermark(tx, channel, epoch_id, record_id)?;
            }
        }
        TerminalDisposition::Filtered { event_id } => {
            tx.execute(
                "INSERT INTO record_dispositions
                    (channel, epoch_id, record_id, event_id, event_timestamp, disposition, delivery_state, committed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'INTENTIONALLY_FILTERED', 'NOT_REQUIRED', ?6)",
                params![channel, epoch_id, record_id, event_id, event_timestamp, now],
            )?;
            tx.execute(
                "INSERT INTO filtered_accounting
                    (channel, epoch_id, record_id, event_id, filtered_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![channel, epoch_id, record_id, event_id, now],
            )?;
            if matches!(epoch_state, EpochState::Active) {
                update_collection_watermark(tx, channel, epoch_id, record_id)?;
            }
        }
        TerminalDisposition::Quarantined(record) => {
            if record.channel != channel || record.record_id != Some(record_id) {
                return Err(rusqlite::Error::InvalidParameterName(
                    "quarantine identity does not match disposition key".to_string(),
                ));
            }
            tx.execute(
                "INSERT INTO record_dispositions
                    (channel, epoch_id, record_id, event_id, event_timestamp, disposition, delivery_state, committed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'QUARANTINED', 'NOT_REQUIRED', ?6)",
                params![channel, epoch_id, record_id, record.event_id, record.event_timestamp, now],
            )?;
            tx.execute(
                "INSERT INTO quarantine_records (
                    channel, epoch_id, record_id, event_id, event_timestamp,
                    error_category, parser_error, raw_xml_bounded, raw_xml_bytes,
                    raw_xml_sha256, raw_xml, error_reason, quarantined_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    channel,
                    epoch_id,
                    record_id,
                    record.event_id,
                    record.event_timestamp,
                    format!("{:?}", record.error_category),
                    record.parser_error,
                    record.raw_xml_bounded,
                    record.raw_xml_bytes as i64,
                    record.raw_xml_sha256,
                    record.raw_xml_bounded,
                    record.parser_error,
                    record.quarantined_at,
                ],
            )?;
            if matches!(epoch_state, EpochState::Active) {
                update_collection_watermark(tx, channel, epoch_id, record_id)?;
            }
        }
        TerminalDisposition::RecordGap { start, end, reason } => {
            if start < 1 || end < start || reason.trim().is_empty() {
                return Err(rusqlite::Error::InvalidParameterName(
                    "gap range or reason is invalid".to_string(),
                ));
            }
            let count = end - start + 1;
            tx.execute(
                "INSERT INTO record_gaps
                    (channel, epoch_id, gap_start_record, gap_end_record, missing_count, gap_reason, detected_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![channel, epoch_id, start, end, count, reason, now],
            )?;
            if matches!(epoch_state, EpochState::Active) {
                update_collection_watermark(tx, channel, epoch_id, end)?;
            }
        }
        TerminalDisposition::RetentionGap { start, end } => {
            if start < 1 || end < start {
                return Err(rusqlite::Error::InvalidParameterName(
                    "retention gap range is invalid".to_string(),
                ));
            }
            let count = end - start + 1;
            tx.execute(
                "INSERT INTO retention_gaps
                    (channel, epoch_id, overwritten_start_record, overwritten_end_record, lost_count, detected_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![channel, epoch_id, start, end, count, now],
            )?;
            if matches!(epoch_state, EpochState::Active) {
                update_collection_watermark(tx, channel, epoch_id, end)?;
            }
        }
        TerminalDisposition::DuplicateIdempotent => unreachable!(),
    }

    match epoch_state {
        EpochState::Active => advance_watermarks(tx, channel, epoch_id),
        EpochState::Draining => advance_frozen_accounting_and_delivery(tx, channel, epoch_id),
    }
}

/// Commits a missing record range and advances collection and accounting watermarks.
pub fn commit_gap(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
    start: i64,
    end: i64,
    kind: GapKind,
    reason: &str,
) -> rusqlite::Result<Watermarks> {
    if start < 1 || end < start || reason.trim().is_empty() {
        return Err(rusqlite::Error::InvalidParameterName(
            "gap range or reason is invalid".to_string(),
        ));
    }
    let epoch_state = validate_epoch_for_commit(tx, channel, epoch_id, end)?;
    let now = now_rfc3339();
    let count = end - start + 1;

    match kind {
        GapKind::SequenceJump => {
            tx.execute(
                "INSERT INTO record_gaps
                    (channel, epoch_id, gap_start_record, gap_end_record, missing_count, gap_reason, detected_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![channel, epoch_id, start, end, count, reason, now],
            )?;
        }
        GapKind::RetentionLoss => {
            tx.execute(
                "INSERT INTO retention_gaps
                    (channel, epoch_id, overwritten_start_record, overwritten_end_record, lost_count, detected_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![channel, epoch_id, start, end, count, now],
            )?;
        }
    }

    if matches!(epoch_state, EpochState::Active) {
        update_collection_watermark(tx, channel, epoch_id, end)?;
        advance_watermarks(tx, channel, epoch_id)
    } else {
        advance_frozen_accounting_and_delivery(tx, channel, epoch_id)
    }
}

/// Marks acknowledged queue records and advances delivery watermarks.
pub fn acknowledge_records(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
    record_ids: &[i64],
) -> rusqlite::Result<Watermarks> {
    for record_id in record_ids {
        let changed = tx.execute(
            "UPDATE record_dispositions SET delivery_state = 'ACKED'
             WHERE channel = ?1 AND epoch_id = ?2 AND record_id = ?3
               AND disposition = 'QUEUED'",
            params![channel, epoch_id, record_id],
        )?;
        if changed != 1 {
            return Err(rusqlite::Error::InvalidParameterName(
                "ack references a record that is absent or not deliverable".to_string(),
            ));
        }
        tx.execute(
            "UPDATE event_queue SET status = 'ACKED'
             WHERE channel = ?1 AND epoch_id = ?2 AND record_id = ?3",
            params![channel, epoch_id, record_id],
        )?;
    }

    let active_epoch: i64 = tx.query_row(
        "SELECT epoch_id FROM channel_checkpoints WHERE channel = ?1",
        [channel],
        |row| row.get(0),
    )?;

    if active_epoch == epoch_id {
        advance_watermarks(tx, channel, epoch_id)
    } else {
        advance_frozen_accounting_and_delivery(tx, channel, epoch_id)?;
        super::watermarks::read_watermarks(tx, channel)
    }
}

/// Deletes acknowledged records from the active queue while leaving audit dispositions intact.
pub fn prune_acknowledged_records(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
    record_ids: &[i64],
) -> rusqlite::Result<usize> {
    let mut pruned = 0;
    for record_id in record_ids {
        pruned += tx.execute(
            "DELETE FROM event_queue
             WHERE channel = ?1 AND epoch_id = ?2 AND record_id = ?3 AND status = 'ACKED'",
            params![channel, epoch_id, record_id],
        )?;
    }
    Ok(pruned)
}

/// Prunes historical terminal dispositions, filtered accounting, and quarantine records
/// strictly for epochs that are confirmed CLOSED.
///
/// Active and Draining epochs are strictly protected and will return an error.
/// Returns the total number of rows pruned across all accounting tables.
pub fn prune_closed_epoch_accounting(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
) -> rusqlite::Result<usize> {
    let status: Option<String> = tx
        .query_row(
            "SELECT status FROM channel_epochs WHERE channel = ?1 AND epoch_id = ?2",
            params![channel, epoch_id],
            |row| row.get(0),
        )
        .optional()?;

    let Some(status) = status else {
        return Err(rusqlite::Error::InvalidParameterName(
            "epoch does not exist".to_string(),
        ));
    };

    if status != "CLOSED" {
        return Err(rusqlite::Error::InvalidParameterName(
            "cannot prune accounting for non-closed epoch".to_string(),
        ));
    }

    let mut total_deleted = 0;

    total_deleted += tx.execute(
        "DELETE FROM record_dispositions WHERE channel = ?1 AND epoch_id = ?2",
        params![channel, epoch_id],
    )?;

    total_deleted += tx.execute(
        "DELETE FROM filtered_accounting WHERE channel = ?1 AND epoch_id = ?2",
        params![channel, epoch_id],
    )?;

    total_deleted += tx.execute(
        "DELETE FROM quarantine_records WHERE channel = ?1 AND epoch_id = ?2",
        params![channel, epoch_id],
    )?;

    Ok(total_deleted)
}

/// Resets in-flight and spill-reserved records back to queued on service recovery.
pub fn reset_in_flight_to_pending(tx: &Transaction<'_>, channel: &str) -> rusqlite::Result<usize> {
    let count = tx.execute(
        "UPDATE event_queue SET status = 'QUEUED', batch_id = NULL
         WHERE channel = ?1 AND status IN ('IN_FLIGHT', 'RESERVED_FOR_SPILL')",
        [channel],
    )?;
    tx.execute(
        "UPDATE dispatch_ledger SET status = 'AMBIGUOUS'
         WHERE channel = ?1 AND status = 'IN_FLIGHT'",
        [channel],
    )?;
    Ok(count)
}

/// Backward-compatible alias for `reset_in_flight_to_pending`.
pub fn reset_in_flight_records(tx: &Transaction<'_>, channel: &str) -> rusqlite::Result<usize> {
    reset_in_flight_to_pending(tx, channel)
}

#[allow(dead_code)]
fn ensure_active_epoch(tx: &Transaction<'_>, channel: &str, epoch_id: i64) -> rusqlite::Result<()> {
    let active = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM channel_epochs e
            JOIN channel_checkpoints c ON c.channel = e.channel AND c.epoch_id = e.epoch_id
            WHERE e.channel = ?1 AND e.epoch_id = ?2 AND e.status = 'ACTIVE'
         )",
        params![channel, epoch_id],
        |row| row.get::<_, bool>(0),
    )?;
    if active {
        Ok(())
    } else {
        Err(rusqlite::Error::InvalidParameterName(
            "record does not belong to an active epoch".to_string(),
        ))
    }
}
