//! Multi-epoch queue management, log-clearing transitions, and 4-point epoch closure.

use super::schema::now_rfc3339;
use super::watermarks::{Watermarks, read_watermarks};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

/// Initializes an active epoch for a channel.
///
/// Sets initial watermarks to `base_record_id - 1`. If `base_record_id > 1`, records a
/// `retention_gaps` entry covering `[1, base_record_id - 1]`.
pub fn begin_epoch(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
    base_record_id: i64,
) -> rusqlite::Result<Watermarks> {
    if channel.trim().is_empty() || epoch_id < 0 || base_record_id < 1 {
        return Err(rusqlite::Error::InvalidParameterName(
            "channel, epoch_id, or base_record_id is invalid".to_string(),
        ));
    }

    let existing = tx
        .query_row(
            "SELECT base_record_id, status FROM channel_epochs WHERE channel = ?1 AND epoch_id = ?2",
            params![channel, epoch_id],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;

    if let Some((existing_base, status)) = existing {
        if existing_base != base_record_id || status != "ACTIVE" {
            return Err(rusqlite::Error::InvalidParameterName(
                "epoch already exists with a different base or non-active state".to_string(),
            ));
        }
        return read_watermarks(tx, channel);
    }

    let channel_exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM channel_checkpoints WHERE channel = ?1)",
        [channel],
        |row| row.get(0),
    )?;

    if channel_exists {
        return Err(rusqlite::Error::InvalidParameterName(
            "channel already has an epoch; use transition_epoch to preserve its watermarks"
                .to_string(),
        ));
    }

    let initial = base_record_id - 1;
    let now = now_rfc3339();

    tx.execute(
        "INSERT INTO channel_epochs (
            channel, epoch_id, base_record_id, created_at, status
         ) VALUES (?1, ?2, ?3, ?4, 'ACTIVE')",
        params![channel, epoch_id, base_record_id, now],
    )?;

    tx.execute(
        "INSERT INTO channel_checkpoints (
            channel, epoch_id, collection_watermark,
            accounting_watermark, delivery_watermark, pending_delivery_count
         ) VALUES (?1, ?2, ?3, ?3, ?3, 0)
         ON CONFLICT(channel) DO UPDATE SET
            epoch_id = excluded.epoch_id,
            collection_watermark = excluded.collection_watermark,
            accounting_watermark = excluded.accounting_watermark,
            delivery_watermark = excluded.delivery_watermark,
            pending_delivery_count = 0",
        params![channel, epoch_id, initial],
    )?;

    if base_record_id > 1 {
        tx.execute(
            "INSERT INTO retention_gaps (
                channel, epoch_id, overwritten_start_record,
                overwritten_end_record, lost_count, detected_at
             ) VALUES (?1, ?2, 1, ?3, ?3, ?4)",
            params![channel, epoch_id, initial, now],
        )?;
    }

    Ok(Watermarks {
        collection: initial,
        accounting: initial,
        delivery: initial,
    })
}

/// Transitions an active epoch to DRAINING (e.g. upon Event Log clearing) and creates a new ACTIVE epoch.
///
/// Pre-clearing active queue and spill records remain intact and drain in FIFO order.
pub fn transition_epoch(
    tx: &Transaction<'_>,
    channel: &str,
    old_epoch_id: i64,
    new_epoch_id: i64,
    base_record_id: i64,
) -> rusqlite::Result<Watermarks> {
    if new_epoch_id <= old_epoch_id || base_record_id < 1 {
        return Err(rusqlite::Error::InvalidParameterName(
            "new epoch must increase and base_record_id must be positive".to_string(),
        ));
    }

    let old: (i64, i64, i64) = tx.query_row(
        "SELECT collection_watermark, accounting_watermark, delivery_watermark
         FROM channel_checkpoints WHERE channel = ?1 AND epoch_id = ?2",
        params![channel, old_epoch_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;

    let now = now_rfc3339();
    let changed = tx.execute(
        "UPDATE channel_epochs
         SET status = 'DRAINING', cleared_at = ?3,
             frozen_collection_watermark = ?4,
             frozen_accounting_watermark = ?5,
             frozen_delivery_watermark = ?6
         WHERE channel = ?1 AND epoch_id = ?2 AND status = 'ACTIVE'",
        params![channel, old_epoch_id, now, old.0, old.1, old.2],
    )?;

    if changed != 1 {
        return Err(rusqlite::Error::InvalidParameterName(
            "old epoch is not active".to_string(),
        ));
    }

    tx.execute(
        "INSERT INTO channel_epochs
            (channel, epoch_id, base_record_id, created_at, status)
         VALUES (?1, ?2, ?3, ?4, 'ACTIVE')",
        params![channel, new_epoch_id, base_record_id, now],
    )?;

    let initial = base_record_id - 1;
    tx.execute(
        "UPDATE channel_checkpoints
         SET epoch_id = ?2, collection_watermark = ?3,
             accounting_watermark = ?3, delivery_watermark = ?3,
             pending_delivery_count = 0
         WHERE channel = ?1 AND epoch_id = ?4",
        params![channel, new_epoch_id, initial, old_epoch_id],
    )?;

    if base_record_id > 1 {
        tx.execute(
            "INSERT INTO retention_gaps (
                channel, epoch_id, overwritten_start_record,
                overwritten_end_record, lost_count, detected_at
             ) VALUES (?1, ?2, 1, ?3, ?3, ?4)",
            params![channel, new_epoch_id, initial, now],
        )?;
    }

    Ok(Watermarks {
        collection: initial,
        accounting: initial,
        delivery: initial,
    })
}

struct FrozenEpochRow {
    collection: Option<i64>,
    accounting: Option<i64>,
    delivery: Option<i64>,
    status: String,
}

/// Evaluates the 4-point epoch closure condition for an epoch in DRAINING status.
///
/// An epoch transitions from DRAINING to CLOSED if and only if:
/// 1. Active queue has 0 rows with status in ('QUEUED', 'IN_FLIGHT')
/// 2. Spill manifest has 0 rows with status not in ('DRAINED', 'ABANDONED_AUDITED')
/// 3. Dispatch ledger has 0 rows with status in ('IN_FLIGHT', 'AMBIGUOUS')
/// 4. Watermark convergence: frozen_delivery_watermark == frozen_accounting_watermark
pub fn close_drained_epoch(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
) -> rusqlite::Result<bool> {
    let frozen = tx
        .query_row(
            "SELECT frozen_collection_watermark, frozen_accounting_watermark,
                    frozen_delivery_watermark, status
             FROM channel_epochs WHERE channel = ?1 AND epoch_id = ?2",
            params![channel, epoch_id],
            |row| {
                Ok(FrozenEpochRow {
                    collection: row.get(0)?,
                    accounting: row.get(1)?,
                    delivery: row.get(2)?,
                    status: row.get(3)?,
                })
            },
        )
        .optional()?;

    let Some(row) = frozen else {
        return Ok(false);
    };

    if row.status != "DRAINING" {
        return Ok(false);
    }

    // Condition 1: Active queue count == 0
    let pending_queue: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM event_queue
         WHERE channel = ?1 AND epoch_id = ?2 AND status IN ('QUEUED', 'IN_FLIGHT', 'RESERVED_FOR_SPILL'))",
        params![channel, epoch_id],
        |r| r.get(0),
    )?;

    // Condition 2: Spill manifest non-DRAINED count == 0
    let pending_spill: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM spill_manifest
         WHERE channel = ?1 AND epoch_id = ?2
           AND status NOT IN ('DRAINED', 'ABANDONED_AUDITED'))",
        params![channel, epoch_id],
        |r| r.get(0),
    )?;

    // Condition 3: Dispatch ledger unresolved count == 0
    let unresolved_dispatch: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM dispatch_ledger
         WHERE channel = ?1 AND epoch_id = ?2 AND status IN ('IN_FLIGHT', 'AMBIGUOUS'))",
        params![channel, epoch_id],
        |r| r.get(0),
    )?;

    // Condition 4: Watermark convergence
    let complete = !pending_queue
        && !pending_spill
        && !unresolved_dispatch
        && row.collection == row.accounting
        && row.accounting.is_some()
        && row.delivery == row.accounting;

    if complete {
        tx.execute(
            "UPDATE channel_epochs SET status = 'CLOSED'
             WHERE channel = ?1 AND epoch_id = ?2 AND status = 'DRAINING'",
            params![channel, epoch_id],
        )?;
    }

    Ok(complete)
}

/// Returns the status ('ACTIVE', 'DRAINING', 'CLOSED') of an epoch if it exists.
pub fn epoch_status(
    conn: &Connection,
    channel: &str,
    epoch_id: i64,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT status FROM channel_epochs WHERE channel = ?1 AND epoch_id = ?2",
        params![channel, epoch_id],
        |row| row.get(0),
    )
    .optional()
}

/// Returns the currently active epoch_id for a channel from `channel_checkpoints`.
pub fn active_epoch(conn: &Connection, channel: &str) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT epoch_id FROM channel_checkpoints WHERE channel = ?1",
        [channel],
        |row| row.get(0),
    )
    .optional()
}
