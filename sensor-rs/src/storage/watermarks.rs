//! Three-watermark accounting and contiguity verification.
//!
//! Tracks:
//! - Collection Watermark (W_collection): Highest physical record observed and committed.
//! - Accounting Watermark (W_accounting): Highest contiguous record prefix where every record in
//!   [Base, K] has a confirmed, durable terminal disposition.
//! - Delivery Watermark (W_delivery): Highest contiguous eligible prefix where all deliverable
//!   queued events are confirmed acknowledged. Non-eligible events (filtered, quarantined, gaps)
//!   do NOT block delivery progress.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::cmp::min;

/// Durable watermarks for a single channel epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Watermarks {
    pub collection: i64,
    pub accounting: i64,
    pub delivery: i64,
}

/// Reads the current watermarks from `channel_checkpoints` for the specified channel.
pub fn read_watermarks(conn: &Connection, channel: &str) -> rusqlite::Result<Watermarks> {
    conn.query_row(
        "SELECT collection_watermark, accounting_watermark, delivery_watermark
         FROM channel_checkpoints WHERE channel = ?1",
        [channel],
        |row| {
            Ok(Watermarks {
                collection: row.get(0)?,
                accounting: row.get(1)?,
                delivery: row.get(2)?,
            })
        },
    )
}

/// Updates the collection watermark to at least `record_id` for an active channel and epoch.
pub fn update_collection_watermark(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
    record_id: i64,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE channel_checkpoints
         SET collection_watermark = MAX(collection_watermark, ?3)
         WHERE channel = ?1 AND epoch_id = ?2",
        params![channel, epoch_id, record_id],
    )?;
    Ok(())
}

/// Advances accounting and delivery watermarks contiguously for the active epoch.
///
/// Ensures:
/// 1. `accounting_watermark` advances across contiguous records having confirmed terminal dispositions.
/// 2. `delivery_watermark` advances across contiguous records whose delivery obligations are satisfied
///    (either non-eligible, or queued and acknowledged). Non-eligible records never block delivery.
/// 3. `pending_delivery_count` is updated accurately.
pub fn advance_watermarks(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
) -> rusqlite::Result<Watermarks> {
    let mut state: (i64, i64, i64) = tx.query_row(
        "SELECT collection_watermark, accounting_watermark, delivery_watermark
         FROM channel_checkpoints WHERE channel = ?1 AND epoch_id = ?2",
        params![channel, epoch_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;

    // 1. Advance W_accounting up to W_collection
    while state.1 < state.0 {
        let next = state.1 + 1;

        // Check record_gaps jump
        let gap_end: Option<i64> = tx
            .query_row(
                "SELECT gap_end_record FROM record_gaps
                 WHERE channel = ?1 AND epoch_id = ?2
                   AND gap_start_record <= ?3 AND gap_end_record >= ?3",
                params![channel, epoch_id, next],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(end) = gap_end {
            state.1 = min(end, state.0);
            continue;
        }

        // Check retention_gaps jump
        let ret_end: Option<i64> = tx
            .query_row(
                "SELECT overwritten_end_record FROM retention_gaps
                 WHERE channel = ?1 AND epoch_id = ?2
                   AND overwritten_start_record <= ?3 AND overwritten_end_record >= ?3",
                params![channel, epoch_id, next],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(end) = ret_end {
            state.1 = min(end, state.0);
            continue;
        }

        // Check individual record_dispositions
        let exists: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM record_dispositions
                WHERE channel = ?1 AND epoch_id = ?2 AND record_id = ?3
             )",
            params![channel, epoch_id, next],
            |row| row.get(0),
        )?;
        if exists {
            state.1 = next;
        } else {
            // Contiguity broken: missing record in sequence
            break;
        }
    }

    // 2. Advance W_delivery up to W_accounting
    while state.2 < state.1 {
        let next = state.2 + 1;

        // In record_gaps, delivery is not required -> satisfied
        let gap_end: Option<i64> = tx
            .query_row(
                "SELECT gap_end_record FROM record_gaps
                 WHERE channel = ?1 AND epoch_id = ?2
                   AND gap_start_record <= ?3 AND gap_end_record >= ?3",
                params![channel, epoch_id, next],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(end) = gap_end {
            state.2 = min(end, state.1);
            continue;
        }

        // In retention_gaps, delivery is not required -> satisfied
        let ret_end: Option<i64> = tx
            .query_row(
                "SELECT overwritten_end_record FROM retention_gaps
                 WHERE channel = ?1 AND epoch_id = ?2
                   AND overwritten_start_record <= ?3 AND overwritten_end_record >= ?3",
                params![channel, epoch_id, next],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(end) = ret_end {
            state.2 = min(end, state.1);
            continue;
        }

        // In record_dispositions
        let disp: Option<(String, String)> = tx
            .query_row(
                "SELECT disposition, delivery_state FROM record_dispositions
                 WHERE channel = ?1 AND epoch_id = ?2 AND record_id = ?3",
                params![channel, epoch_id, next],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        match disp {
            Some((disposition, state_str)) if disposition != "QUEUED" || state_str == "ACKED" => {
                state.2 = next;
            }
            _ => break,
        }
    }

    // Query pending delivery count
    let pending_delivery_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM event_queue
         WHERE channel = ?1 AND epoch_id = ?2 AND status IN ('QUEUED', 'IN_FLIGHT')",
        params![channel, epoch_id],
        |row| row.get(0),
    )?;

    tx.execute(
        "UPDATE channel_checkpoints
         SET accounting_watermark = ?3,
             delivery_watermark = ?4,
             pending_delivery_count = ?5
         WHERE channel = ?1 AND epoch_id = ?2",
        params![channel, epoch_id, state.1, state.2, pending_delivery_count],
    )?;

    Ok(Watermarks {
        collection: state.0,
        accounting: state.1,
        delivery: state.2,
    })
}

/// Advances frozen delivery watermark for an epoch in DRAINING status.
pub fn advance_frozen_delivery(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
) -> rusqlite::Result<i64> {
    let wm = advance_frozen_accounting_and_delivery(tx, channel, epoch_id)?;
    Ok(wm.delivery)
}

/// Advances frozen accounting and delivery watermarks contiguously for an epoch in DRAINING status.
///
/// Ensures:
/// 1. `frozen_accounting_watermark` advances up to `frozen_collection_watermark` across contiguous
///    dispositions, sequence gaps, and retention gaps.
/// 2. `frozen_delivery_watermark` advances up to `frozen_accounting_watermark` across non-eligible records
///    and ACKed deliverable records.
pub fn advance_frozen_accounting_and_delivery(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
) -> rusqlite::Result<Watermarks> {
    let row: (Option<i64>, Option<i64>, Option<i64>) = tx.query_row(
        "SELECT frozen_collection_watermark, frozen_accounting_watermark, frozen_delivery_watermark
         FROM channel_epochs WHERE channel = ?1 AND epoch_id = ?2 AND status = 'DRAINING'",
        params![channel, epoch_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;

    let (Some(collection), Some(mut accounting), Some(mut delivery)) = row else {
        return Err(rusqlite::Error::InvalidParameterName(
            "epoch has no frozen watermarks to advance".to_string(),
        ));
    };

    // 1. Advance W_accounting up to W_collection
    while accounting < collection {
        let next = accounting + 1;

        // Check record_gaps jump
        let gap_end: Option<i64> = tx
            .query_row(
                "SELECT gap_end_record FROM record_gaps
                 WHERE channel = ?1 AND epoch_id = ?2
                   AND gap_start_record <= ?3 AND gap_end_record >= ?3",
                params![channel, epoch_id, next],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(end) = gap_end {
            accounting = min(end, collection);
            continue;
        }

        // Check retention_gaps jump
        let ret_end: Option<i64> = tx
            .query_row(
                "SELECT overwritten_end_record FROM retention_gaps
                 WHERE channel = ?1 AND epoch_id = ?2
                   AND overwritten_start_record <= ?3 AND overwritten_end_record >= ?3",
                params![channel, epoch_id, next],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(end) = ret_end {
            accounting = min(end, collection);
            continue;
        }

        // Check individual record_dispositions
        let exists: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM record_dispositions
                WHERE channel = ?1 AND epoch_id = ?2 AND record_id = ?3
             )",
            params![channel, epoch_id, next],
            |row| row.get(0),
        )?;
        if exists {
            accounting = next;
        } else {
            // Contiguity broken: missing record in sequence
            break;
        }
    }

    // 2. Advance W_delivery up to W_accounting
    while delivery < accounting {
        let next = delivery + 1;

        // In record_gaps, delivery is not required -> satisfied
        let gap_end: Option<i64> = tx
            .query_row(
                "SELECT gap_end_record FROM record_gaps
                 WHERE channel = ?1 AND epoch_id = ?2
                   AND gap_start_record <= ?3 AND gap_end_record >= ?3",
                params![channel, epoch_id, next],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(end) = gap_end {
            delivery = min(end, accounting);
            continue;
        }

        // In retention_gaps, delivery is not required -> satisfied
        let ret_end: Option<i64> = tx
            .query_row(
                "SELECT overwritten_end_record FROM retention_gaps
                 WHERE channel = ?1 AND epoch_id = ?2
                   AND overwritten_start_record <= ?3 AND overwritten_end_record >= ?3",
                params![channel, epoch_id, next],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(end) = ret_end {
            delivery = min(end, accounting);
            continue;
        }

        // In record_dispositions
        let disp: Option<(String, String)> = tx
            .query_row(
                "SELECT disposition, delivery_state FROM record_dispositions
                 WHERE channel = ?1 AND epoch_id = ?2 AND record_id = ?3",
                params![channel, epoch_id, next],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        match disp {
            Some((disposition, state_str)) if disposition != "QUEUED" || state_str == "ACKED" => {
                delivery = next;
            }
            _ => break,
        }
    }

    tx.execute(
        "UPDATE channel_epochs
         SET frozen_accounting_watermark = ?3,
             frozen_delivery_watermark = ?4
         WHERE channel = ?1 AND epoch_id = ?2 AND status = 'DRAINING'",
        params![channel, epoch_id, accounting, delivery],
    )?;

    Ok(Watermarks {
        collection,
        accounting,
        delivery,
    })
}

/// Checks whether record `record_id` has a confirmed, durable terminal disposition.
pub fn has_terminal_record(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
    record_id: i64,
) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM record_dispositions
            WHERE channel = ?1 AND epoch_id = ?2 AND record_id = ?3
            UNION ALL
            SELECT 1 FROM record_gaps
            WHERE channel = ?1 AND epoch_id = ?2
              AND gap_start_record <= ?3 AND gap_end_record >= ?3
            UNION ALL
            SELECT 1 FROM retention_gaps
            WHERE channel = ?1 AND epoch_id = ?2
              AND overwritten_start_record <= ?3 AND overwritten_end_record >= ?3
         )",
        params![channel, epoch_id, record_id],
        |row| row.get(0),
    )
}

/// Checks whether record `record_id` satisfies delivery obligations (non-deliverable or ACKed).
pub fn is_delivery_satisfied(
    tx: &Transaction<'_>,
    channel: &str,
    epoch_id: i64,
    record_id: i64,
) -> rusqlite::Result<bool> {
    let disposition: Option<(String, String)> = tx
        .query_row(
            "SELECT disposition, delivery_state FROM record_dispositions
             WHERE channel = ?1 AND epoch_id = ?2 AND record_id = ?3",
            params![channel, epoch_id, record_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    if let Some((disposition, state)) = disposition {
        return Ok(disposition != "QUEUED" || state == "ACKED");
    }

    tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM record_gaps
            WHERE channel = ?1 AND epoch_id = ?2
              AND gap_start_record <= ?3 AND gap_end_record >= ?3
            UNION ALL
            SELECT 1 FROM retention_gaps
            WHERE channel = ?1 AND epoch_id = ?2
              AND overwritten_start_record <= ?3 AND overwritten_end_record >= ?3
         )",
        params![channel, epoch_id, record_id],
        |row| row.get(0),
    )
}
