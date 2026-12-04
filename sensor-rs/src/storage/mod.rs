//! Durable local queue, three-watermark accounting, terminal dispositions, and multi-epoch management.

pub mod alerts;
pub mod backpressure;
pub mod disposition;
pub mod epochs;
pub mod reconciler;
pub mod schema;
pub mod spill;
pub mod watermarks;

pub use disposition::{
    GapKind, TerminalDisposition, disposition_exists, prune_closed_epoch_accounting,
    reset_in_flight_records, reset_in_flight_to_pending,
};
pub use schema::{SCHEMA, configure_pragmas, initialize_schema, now_rfc3339};
pub use watermarks::{
    Watermarks, advance_frozen_accounting_and_delivery, advance_frozen_delivery,
    advance_watermarks, has_terminal_record, is_delivery_satisfied, read_watermarks,
    update_collection_watermark,
};

use rusqlite::{Connection, TransactionBehavior, params};
use std::path::Path;

/// Local durable queue store wrapping SQLite in WAL mode with three-watermark accounting.
pub struct QueueStore {
    connection: Connection,
    halt_expansion: bool,
}

impl QueueStore {
    /// Opens or creates a persistent SQLite queue database at the given path.
    ///
    /// Configures:
    /// - `PRAGMA journal_mode = WAL`
    /// - `PRAGMA synchronous = NORMAL`
    /// - `PRAGMA busy_timeout = 5000`
    /// - `PRAGMA foreign_keys = ON`
    /// - `PRAGMA temp_store = MEMORY`
    pub fn open(path: impl AsRef<Path>) -> rusqlite::Result<Self> {
        let connection = Connection::open(path)?;
        configure_pragmas(&connection)?;
        initialize_schema(&connection)?;
        Ok(Self {
            connection,
            halt_expansion: false,
        })
    }

    /// Opens an in-memory SQLite queue database (primarily for automated testing).
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let connection = Connection::open_in_memory()?;
        connection.busy_timeout(std::time::Duration::from_millis(5000))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;",
        )?;
        initialize_schema(&connection)?;
        Ok(Self {
            connection,
            halt_expansion: false,
        })
    }

    /// Sets whether database expansion is halted due to the emergency host disk guard.
    pub fn set_halt_expansion(&mut self, halt: bool) {
        self.halt_expansion = halt;
    }

    /// Returns true if database expansion is currently halted.
    pub fn is_expansion_halted(&self) -> bool {
        self.halt_expansion
    }

    /// Returns an immutable reference to the underlying rusqlite Connection.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Returns a mutable reference to the underlying rusqlite Connection.
    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.connection
    }

    /// Returns the currently active SQLite journal mode (e.g. "wal").
    pub fn journal_mode(&self) -> rusqlite::Result<String> {
        self.connection
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
    }

    /// Returns the SQLite synchronous setting (1 = NORMAL).
    pub fn synchronous(&self) -> rusqlite::Result<i64> {
        self.connection
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
    }

    /// Begins or attaches to an active epoch for a channel.
    pub fn begin_epoch(
        &mut self,
        channel: &str,
        epoch_id: i64,
        base_record_id: i64,
    ) -> rusqlite::Result<Watermarks> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let wm = epochs::begin_epoch(&tx, channel, epoch_id, base_record_id)?;
        tx.commit()?;
        Ok(wm)
    }

    /// Transitions an active epoch to DRAINING and creates a new ACTIVE epoch.
    pub fn transition_epoch(
        &mut self,
        channel: &str,
        old_epoch_id: i64,
        new_epoch_id: i64,
        base_record_id: i64,
    ) -> rusqlite::Result<Watermarks> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let wm =
            epochs::transition_epoch(&tx, channel, old_epoch_id, new_epoch_id, base_record_id)?;
        tx.commit()?;
        Ok(wm)
    }

    /// Evaluates the 4-point epoch closure condition for a draining epoch.
    pub fn close_drained_epoch(&mut self, channel: &str, epoch_id: i64) -> rusqlite::Result<bool> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let closed = epochs::close_drained_epoch(&tx, channel, epoch_id)?;
        tx.commit()?;
        Ok(closed)
    }

    /// Returns current watermarks for a channel.
    pub fn watermarks(&self, channel: &str) -> rusqlite::Result<Watermarks> {
        watermarks::read_watermarks(&self.connection, channel)
    }

    /// Atomically records a terminal disposition and synchronously advances watermarks.
    ///
    /// Rejects database expansion if emergency host disk guard is active (`halt_expansion == true`).
    pub fn commit_disposition(
        &mut self,
        channel: &str,
        epoch_id: i64,
        record_id: i64,
        event_id: Option<i32>,
        event_timestamp: Option<&str>,
        disposition: TerminalDisposition<'_>,
    ) -> rusqlite::Result<Watermarks> {
        if self.halt_expansion {
            return Err(rusqlite::Error::InvalidParameterName(
                "emergency host disk guard active: database expansion halted".to_string(),
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let wm = disposition::commit_disposition(
            &tx,
            channel,
            epoch_id,
            record_id,
            event_id,
            event_timestamp,
            disposition,
        )?;
        tx.commit()?;
        Ok(wm)
    }

    /// Commits a sequence gap or circular retention gap.
    ///
    /// Rejects database expansion if emergency host disk guard is active (`halt_expansion == true`).
    pub fn commit_gap(
        &mut self,
        channel: &str,
        epoch_id: i64,
        start: i64,
        end: i64,
        kind: GapKind,
        reason: &str,
    ) -> rusqlite::Result<Watermarks> {
        if self.halt_expansion {
            return Err(rusqlite::Error::InvalidParameterName(
                "emergency host disk guard active: database expansion halted".to_string(),
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let wm = disposition::commit_gap(&tx, channel, epoch_id, start, end, kind, reason)?;
        tx.commit()?;
        Ok(wm)
    }

    /// Marks records as acknowledged and advances delivery watermarks.
    pub fn acknowledge_records(
        &mut self,
        channel: &str,
        epoch_id: i64,
        record_ids: &[i64],
    ) -> rusqlite::Result<Watermarks> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let wm = disposition::acknowledge_records(&tx, channel, epoch_id, record_ids)?;
        tx.commit()?;
        Ok(wm)
    }

    /// Prunes acknowledged records from the active queue.
    pub fn prune_acknowledged_records(
        &mut self,
        channel: &str,
        epoch_id: i64,
        record_ids: &[i64],
    ) -> rusqlite::Result<usize> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count = disposition::prune_acknowledged_records(&tx, channel, epoch_id, record_ids)?;
        tx.commit()?;
        Ok(count)
    }

    /// Prunes historical disposition, filtered accounting, and quarantine records for a CLOSED epoch.
    pub fn prune_closed_epoch_accounting(
        &mut self,
        channel: &str,
        epoch_id: i64,
    ) -> rusqlite::Result<usize> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count = disposition::prune_closed_epoch_accounting(&tx, channel, epoch_id)?;
        tx.commit()?;
        Ok(count)
    }

    /// Resets in-flight and reserved-for-spill records back to queued upon startup crash recovery.
    pub fn reset_in_flight_to_pending(&mut self, channel: &str) -> rusqlite::Result<usize> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count = disposition::reset_in_flight_to_pending(&tx, channel)?;
        tx.commit()?;
        Ok(count)
    }

    /// Resets in-flight records back to queued upon startup recovery (calls `reset_in_flight_to_pending`).
    pub fn reset_in_flight_records(&mut self, channel: &str) -> rusqlite::Result<usize> {
        self.reset_in_flight_to_pending(channel)
    }

    /// Returns the lifecycle status ('ACTIVE', 'DRAINING', 'CLOSED') of an epoch.
    pub fn epoch_status(&self, channel: &str, epoch_id: i64) -> rusqlite::Result<Option<String>> {
        epochs::epoch_status(&self.connection, channel, epoch_id)
    }

    /// Returns the active epoch_id for a channel.
    pub fn active_epoch(&self, channel: &str) -> rusqlite::Result<Option<i64>> {
        epochs::active_epoch(&self.connection, channel)
    }

    /// Returns the number of events in `event_queue` for a channel (and optionally epoch).
    pub fn queue_count(&self, channel: &str, epoch_id: Option<i64>) -> rusqlite::Result<usize> {
        match epoch_id {
            Some(epoch) => self.connection.query_row(
                "SELECT COUNT(*) FROM event_queue WHERE channel = ?1 AND epoch_id = ?2",
                params![channel, epoch],
                |row| row.get(0),
            ),
            None => self.connection.query_row(
                "SELECT COUNT(*) FROM event_queue WHERE channel = ?1",
                [channel],
                |row| row.get(0),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NormalizedEvent, QuarantineCategory, QuarantineRecord};
    use std::collections::BTreeMap;

    fn sample_event(channel: &str, record_id: i64, event_id: i32) -> NormalizedEvent {
        NormalizedEvent {
            timestamp: "2026-11-24T12:00:00Z".to_string(),
            event_timestamp: "2026-11-24T12:00:00Z".to_string(),
            channel: channel.to_string(),
            source: "Microsoft-Windows-Security-Auditing".to_string(),
            event_id,
            record_id,
            event_type: "Logon".to_string(),
            hostname: "TEST-HOST".to_string(),
            computer: "TEST-HOST".to_string(),
            device_id: "DEV-001".to_string(),
            username: "Alice".to_string(),
            user: "Alice".to_string(),
            process_name: "explorer.exe".to_string(),
            parent_process: "".to_string(),
            command_line: "".to_string(),
            file_path: "".to_string(),
            source_ip: None,
            destination_ip: "".to_string(),
            destination_port: None,
            logon_type: None,
            status: "SUCCESS".to_string(),
            metadata: BTreeMap::new(),
        }
    }

    fn sample_quarantine(channel: &str, record_id: i64) -> QuarantineRecord {
        QuarantineRecord {
            channel: channel.to_string(),
            record_id: Some(record_id),
            event_id: Some(4624),
            event_timestamp: Some("2026-11-24T12:00:00Z".to_string()),
            error_category: QuarantineCategory::MalformedXml,
            parser_error: "Unexpected EOF in XML stream".to_string(),
            raw_xml_bounded: "<Event>...".to_string(),
            raw_xml_bytes: 10,
            raw_xml_sha256: "deadbeefcafebabe".to_string(),
            quarantined_at: "2026-11-24T12:00:00Z".to_string(),
        }
    }

    #[test]
    fn test_schema_initialization_and_pragmas() {
        let store = QueueStore::open_in_memory().expect("open_in_memory must succeed");
        assert_eq!(store.synchronous().unwrap(), 1); // 1 = NORMAL
    }

    #[test]
    fn test_begin_epoch_base_1() {
        let mut store = QueueStore::open_in_memory().unwrap();
        let wm = store.begin_epoch("Security", 1, 1).unwrap();
        assert_eq!(
            wm,
            Watermarks {
                collection: 0,
                accounting: 0,
                delivery: 0
            }
        );
        assert_eq!(store.active_epoch("Security").unwrap(), Some(1));
        assert_eq!(
            store.epoch_status("Security", 1).unwrap(),
            Some("ACTIVE".to_string())
        );
    }

    #[test]
    fn test_begin_epoch_base_greater_than_1() {
        let mut store = QueueStore::open_in_memory().unwrap();
        let wm = store.begin_epoch("Security", 1, 100).unwrap();
        assert_eq!(
            wm,
            Watermarks {
                collection: 99,
                accounting: 99,
                delivery: 99
            }
        );

        // Verify retention gap recorded
        let count: i64 = store
            .connection()
            .query_row(
                "SELECT lost_count FROM retention_gaps WHERE channel = 'Security' AND epoch_id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 99);
    }

    #[test]
    fn test_sequential_advancement_and_dispositions() {
        let mut store = QueueStore::open_in_memory().unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        // 1. Commit record 1 (Queued)
        let ev1 = sample_event("Security", 1, 4624);
        let wm1 = store
            .commit_disposition(
                "Security",
                1,
                1,
                Some(4624),
                Some("2026-11-24T12:00:00Z"),
                TerminalDisposition::Queued(&ev1),
            )
            .unwrap();
        assert_eq!(
            wm1,
            Watermarks {
                collection: 1,
                accounting: 1,
                delivery: 0
            }
        );

        // 2. Commit record 2 (Filtered)
        let wm2 = store
            .commit_disposition(
                "Security",
                1,
                2,
                Some(4672),
                Some("2026-11-24T12:00:01Z"),
                TerminalDisposition::Filtered { event_id: 4672 },
            )
            .unwrap();
        assert_eq!(
            wm2,
            Watermarks {
                collection: 2,
                accounting: 2,
                delivery: 0
            }
        );

        // 3. Commit record 3 (Quarantined)
        let q3 = sample_quarantine("Security", 3);
        let wm3 = store
            .commit_disposition(
                "Security",
                1,
                3,
                Some(4624),
                Some("2026-11-24T12:00:02Z"),
                TerminalDisposition::Quarantined(&q3),
            )
            .unwrap();
        assert_eq!(
            wm3,
            Watermarks {
                collection: 3,
                accounting: 3,
                delivery: 0
            }
        );

        // 4. Acknowledge record 1: Non-eligible records 2 & 3 must NOT block delivery!
        let wm_ack = store.acknowledge_records("Security", 1, &[1]).unwrap();
        assert_eq!(
            wm_ack,
            Watermarks {
                collection: 3,
                accounting: 3,
                delivery: 3
            }
        );
    }

    #[test]
    fn test_out_of_order_insertion_accounting_stalling() {
        let mut store = QueueStore::open_in_memory().unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        // Commit record 1
        let ev1 = sample_event("Security", 1, 4624);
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

        // Commit record 3 (record 2 is missing!)
        let ev3 = sample_event("Security", 3, 4688);
        let wm3 = store
            .commit_disposition(
                "Security",
                1,
                3,
                Some(4688),
                None,
                TerminalDisposition::Queued(&ev3),
            )
            .unwrap();
        // Accounting watermark must stay at 1 because record 2 is unaccounted!
        assert_eq!(
            wm3,
            Watermarks {
                collection: 3,
                accounting: 1,
                delivery: 0
            }
        );

        // Now commit record 2 (Filtered)
        let wm2 = store
            .commit_disposition(
                "Security",
                1,
                2,
                Some(4672),
                None,
                TerminalDisposition::Filtered { event_id: 4672 },
            )
            .unwrap();
        // Contiguity restored! Accounting jumps to 3!
        assert_eq!(
            wm2,
            Watermarks {
                collection: 3,
                accounting: 3,
                delivery: 0
            }
        );

        // Acknowledge record 1
        let wm_ack1 = store.acknowledge_records("Security", 1, &[1]).unwrap();
        // Record 1 ACKed, record 2 is filtered (satisfied), record 3 queued not acked -> delivery is 2!
        assert_eq!(
            wm_ack1,
            Watermarks {
                collection: 3,
                accounting: 3,
                delivery: 2
            }
        );

        // Acknowledge record 3
        let wm_ack3 = store.acknowledge_records("Security", 1, &[3]).unwrap();
        assert_eq!(
            wm_ack3,
            Watermarks {
                collection: 3,
                accounting: 3,
                delivery: 3
            }
        );
    }

    #[test]
    fn test_duplicate_record_rejection() {
        let mut store = QueueStore::open_in_memory().unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        let ev1 = sample_event("Security", 1, 4624);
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

        // Duplicate insert with Queued must fail
        let dup_res = store.commit_disposition(
            "Security",
            1,
            1,
            Some(4624),
            None,
            TerminalDisposition::Queued(&ev1),
        );
        assert!(dup_res.is_err());

        // DuplicateIdempotent must succeed
        let idemp_res = store.commit_disposition(
            "Security",
            1,
            1,
            Some(4624),
            None,
            TerminalDisposition::DuplicateIdempotent,
        );
        assert!(idemp_res.is_ok());
    }

    #[test]
    fn test_sequence_gap_advancement() {
        let mut store = QueueStore::open_in_memory().unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        let ev1 = sample_event("Security", 1, 4624);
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

        // Commit sequence jump gap for records 2..10
        let wm_gap = store
            .commit_gap(
                "Security",
                1,
                2,
                10,
                GapKind::SequenceJump,
                "Win32 sequence jump",
            )
            .unwrap();
        assert_eq!(
            wm_gap,
            Watermarks {
                collection: 10,
                accounting: 10,
                delivery: 0
            }
        );

        // Acknowledge 1 -> delivery jumps past gap to 10!
        let wm_ack = store.acknowledge_records("Security", 1, &[1]).unwrap();
        assert_eq!(
            wm_ack,
            Watermarks {
                collection: 10,
                accounting: 10,
                delivery: 10
            }
        );
    }

    #[test]
    fn test_epoch_transition_and_4_point_closure() {
        let mut store = QueueStore::open_in_memory().unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        let ev1 = sample_event("Security", 1, 4624);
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

        // Transition epoch 1 -> 2
        let wm_new = store.transition_epoch("Security", 1, 2, 1).unwrap();
        assert_eq!(
            wm_new,
            Watermarks {
                collection: 0,
                accounting: 0,
                delivery: 0
            }
        );
        assert_eq!(
            store.epoch_status("Security", 1).unwrap(),
            Some("DRAINING".to_string())
        );
        assert_eq!(
            store.epoch_status("Security", 2).unwrap(),
            Some("ACTIVE".to_string())
        );

        // Attempt closure: Condition 1 fails (queue has record 1), Condition 4 fails (del=0 != acc=1)
        assert!(!store.close_drained_epoch("Security", 1).unwrap());

        // Acknowledge record 1 from draining epoch
        store.acknowledge_records("Security", 1, &[1]).unwrap();

        // Attempt closure: Condition 1 still fails because record 1 is in queue with status 'ACKED'
        // Wait, condition 1 is: status IN ('QUEUED', 'IN_FLIGHT')!
        // Record 1 status is now 'ACKED', so status IN ('QUEUED', 'IN_FLIGHT') is 0!
        // Condition 2: spill manifest has 0 items (0)
        // Condition 3: dispatch ledger has 0 items (0)
        // Condition 4: frozen_del == frozen_acc (both 1)
        // Now all 4 conditions are met!
        assert!(store.close_drained_epoch("Security", 1).unwrap());
        assert_eq!(
            store.epoch_status("Security", 1).unwrap(),
            Some("CLOSED".to_string())
        );
    }

    #[test]
    fn test_4_point_closure_blocked_by_spill_or_ledger() {
        let mut store = QueueStore::open_in_memory().unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        let ev1 = sample_event("Security", 1, 4624);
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

        store.transition_epoch("Security", 1, 2, 1).unwrap();

        // Insert pending spill manifest partition for epoch 1
        store.connection().execute(
            "INSERT INTO spill_manifest (partition_id, channel, epoch_id, file_path, event_count, first_record_id, last_record_id, status, created_at)
             VALUES ('spill-1', 'Security', 1, 'spill/part1.db', 10, 1, 10, 'PENDING', '2026-11-24T12:00:00Z')",
            [],
        ).unwrap();

        // Closure blocked by pending spill partition
        assert!(!store.close_drained_epoch("Security", 1).unwrap());

        // Update spill partition to DRAINED
        store
            .connection()
            .execute(
                "UPDATE spill_manifest SET status = 'DRAINED' WHERE partition_id = 'spill-1'",
                [],
            )
            .unwrap();

        // Insert in-flight dispatch ledger entry
        store.connection().execute(
            "INSERT INTO dispatch_ledger (batch_id, channel, epoch_id, first_record_id, last_record_id, total_events, payload_sha256, row_identifiers_json, dispatched_at, status)
             VALUES ('batch-1', 'Security', 1, 1, 1, 1, 'hash', '[]', '2026-11-24T12:00:00Z', 'IN_FLIGHT')",
            [],
        ).unwrap();

        // Closure blocked by in-flight dispatch
        assert!(!store.close_drained_epoch("Security", 1).unwrap());

        // Resolve dispatch ledger entry
        store
            .connection()
            .execute(
                "UPDATE dispatch_ledger SET status = 'ACKED' WHERE batch_id = 'batch-1'",
                [],
            )
            .unwrap();

        // Now closure succeeds!
        assert!(store.close_drained_epoch("Security", 1).unwrap());
        assert_eq!(
            store.epoch_status("Security", 1).unwrap(),
            Some("CLOSED".to_string())
        );
    }

    #[test]
    fn test_reset_in_flight_recovery() {
        let mut store = QueueStore::open_in_memory().unwrap();
        store.begin_epoch("Security", 1, 1).unwrap();

        let ev1 = sample_event("Security", 1, 4624);
        let ev2 = sample_event("Security", 2, 4625);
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
                Some(4625),
                None,
                TerminalDisposition::Queued(&ev2),
            )
            .unwrap();

        // Set record 1 status to IN_FLIGHT, and record 2 to RESERVED_FOR_SPILL
        store.connection().execute(
            "UPDATE event_queue SET status = 'IN_FLIGHT', batch_id = 'b1' WHERE channel = 'Security' AND record_id = 1",
            [],
        ).unwrap();
        store.connection().execute(
            "UPDATE event_queue SET status = 'RESERVED_FOR_SPILL' WHERE channel = 'Security' AND record_id = 2",
            [],
        ).unwrap();
        store.connection().execute(
            "INSERT INTO dispatch_ledger (batch_id, channel, epoch_id, first_record_id, last_record_id, total_events, payload_sha256, row_identifiers_json, dispatched_at, status)
             VALUES ('b1', 'Security', 1, 1, 1, 1, 'hash', '[]', '2026-11-24T12:00:00Z', 'IN_FLIGHT')",
            [],
        ).unwrap();

        let reset_count = store.reset_in_flight_to_pending("Security").unwrap();
        assert_eq!(reset_count, 2);

        // Verify status of both records returned to QUEUED and ledger marked AMBIGUOUS
        let q1_status: String = store
            .connection()
            .query_row(
                "SELECT status FROM event_queue WHERE channel = 'Security' AND record_id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(q1_status, "QUEUED");

        let q2_status: String = store
            .connection()
            .query_row(
                "SELECT status FROM event_queue WHERE channel = 'Security' AND record_id = 2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(q2_status, "QUEUED");

        let l_status: String = store
            .connection()
            .query_row(
                "SELECT status FROM dispatch_ledger WHERE batch_id = 'b1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(l_status, "AMBIGUOUS");
    }
}
