use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sentineltwin_domain::{BatchIngestOutcome, SingleIngestOutcome, TelemetryEventRecord};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::error::StorageError;

#[async_trait]
pub trait TelemetryRepository: Send + Sync {
    async fn ingest_single(
        &self,
        event: &TelemetryEventRecord,
    ) -> Result<SingleIngestOutcome, StorageError>;

    async fn ingest_batch(
        &self,
        org_id: Uuid,
        device_id: &str,
        batch_id: &str,
        transport: &str,
        events: &[TelemetryEventRecord],
        now: DateTime<Utc>,
    ) -> Result<BatchIngestOutcome, StorageError>;
}

pub struct PgTelemetryRepository {
    pool: PgPool,
}

impl PgTelemetryRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn insert_event_tx(
        tx: &mut Transaction<'_, Postgres>,
        ev: &TelemetryEventRecord,
    ) -> Result<SingleIngestOutcome, StorageError> {
        let result = sqlx::query(
            "INSERT INTO telemetry_events (
                id, org_id, device_id, channel, record_id, event_id, event_timestamp,
                source, event_type, hostname, username, process_name, command_line,
                source_ip, transport, raw_payload, ingested_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10, $11, $12, $13,
                $14, $15, $16, $17
             )
             ON CONFLICT (device_id, channel, record_id) WHERE record_id IS NOT NULL DO NOTHING",
        )
        .bind(ev.id)
        .bind(ev.org_id)
        .bind(&ev.device_id)
        .bind(&ev.channel)
        .bind(ev.record_id)
        .bind(ev.event_id)
        .bind(ev.event_timestamp)
        .bind(&ev.source)
        .bind(&ev.event_type)
        .bind(&ev.hostname)
        .bind(&ev.username)
        .bind(&ev.process_name)
        .bind(&ev.command_line)
        .bind(&ev.source_ip)
        .bind(&ev.transport)
        .bind(&ev.raw_payload)
        .bind(ev.ingested_at)
        .execute(&mut **tx)
        .await?;

        if result.rows_affected() == 0 {
            Ok(SingleIngestOutcome::DuplicateIgnored)
        } else {
            Ok(SingleIngestOutcome::Ingested)
        }
    }
}

#[async_trait]
impl TelemetryRepository for PgTelemetryRepository {
    async fn ingest_single(
        &self,
        event: &TelemetryEventRecord,
    ) -> Result<SingleIngestOutcome, StorageError> {
        let mut tx = self.pool.begin().await?;
        let outcome = Self::insert_event_tx(&mut tx, event).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn ingest_batch(
        &self,
        org_id: Uuid,
        device_id: &str,
        batch_id: &str,
        transport: &str,
        events: &[TelemetryEventRecord],
        now: DateTime<Utc>,
    ) -> Result<BatchIngestOutcome, StorageError> {
        let mut tx = self.pool.begin().await?;

        let claimed = sqlx::query(
            "INSERT INTO processed_batches (org_id, batch_id, device_id, transport, event_count, processed_at)
             VALUES ($1, $2, $3, $4, 0, $5)
             ON CONFLICT (org_id, batch_id) DO NOTHING
             RETURNING batch_id",
        )
        .bind(org_id)
        .bind(batch_id)
        .bind(device_id)
        .bind(transport)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;

        if claimed.is_none() {
            tx.rollback().await?;
            return Ok(BatchIngestOutcome {
                duplicate_batch: true,
                processed_events: 0,
                duplicate_events: 0,
                total_events: events.len(),
                ingested_indices: Vec::new(),
            });
        }

        let mut processed = 0usize;
        let mut duplicates = 0usize;
        let mut ingested_indices = Vec::new();
        for (idx, ev) in events.iter().enumerate() {
            match Self::insert_event_tx(&mut tx, ev).await? {
                SingleIngestOutcome::Ingested => {
                    processed += 1;
                    ingested_indices.push(idx);
                }
                SingleIngestOutcome::DuplicateIgnored => duplicates += 1,
            }
        }

        sqlx::query(
            "UPDATE processed_batches SET event_count = $1
             WHERE org_id = $2 AND batch_id = $3",
        )
        .bind(processed as i32)
        .bind(org_id)
        .bind(batch_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok(BatchIngestOutcome {
            duplicate_batch: false,
            processed_events: processed,
            duplicate_events: duplicates,
            total_events: events.len(),
            ingested_indices,
        })
    }
}
