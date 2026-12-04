use async_trait::async_trait;
use sentineltwin_domain::AuditLogEntry;
use sqlx::PgPool;

use crate::error::StorageError;

#[async_trait]
pub trait AuditRepository: Send + Sync {
    async fn record(&self, entry: &AuditLogEntry) -> Result<(), StorageError>;
}

pub struct PgAuditRepository {
    pool: PgPool,
}

impl PgAuditRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl AuditRepository for PgAuditRepository {
    async fn record(&self, entry: &AuditLogEntry) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO audit_logs (id, org_id, actor_user_id, action, target_type, target_id, metadata, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(entry.id)
        .bind(entry.org_id)
        .bind(entry.actor_user_id)
        .bind(&entry.action)
        .bind(&entry.target_type)
        .bind(&entry.target_id)
        .bind(&entry.metadata)
        .bind(entry.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
