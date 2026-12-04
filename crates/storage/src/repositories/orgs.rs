use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sentineltwin_domain::Organization;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::error::StorageError;

#[async_trait]
pub trait OrganizationRepository: Send + Sync {
    async fn count_all(&self) -> Result<i64, StorageError>;
    async fn find_by_enrollment_key_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<Organization>, StorageError>;
    async fn create(&self, org: &Organization) -> Result<(), StorageError>;
}

pub struct PgOrganizationRepository {
    pool: PgPool,
}

impl PgOrganizationRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl OrganizationRepository for PgOrganizationRepository {
    async fn count_all(&self) -> Result<i64, StorageError> {
        let row = sqlx::query("SELECT COUNT(*) AS cnt FROM organizations")
            .fetch_one(&self.pool)
            .await?;
        let count: i64 = row.try_get("cnt")?;
        Ok(count)
    }

    async fn find_by_enrollment_key_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<Organization>, StorageError> {
        let row = sqlx::query(
            "SELECT id, name, slug, enrollment_key_hash, created_at
             FROM organizations WHERE enrollment_key_hash = $1",
        )
        .bind(key_hash)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| Organization {
            id: r.get::<Uuid, _>("id"),
            name: r.get::<String, _>("name"),
            slug: r.get::<String, _>("slug"),
            enrollment_key_hash: r.get::<String, _>("enrollment_key_hash"),
            created_at: r.get::<DateTime<Utc>, _>("created_at"),
        }))
    }

    async fn create(&self, org: &Organization) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, enrollment_key_hash, created_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(org.id)
        .bind(&org.name)
        .bind(&org.slug)
        .bind(&org.enrollment_key_hash)
        .bind(org.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
