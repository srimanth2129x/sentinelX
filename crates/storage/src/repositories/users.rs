use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sentineltwin_domain::{Role, User};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::error::StorageError;

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn find_by_email(&self, email: &str) -> Result<Option<User>, StorageError>;
    async fn find_by_id_in_org(
        &self,
        user_id: Uuid,
        org_id: Uuid,
    ) -> Result<Option<User>, StorageError>;
    async fn create(&self, user: &User) -> Result<(), StorageError>;
}

pub struct PgUserRepository {
    pool: PgPool,
}

impl PgUserRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    fn map_row(r: sqlx::postgres::PgRow) -> Result<User, StorageError> {
        let role_str: String = r.try_get("role")?;
        let role = Role::parse(&role_str).ok_or_else(|| {
            StorageError::Query(format!("invalid role value in database: '{role_str}'"))
        })?;
        Ok(User {
            id: r.try_get::<Uuid, _>("id")?,
            org_id: r.try_get::<Uuid, _>("org_id")?,
            email: r.try_get::<String, _>("email")?,
            password_hash: r.try_get::<String, _>("password_hash")?,
            role,
            is_active: r.try_get::<bool, _>("is_active")?,
            created_at: r.try_get::<DateTime<Utc>, _>("created_at")?,
        })
    }
}

#[async_trait]
impl UserRepository for PgUserRepository {
    async fn find_by_email(&self, email: &str) -> Result<Option<User>, StorageError> {
        let row = sqlx::query(
            "SELECT id, org_id, email, password_hash, role, is_active, created_at
             FROM users WHERE LOWER(email) = LOWER($1)",
        )
        .bind(email.trim())
        .fetch_optional(&self.pool)
        .await?;

        row.map(Self::map_row).transpose()
    }

    async fn find_by_id_in_org(
        &self,
        user_id: Uuid,
        org_id: Uuid,
    ) -> Result<Option<User>, StorageError> {
        let row = sqlx::query(
            "SELECT id, org_id, email, password_hash, role, is_active, created_at
             FROM users WHERE id = $1 AND org_id = $2",
        )
        .bind(user_id)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(Self::map_row).transpose()
    }

    async fn create(&self, user: &User) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO users (id, org_id, email, password_hash, role, is_active, created_at)
             VALUES ($1, $2, LOWER($3), $4, $5, $6, $7)",
        )
        .bind(user.id)
        .bind(user.org_id)
        .bind(user.email.trim())
        .bind(&user.password_hash)
        .bind(user.role.as_str())
        .bind(user.is_active)
        .bind(user.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
