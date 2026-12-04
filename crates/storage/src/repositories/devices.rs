use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sentineltwin_domain::{Device, DeviceTrustStatus};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::error::StorageError;

#[async_trait]
pub trait DeviceRepository: Send + Sync {
    async fn list_by_org(&self, org_id: Uuid) -> Result<Vec<Device>, StorageError>;
    async fn find_by_id_for_auth(&self, device_id: &str) -> Result<Option<Device>, StorageError>;
    async fn find_by_id_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
    ) -> Result<Option<Device>, StorageError>;
    async fn upsert_pending_registration(&self, device: &Device) -> Result<(), StorageError>;
    async fn touch_last_seen_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), StorageError>;
    async fn update_trust_status_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
        status: DeviceTrustStatus,
        token_hash: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<Device>, StorageError>;
    async fn rotate_token_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
        new_token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Device>, StorageError>;
}

pub struct PgDeviceRepository {
    pool: PgPool,
}

impl PgDeviceRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    fn map_row(r: sqlx::postgres::PgRow) -> Result<Device, StorageError> {
        let status_str: String = r.try_get("auth_status")?;
        let auth_status = DeviceTrustStatus::parse(&status_str).ok_or_else(|| {
            StorageError::Query(format!(
                "invalid auth_status value in database: '{status_str}'"
            ))
        })?;
        Ok(Device {
            id: r.try_get::<String, _>("id")?,
            org_id: r.try_get::<Uuid, _>("org_id")?,
            hostname: r.try_get::<String, _>("hostname")?,
            os: r.try_get::<String, _>("os")?,
            source_ip: r.try_get::<Option<String>, _>("source_ip")?,
            auth_status,
            sensor_token_hash: r.try_get::<Option<String>, _>("sensor_token_hash")?,
            token_version: r.try_get::<i32, _>("token_version")?,
            last_seen: r.try_get::<Option<DateTime<Utc>>, _>("last_seen")?,
            created_at: r.try_get::<DateTime<Utc>, _>("created_at")?,
            updated_at: r.try_get::<DateTime<Utc>, _>("updated_at")?,
        })
    }
}

#[async_trait]
impl DeviceRepository for PgDeviceRepository {
    async fn list_by_org(&self, org_id: Uuid) -> Result<Vec<Device>, StorageError> {
        let rows = sqlx::query(
            "SELECT id, org_id, hostname, os, source_ip, auth_status, sensor_token_hash,
                    token_version, last_seen, created_at, updated_at
             FROM devices WHERE org_id = $1 ORDER BY created_at DESC",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(Self::map_row).collect()
    }

    async fn find_by_id_for_auth(&self, device_id: &str) -> Result<Option<Device>, StorageError> {
        let row = sqlx::query(
            "SELECT id, org_id, hostname, os, source_ip, auth_status, sensor_token_hash,
                    token_version, last_seen, created_at, updated_at
             FROM devices WHERE id = $1",
        )
        .bind(device_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(Self::map_row).transpose()
    }

    async fn find_by_id_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
    ) -> Result<Option<Device>, StorageError> {
        let row = sqlx::query(
            "SELECT id, org_id, hostname, os, source_ip, auth_status, sensor_token_hash,
                    token_version, last_seen, created_at, updated_at
             FROM devices WHERE id = $1 AND org_id = $2",
        )
        .bind(device_id)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(Self::map_row).transpose()
    }

    async fn upsert_pending_registration(&self, device: &Device) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO devices (
                id, org_id, hostname, os, source_ip, auth_status, sensor_token_hash,
                token_version, last_seen, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&device.id)
        .bind(device.org_id)
        .bind(&device.hostname)
        .bind(&device.os)
        .bind(&device.source_ip)
        .bind(device.auth_status.as_str())
        .bind(&device.sensor_token_hash)
        .bind(device.token_version)
        .bind(device.last_seen)
        .bind(device.created_at)
        .bind(device.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn touch_last_seen_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE devices SET last_seen = $1, updated_at = $1
             WHERE id = $2 AND org_id = $3",
        )
        .bind(now)
        .bind(device_id)
        .bind(org_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn update_trust_status_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
        status: DeviceTrustStatus,
        token_hash: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<Device>, StorageError> {
        let row = sqlx::query(
            "UPDATE devices
             SET auth_status = $1,
                 sensor_token_hash = COALESCE($2, sensor_token_hash),
                 updated_at = $3
             WHERE id = $4 AND org_id = $5
             RETURNING id, org_id, hostname, os, source_ip, auth_status, sensor_token_hash,
                       token_version, last_seen, created_at, updated_at",
        )
        .bind(status.as_str())
        .bind(token_hash)
        .bind(now)
        .bind(device_id)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(Self::map_row).transpose()
    }

    async fn rotate_token_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
        new_token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Device>, StorageError> {
        let row = sqlx::query(
            "UPDATE devices
             SET sensor_token_hash = $1,
                 token_version = token_version + 1,
                 updated_at = $2
             WHERE id = $3 AND org_id = $4 AND auth_status = 'AUTHORIZED'
             RETURNING id, org_id, hostname, os, source_ip, auth_status, sensor_token_hash,
                       token_version, last_seen, created_at, updated_at",
        )
        .bind(new_token_hash)
        .bind(now)
        .bind(device_id)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(Self::map_row).transpose()
    }
}
