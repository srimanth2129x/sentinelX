use std::time::Duration;

use sqlx::PgPool;

use crate::error::StorageError;

/// Execute a lightweight `SELECT 1` readiness probe against PostgreSQL.
pub async fn probe_postgres(pool: &PgPool, timeout_secs: u64) -> Result<(), StorageError> {
    let duration = Duration::from_secs(timeout_secs.max(1));
    tokio::time::timeout(duration, sqlx::query("SELECT 1").execute(pool))
        .await
        .map_err(|_| StorageError::Connection("PostgreSQL readiness probe timed out".to_string()))?
        .map_err(StorageError::from)?;
    Ok(())
}
