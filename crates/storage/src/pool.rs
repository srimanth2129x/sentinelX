use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

use crate::config::DbPoolConfig;
use crate::error::StorageError;

/// Create a lazy PostgreSQL connection pool with validated pool limits and timeouts.
///
/// Connections are acquired per-operation/per-request rather than sharing a single connection.
pub fn create_lazy_pool(config: &DbPoolConfig) -> Result<PgPool, StorageError> {
    config.validate()?;

    let pool = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .min_connections(config.min_connections)
        .acquire_timeout(Duration::from_secs(config.acquire_timeout_secs))
        .idle_timeout(Some(Duration::from_secs(config.idle_timeout_secs)))
        .max_lifetime(Some(Duration::from_secs(config.max_lifetime_secs)))
        .connect_lazy(&config.database_url)?;

    Ok(pool)
}
