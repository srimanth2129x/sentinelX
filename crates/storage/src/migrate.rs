use sqlx::PgPool;

use crate::error::StorageError;

/// Embedded SQLx migrator pointing to `crates/storage/migrations`.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Apply pending versioned SQLx migrations to the target PostgreSQL database.
pub async fn run_migrations(pool: &PgPool) -> Result<(), StorageError> {
    MIGRATOR.run(pool).await.map_err(StorageError::from)
}
