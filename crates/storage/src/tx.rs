use sqlx::{PgPool, Postgres, Transaction};

use crate::error::StorageError;

/// Acquire a per-operation PostgreSQL transaction from the managed pool.
pub async fn begin_tx(pool: &PgPool) -> Result<Transaction<'_, Postgres>, StorageError> {
    pool.begin().await.map_err(StorageError::from)
}
