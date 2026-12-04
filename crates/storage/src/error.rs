use thiserror::Error;

/// Storage layer errors with credential-safe display messages.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("invalid database configuration: {0}")]
    InvalidConfig(String),

    #[error("database pool/connection error: {0}")]
    Connection(String),

    #[error("database query/transaction error: {0}")]
    Query(String),

    #[error("database migration error: {0}")]
    Migration(String),
}

impl From<sqlx::Error> for StorageError {
    fn from(err: sqlx::Error) -> Self {
        match err {
            sqlx::Error::Configuration(e) => Self::InvalidConfig(e.to_string()),
            sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_) => {
                Self::Connection(err.to_string())
            }
            other => Self::Query(other.to_string()),
        }
    }
}

impl From<sqlx::migrate::MigrateError> for StorageError {
    fn from(err: sqlx::migrate::MigrateError) -> Self {
        Self::Migration(err.to_string())
    }
}
