use std::fmt;

use crate::error::StorageError;

/// Provisional PostgreSQL connection pool configuration.
///
/// NOTE: Default pool sizes and timeouts are provisional development defaults,
/// not measured or final enterprise production settings.
#[derive(Clone)]
pub struct DbPoolConfig {
    pub database_url: String,
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    pub max_lifetime_secs: u64,
}

impl fmt::Debug for DbPoolConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbPoolConfig")
            .field("database_url", &"[REDACTED]")
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("acquire_timeout_secs", &self.acquire_timeout_secs)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .field("max_lifetime_secs", &self.max_lifetime_secs)
            .finish()
    }
}

impl DbPoolConfig {
    /// Provisional defaults for initial foundation wiring (not final enterprise tuning).
    pub const PROVISIONAL_MAX_CONNECTIONS: u32 = 10;
    pub const PROVISIONAL_MIN_CONNECTIONS: u32 = 0;
    pub const PROVISIONAL_ACQUIRE_TIMEOUT_SECS: u64 = 5;
    pub const PROVISIONAL_IDLE_TIMEOUT_SECS: u64 = 600;
    pub const PROVISIONAL_MAX_LIFETIME_SECS: u64 = 1800;

    pub fn new(database_url: impl Into<String>) -> Result<Self, StorageError> {
        let cfg = Self {
            database_url: database_url.into().trim().to_string(),
            max_connections: Self::PROVISIONAL_MAX_CONNECTIONS,
            min_connections: Self::PROVISIONAL_MIN_CONNECTIONS,
            acquire_timeout_secs: Self::PROVISIONAL_ACQUIRE_TIMEOUT_SECS,
            idle_timeout_secs: Self::PROVISIONAL_IDLE_TIMEOUT_SECS,
            max_lifetime_secs: Self::PROVISIONAL_MAX_LIFETIME_SECS,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), StorageError> {
        if self.database_url.is_empty() {
            return Err(StorageError::InvalidConfig(
                "DATABASE_URL must not be empty".to_string(),
            ));
        }
        if self.database_url.starts_with("sqlite:") {
            return Err(StorageError::InvalidConfig(
                "SQLite is prohibited; PostgreSQL is required".to_string(),
            ));
        }
        if !(self.database_url.starts_with("postgres://")
            || self.database_url.starts_with("postgresql://"))
        {
            return Err(StorageError::InvalidConfig(
                "DATABASE_URL must use postgres:// or postgresql:// scheme".to_string(),
            ));
        }
        if self.max_connections == 0 {
            return Err(StorageError::InvalidConfig(
                "max_connections must be greater than 0".to_string(),
            ));
        }
        if self.min_connections > self.max_connections {
            return Err(StorageError::InvalidConfig(
                "min_connections cannot exceed max_connections".to_string(),
            ));
        }
        if self.acquire_timeout_secs == 0 {
            return Err(StorageError::InvalidConfig(
                "acquire_timeout_secs must be greater than 0".to_string(),
            ));
        }
        Ok(())
    }
}
