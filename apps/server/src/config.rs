use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

use http::HeaderValue;
use sentineltwin_ingestion::IngestionConfig;
use thiserror::Error;

/// Runtime environment mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Development,
    Test,
    Production,
}

impl Environment {
    fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "development" | "dev" => Ok(Self::Development),
            "test" => Ok(Self::Test),
            "production" | "prod" => Ok(Self::Production),
            other => Err(ConfigError::InvalidValue {
                key: "SENTINEL_ENV",
                reason: format!("unsupported environment '{other}'"),
            }),
        }
    }
}

/// Configuration loading and validation errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("missing required configuration key: {0}")]
    MissingRequired(&'static str),
    #[error("invalid configuration value for {key}: {reason}")]
    InvalidValue { key: &'static str, reason: String },
}

/// Validated central server configuration.
#[derive(Clone)]
pub struct Settings {
    pub app_name: String,
    pub app_version: String,
    pub environment: Environment,
    pub host: IpAddr,
    pub port: u16,
    pub log_level: String,
    pub log_json: bool,
    pub cors_origins: Vec<HeaderValue>,
    pub database_url: Option<String>,
    pub db_max_connections: u32,
    pub db_acquire_timeout_secs: u64,
    pub ingestion: IngestionConfig,
    pub auth_secret: Option<String>,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("app_name", &self.app_name)
            .field("app_version", &self.app_version)
            .field("environment", &self.environment)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("log_level", &self.log_level)
            .field("log_json", &self.log_json)
            .field("cors_origins_count", &self.cors_origins.len())
            .field("database_url", &self.database_url.as_ref().map(|_| "[REDACTED]"))
            .field("db_max_connections", &self.db_max_connections)
            .field("db_acquire_timeout_secs", &self.db_acquire_timeout_secs)
            .field("ingestion", &self.ingestion)
            .field("auth_secret", &self.auth_secret.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Settings {
    /// Load and validate settings from process environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        let map: HashMap<String, String> = std::env::vars().collect();
        Self::from_map(&map)
    }

    /// Load and validate settings from an explicit key-value map (testable without mutating global env).
    pub fn from_map(vars: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let env_raw = vars
            .get("SENTINEL_ENV")
            .map(String::as_str)
            .unwrap_or("development");
        let environment = Environment::parse(env_raw)?;

        let host_raw = vars
            .get("SENTINEL_HOST")
            .map(String::as_str)
            .unwrap_or("127.0.0.1");
        let host: IpAddr = host_raw.trim().parse().map_err(|_| ConfigError::InvalidValue {
            key: "SENTINEL_HOST",
            reason: "must be a valid IP address".to_string(),
        })?;

        let port_raw = vars
            .get("SENTINEL_PORT")
            .map(String::as_str)
            .unwrap_or("8080");
        let port: u16 = port_raw.trim().parse().map_err(|_| ConfigError::InvalidValue {
            key: "SENTINEL_PORT",
            reason: "must be a valid TCP port (1-65535)".to_string(),
        })?;
        if port == 0 {
            return Err(ConfigError::InvalidValue {
                key: "SENTINEL_PORT",
                reason: "port 0 is not permitted".to_string(),
            });
        }

        let log_level = vars
            .get("SENTINEL_LOG_LEVEL")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "info".to_string());

        let log_format = vars
            .get("SENTINEL_LOG_FORMAT")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| {
                if environment == Environment::Production {
                    "json".to_string()
                } else {
                    "pretty".to_string()
                }
            });
        let log_json = match log_format.as_str() {
            "json" => true,
            "pretty" | "compact" => false,
            other => {
                return Err(ConfigError::InvalidValue {
                    key: "SENTINEL_LOG_FORMAT",
                    reason: format!("unsupported log format '{other}'"),
                });
            }
        };

        let cors_raw = vars
            .get("SENTINEL_CORS_ORIGINS")
            .map(String::as_str)
            .unwrap_or("http://localhost:1420,http://127.0.0.1:1420");
        let cors_origins = parse_cors_origins(cors_raw)?;

        let database_url = vars
            .get("DATABASE_URL")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if let Some(ref url) = database_url {
            validate_postgres_url(url)?;
        }

        let db_max_connections: u32 = vars
            .get("DB_MAX_CONNECTIONS")
            .map(String::as_str)
            .unwrap_or("10")
            .trim()
            .parse()
            .map_err(|_| ConfigError::InvalidValue {
                key: "DB_MAX_CONNECTIONS",
                reason: "must be a positive integer".to_string(),
            })?;
        if db_max_connections == 0 {
            return Err(ConfigError::InvalidValue {
                key: "DB_MAX_CONNECTIONS",
                reason: "must be greater than 0".to_string(),
            });
        }

        let db_acquire_timeout_secs: u64 = vars
            .get("DB_ACQUIRE_TIMEOUT_SECS")
            .map(String::as_str)
            .unwrap_or("5")
            .trim()
            .parse()
            .map_err(|_| ConfigError::InvalidValue {
                key: "DB_ACQUIRE_TIMEOUT_SECS",
                reason: "must be a positive integer".to_string(),
            })?;
        if db_acquire_timeout_secs == 0 {
            return Err(ConfigError::InvalidValue {
                key: "DB_ACQUIRE_TIMEOUT_SECS",
                reason: "must be greater than 0".to_string(),
            });
        }

        let ingestion = IngestionConfig {
            queue_capacity: parse_positive_usize(
                vars,
                "INGEST_QUEUE_CAPACITY",
                IngestionConfig::PROVISIONAL_QUEUE_CAPACITY,
            )?,
            worker_count: parse_positive_usize(
                vars,
                "INGEST_WORKER_COUNT",
                IngestionConfig::PROVISIONAL_WORKER_COUNT,
            )?,
            max_batch_events: parse_positive_usize(
                vars,
                "MAX_BATCH_EVENTS",
                IngestionConfig::PROVISIONAL_MAX_BATCH_EVENTS,
            )?,
            max_event_payload_bytes: parse_positive_usize(
                vars,
                "MAX_EVENT_PAYLOAD_BYTES",
                IngestionConfig::PROVISIONAL_MAX_EVENT_PAYLOAD_BYTES,
            )?,
            enable_analytics_bridge: parse_bool(vars, "INGEST_ENABLE_ANALYTICS_BRIDGE", false)?,
            use_native_mitre: parse_bool(vars, "INGEST_USE_NATIVE_MITRE", false)?,
            use_native_risk: parse_bool(vars, "INGEST_USE_NATIVE_RISK", false)?,
            use_native_correlator: parse_bool(vars, "INGEST_USE_NATIVE_CORRELATOR", false)?,
            use_native_cyberdna: parse_bool(vars, "INGEST_USE_NATIVE_CYBERDNA", false)?,
            pyo3_max_concurrent_calls: parse_positive_usize(
                vars,
                "PYO3_MAX_CONCURRENT_CALLS",
                IngestionConfig::PROVISIONAL_PYO3_MAX_CONCURRENT_CALLS,
            )?,
            pyo3_call_timeout_ms: parse_positive_u64(
                vars,
                "PYO3_CALL_TIMEOUT_MS",
                IngestionConfig::PROVISIONAL_PYO3_CALL_TIMEOUT_MS,
            )?,
        };
        ingestion.validate().map_err(|e| ConfigError::InvalidValue {
            key: "INGESTION_CONFIG",
            reason: e.to_string(),
        })?;

        let auth_secret = vars
            .get("SENTINEL_AUTH_SECRET")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        // Fail-closed validation in Production mode.
        if environment == Environment::Production {
            if database_url.is_none() {
                return Err(ConfigError::MissingRequired("DATABASE_URL"));
            }
            let secret = auth_secret
                .as_deref()
                .ok_or(ConfigError::MissingRequired("SENTINEL_AUTH_SECRET"))?;
            if secret.len() < 32 || secret.to_ascii_lowercase().contains("replace") {
                return Err(ConfigError::InvalidValue {
                    key: "SENTINEL_AUTH_SECRET",
                    reason: "must be at least 32 characters and not a placeholder in production"
                        .to_string(),
                });
            }
            if cors_origins.is_empty() {
                return Err(ConfigError::MissingRequired("SENTINEL_CORS_ORIGINS"));
            }
        }

        Ok(Self {
            app_name: "sentineltwin-server".to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            environment,
            host,
            port,
            log_level,
            log_json,
            cors_origins,
            database_url,
            db_max_connections,
            db_acquire_timeout_secs,
            ingestion,
            auth_secret,
        })
    }
}

fn parse_positive_usize(
    vars: &HashMap<String, String>,
    key: &'static str,
    default: usize,
) -> Result<usize, ConfigError> {
    let val = match vars.get(key) {
        Some(raw) => raw.trim().parse::<usize>().map_err(|_| ConfigError::InvalidValue {
            key,
            reason: "must be a positive integer".to_string(),
        })?,
        None => default,
    };
    if val == 0 {
        return Err(ConfigError::InvalidValue {
            key,
            reason: "must be greater than 0".to_string(),
        });
    }
    Ok(val)
}

fn parse_positive_u64(
    vars: &HashMap<String, String>,
    key: &'static str,
    default: u64,
) -> Result<u64, ConfigError> {
    let val = match vars.get(key) {
        Some(raw) => raw.trim().parse::<u64>().map_err(|_| ConfigError::InvalidValue {
            key,
            reason: "must be a positive integer".to_string(),
        })?,
        None => default,
    };
    if val == 0 {
        return Err(ConfigError::InvalidValue {
            key,
            reason: "must be greater than 0".to_string(),
        });
    }
    Ok(val)
}

fn parse_bool(
    vars: &HashMap<String, String>,
    key: &'static str,
    default: bool,
) -> Result<bool, ConfigError> {
    match vars.get(key) {
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            other => Err(ConfigError::InvalidValue {
                key,
                reason: format!("invalid boolean '{other}'"),
            }),
        },
        None => Ok(default),
    }
}

fn validate_postgres_url(url: &str) -> Result<(), ConfigError> {
    if url.starts_with("sqlite:") {
        return Err(ConfigError::InvalidValue {
            key: "DATABASE_URL",
            reason: "SQLite is prohibited; PostgreSQL is required".to_string(),
        });
    }
    if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
        return Err(ConfigError::InvalidValue {
            key: "DATABASE_URL",
            reason: "must use postgres:// or postgresql:// scheme".to_string(),
        });
    }
    Ok(())
}

fn parse_cors_origins(raw: &str) -> Result<Vec<HeaderValue>, ConfigError> {
    let mut origins = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if item == "*" {
            return Err(ConfigError::InvalidValue {
                key: "SENTINEL_CORS_ORIGINS",
                reason: "wildcard '*' origin is prohibited; specify explicit origins".to_string(),
            });
        }
        let header = HeaderValue::from_str(item).map_err(|_| ConfigError::InvalidValue {
            key: "SENTINEL_CORS_ORIGINS",
            reason: format!("invalid origin header value '{item}'"),
        })?;
        origins.push(header);
    }
    Ok(origins)
}
