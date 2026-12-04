use sentineltwin_storage::{create_lazy_pool, probe_postgres, DbPoolConfig, StorageError};

#[test]
fn pool_config_rejects_sqlite_and_invalid_schemes() {
    assert!(matches!(
        DbPoolConfig::new(""),
        Err(StorageError::InvalidConfig(_))
    ));
    assert!(matches!(
        DbPoolConfig::new("sqlite://local.db"),
        Err(StorageError::InvalidConfig(_))
    ));
    assert!(matches!(
        DbPoolConfig::new("mysql://user:pass@localhost/db"),
        Err(StorageError::InvalidConfig(_))
    ));
}

#[test]
fn pool_config_validates_bounds_and_redacts_debug() {
    let mut cfg = DbPoolConfig::new("postgres://user:supersecret@127.0.0.1:5432/sentineltwin")
        .expect("valid postgres URL");
    let debug_str = format!("{cfg:?}");
    assert!(!debug_str.contains("supersecret"));
    assert!(debug_str.contains("[REDACTED]"));

    cfg.max_connections = 0;
    assert!(matches!(
        cfg.validate(),
        Err(StorageError::InvalidConfig(_))
    ));

    cfg.max_connections = 4;
    cfg.min_connections = 5;
    assert!(matches!(
        cfg.validate(),
        Err(StorageError::InvalidConfig(_))
    ));

    cfg.min_connections = 1;
    cfg.acquire_timeout_secs = 0;
    assert!(matches!(
        cfg.validate(),
        Err(StorageError::InvalidConfig(_))
    ));
}

#[tokio::test]
async fn lazy_pool_probe_fails_truthfully_when_postgres_unreachable() {
    let mut cfg = DbPoolConfig::new("postgres://postgres:secret@127.0.0.1:1/sentineltwin")
        .expect("valid config");
    cfg.acquire_timeout_secs = 1;

    let pool = create_lazy_pool(&cfg).expect("lazy pool creation should succeed");
    let err = probe_postgres(&pool, 1)
        .await
        .expect_err("unreachable PostgreSQL must fail probe");
    assert!(matches!(err, StorageError::Connection(_)));
}
