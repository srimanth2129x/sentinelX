use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use sentineltwin_server::app::{build_router, AppState};
use sentineltwin_server::config::{ConfigError, Environment, Settings};
use sentineltwin_server::error::AppError;
use sentineltwin_server::routes::health::{DatabaseStatus, ReadinessChecker};

struct MockReadyChecker;

impl ReadinessChecker for MockReadyChecker {
    fn check_database(&self) -> Pin<Box<dyn Future<Output = DatabaseStatus> + Send + '_>> {
        Box::pin(async {
            DatabaseStatus {
                connected: true,
                dialect: "postgresql",
                error: None,
            }
        })
    }
}

fn dev_settings() -> Settings {
    Settings::from_map(&HashMap::new()).expect("default dev settings should succeed")
}

#[test]
fn config_defaults_and_debug_redaction() {
    let mut vars = HashMap::new();
    vars.insert(
        "DATABASE_URL".to_string(),
        "postgres://user:supersecret@localhost:5432/db".to_string(),
    );
    vars.insert(
        "SENTINEL_AUTH_SECRET".to_string(),
        "0123456789abcdef0123456789abcdef".to_string(),
    );
    let settings = Settings::from_map(&vars).expect("valid settings");
    assert_eq!(settings.environment, Environment::Development);
    assert_eq!(settings.port, 8080);

    let debug_str = format!("{settings:?}");
    assert!(!debug_str.contains("supersecret"));
    assert!(!debug_str.contains("0123456789abcdef"));
    assert!(debug_str.contains("[REDACTED]"));
}

#[test]
fn config_rejects_sqlite_and_wildcard_cors() {
    let mut sqlite_vars = HashMap::new();
    sqlite_vars.insert("DATABASE_URL".to_string(), "sqlite://local.db".to_string());
    assert!(matches!(
        Settings::from_map(&sqlite_vars),
        Err(ConfigError::InvalidValue { key: "DATABASE_URL", .. })
    ));

    let mut wildcard_vars = HashMap::new();
    wildcard_vars.insert("SENTINEL_CORS_ORIGINS".to_string(), "*".to_string());
    assert!(matches!(
        Settings::from_map(&wildcard_vars),
        Err(ConfigError::InvalidValue {
            key: "SENTINEL_CORS_ORIGINS",
            ..
        })
    ));
}

#[test]
fn config_production_fails_closed() {
    let mut vars = HashMap::new();
    vars.insert("SENTINEL_ENV".to_string(), "production".to_string());
    assert_eq!(
        Settings::from_map(&vars).unwrap_err(),
        ConfigError::MissingRequired("DATABASE_URL")
    );

    vars.insert(
        "DATABASE_URL".to_string(),
        "postgresql://user:pass@db.internal:5432/sentineltwin".to_string(),
    );
    assert_eq!(
        Settings::from_map(&vars).unwrap_err(),
        ConfigError::MissingRequired("SENTINEL_AUTH_SECRET")
    );

    vars.insert("SENTINEL_AUTH_SECRET".to_string(), "too-short".to_string());
    assert!(matches!(
        Settings::from_map(&vars),
        Err(ConfigError::InvalidValue {
            key: "SENTINEL_AUTH_SECRET",
            ..
        })
    ));

    vars.insert(
        "SENTINEL_AUTH_SECRET".to_string(),
        "a-very-strong-production-secret-key-32chars".to_string(),
    );
    let prod = Settings::from_map(&vars).expect("valid production config");
    assert_eq!(prod.environment, Environment::Production);
    assert!(prod.log_json);
}

#[tokio::test]
async fn health_live_returns_200_and_request_id() {
    let app = build_router(Arc::new(AppState::new(dev_settings())));

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health/live")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let req_id = resp
        .headers()
        .get("x-request-id")
        .expect("x-request-id header must be present")
        .to_str()
        .unwrap()
        .to_string();
    assert!(!req_id.is_empty());

    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(json["status"], "live");
    assert_eq!(json["service"], "sentineltwin-server");
}

#[tokio::test]
async fn health_ready_reports_blocked_503_by_default_and_200_when_mocked_ready() {
    let app_blocked = build_router(Arc::new(AppState::new(dev_settings())));
    let resp_503 = app_blocked
        .oneshot(
            Request::builder()
                .uri("/api/v1/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp_503.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes_503 = resp_503.into_body().collect().await.unwrap().to_bytes();
    let json_503: Value = serde_json::from_slice(&bytes_503).unwrap();
    assert_eq!(json_503["status"], "not_ready");
    assert_eq!(json_503["database"]["connected"], false);
    assert_eq!(json_503["database"]["dialect"], "postgresql");
    assert!(json_503["database"]["error"]
        .as_str()
        .unwrap()
        .contains("BLOCKED"));

    let state_ready = Arc::new(AppState::with_readiness(
        dev_settings(),
        Arc::new(MockReadyChecker),
    ));
    let app_ready = build_router(state_ready);
    let resp_200 = app_ready
        .oneshot(
            Request::builder()
                .uri("/api/v1/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp_200.status(), StatusCode::OK);
    let bytes_200 = resp_200.into_body().collect().await.unwrap().to_bytes();
    let json_200: Value = serde_json::from_slice(&bytes_200).unwrap();
    assert_eq!(json_200["status"], "ready");
    assert_eq!(json_200["database"]["connected"], true);
}

#[tokio::test]
async fn request_id_preserved_and_404_uses_error_envelope() {
    let app = build_router(Arc::new(AppState::new(dev_settings())));

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/does-not-exist")
                .header("x-request-id", "trace-abc-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(resp.headers().get("x-request-id").unwrap(), "trace-abc-123");

    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"]["code"], "NOT_FOUND");
    assert_eq!(json["error"]["request_id"], "trace-abc-123");
    assert!(json["error"]["timestamp"].as_str().is_some());
}

#[tokio::test]
async fn internal_error_hides_sensitive_details() {
    let resp = AppError::Internal {
        request_id: "req-500".to_string(),
    }
    .into_response();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"]["code"], "INTERNAL_ERROR");
    assert_eq!(json["error"]["request_id"], "req-500");
    assert_eq!(
        json["error"]["message"],
        "An internal server error occurred"
    );
}

#[tokio::test]
async fn cors_allows_configured_origin_and_blocks_unknown_origin() {
    let app = build_router(Arc::new(AppState::new(dev_settings())));

    let allowed_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health/live")
                .header("origin", "http://localhost:1420")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        allowed_resp
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "http://localhost:1420"
    );

    let blocked_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health/live")
                .header("origin", "https://evil.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(blocked_resp
        .headers()
        .get("access-control-allow-origin")
        .is_none());
}

#[tokio::test]
async fn health_ready_returns_503_when_sqlx_postgres_is_unreachable() {
    let mut vars = HashMap::new();
    vars.insert(
        "DATABASE_URL".to_string(),
        "postgres://postgres:secret@127.0.0.1:1/sentineltwin".to_string(),
    );
    vars.insert("DB_ACQUIRE_TIMEOUT_SECS".to_string(), "1".to_string());
    let settings = Settings::from_map(&vars).expect("valid settings");
    let app = build_router(Arc::new(AppState::new(settings)));

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["status"], "not_ready");
    assert_eq!(json["database"]["connected"], false);
    assert_eq!(json["database"]["dialect"], "postgresql");
    assert!(json["database"]["error"].as_str().is_some());
}
