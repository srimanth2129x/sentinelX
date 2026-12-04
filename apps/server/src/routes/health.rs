use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use serde::Serialize;

use crate::app::AppState;

/// Database readiness status reported by the readiness probe.
#[derive(Debug, Clone, Serialize)]
pub struct DatabaseStatus {
    pub connected: bool,
    pub dialect: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Trait abstracting database readiness checks so Milestone 1 stays decoupled from Milestone 2 SQLx.
pub trait ReadinessChecker: Send + Sync {
    fn check_database(&self) -> Pin<Box<dyn Future<Output = DatabaseStatus> + Send + '_>>;
}

/// Default Milestone 1 readiness checker: truthfully reports live PostgreSQL as BLOCKED.
pub struct BlockedPostgresReadiness {
    pub database_configured: bool,
}

impl ReadinessChecker for BlockedPostgresReadiness {
    fn check_database(&self) -> Pin<Box<dyn Future<Output = DatabaseStatus> + Send + '_>> {
        let configured = self.database_configured;
        Box::pin(async move {
            let reason = if configured {
                "BLOCKED — PostgreSQL pool/migrations deferred to Milestone 2"
            } else {
                "BLOCKED — PostgreSQL unavailable / DATABASE_URL not configured"
            };
            DatabaseStatus {
                connected: false,
                dialect: "postgresql",
                error: Some(reason.to_string()),
            }
        })
    }
}

#[derive(Debug, Serialize)]
struct LiveResponse {
    status: &'static str,
    service: String,
    version: String,
    timestamp: String,
}

#[derive(Debug, Serialize)]
struct ReadyResponse {
    status: &'static str,
    database: DatabaseStatus,
    timestamp: String,
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/health/live", get(liveness))
        .route("/health/ready", get(readiness))
}

async fn liveness(State(state): State<Arc<AppState>>) -> Json<LiveResponse> {
    Json(LiveResponse {
        status: "live",
        service: state.settings.app_name.clone(),
        version: state.settings.app_version.clone(),
        timestamp: Utc::now().to_rfc3339(),
    })
}

async fn readiness(State(state): State<Arc<AppState>>) -> Response {
    let db_status = state.readiness.check_database().await;
    let timestamp = Utc::now().to_rfc3339();

    if db_status.connected {
        (
            StatusCode::OK,
            Json(ReadyResponse {
                status: "ready",
                database: db_status,
                timestamp,
            }),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ReadyResponse {
                status: "not_ready",
                database: db_status,
                timestamp,
            }),
        )
            .into_response()
    }
}
