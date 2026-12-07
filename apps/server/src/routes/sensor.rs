use std::sync::Arc;

use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use sentineltwin_api_contracts::HealthProbeResponse;
use sentineltwin_domain::{AuditLogEntry, Device, DeviceTrustStatus};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app::AppState;
use crate::auth::tokens::{generate_prefixed_token, sha256_hex};
use crate::error::AppError;
use crate::middleware::request_id::RequestId;

#[derive(Debug, Deserialize)]
pub struct SensorRegisterRequest {
    pub device_id: String,
    pub hostname: Option<String>,
    pub source_ip: Option<String>,
    pub ip_address: Option<String>,
    pub os: Option<String>,
    pub enrollment_key: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SensorRegisterResponse {
    pub status: String,
    pub device_id: String,
    pub registered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub fn compat_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/health", get(legacy_health))
        .route("/sensor/register", post(register_sensor))
}

async fn legacy_health() -> Json<HealthProbeResponse> {
    Json(HealthProbeResponse {
        status: "ok".to_string(),
        service: "sentineltwin".to_string(),
        timestamp: Utc::now().to_rfc3339(),
    })
}

async fn register_sensor(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    Json(payload): Json<SensorRegisterRequest>,
) -> Result<Response, AppError> {
    let request_id = req_id
        .map(|Extension(r)| r.0)
        .unwrap_or_else(|| "unknown".to_string());

    let device_id = payload.device_id.trim().to_string();
    if device_id.is_empty() {
        return Err(AppError::BadRequest {
            code: "MISSING_DEVICE_ID",
            message: "Missing device_id".to_string(),
            request_id,
        });
    }

    let enrollment_key = headers
        .get("x-enrollment-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            payload
                .enrollment_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .ok_or_else(|| AppError::Unauthorized {
            message: "Missing organization enrollment key".to_string(),
            request_id: request_id.clone(),
        })?;

    let key_hash = sha256_hex(&enrollment_key);
    let org = state
        .orgs
        .find_by_enrollment_key_hash(&key_hash)
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.clone(),
        })?
        .ok_or_else(|| AppError::Unauthorized {
            message: "Invalid organization enrollment key".to_string(),
            request_id: request_id.clone(),
        })?;

    let now = Utc::now();
    if let Some(existing) = state
        .devices
        .find_by_id_for_auth(&device_id)
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.clone(),
        })?
    {
        if existing.org_id != org.id {
            return Err(AppError::Conflict {
                code: "DEVICE_ID_CONFLICT",
                message: "Device identifier is unavailable".to_string(),
                request_id,
            });
        }

        let _ = state
            .devices
            .touch_last_seen_in_org(&device_id, org.id, now)
            .await;

        let status_code = if existing.auth_status == DeviceTrustStatus::Revoked {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };

        return Ok((
            status_code,
            Json(SensorRegisterResponse {
                status: existing.auth_status.as_str().to_string(),
                device_id: existing.id,
                registered: true,
                token: None,
                message: None,
            }),
        )
            .into_response());
    }

    // New devices always start in PENDING state; an Administrator must authorize them.
    let raw_token = generate_prefixed_token("st-tok-");
    let token_hash = sha256_hex(&raw_token);
    let device = Device {
        id: device_id.clone(),
        org_id: org.id,
        hostname: payload
            .hostname
            .unwrap_or_else(|| "Unknown Host".to_string()),
        os: payload.os.unwrap_or_else(|| "Windows".to_string()),
        source_ip: payload.source_ip.or(payload.ip_address),
        auth_status: DeviceTrustStatus::Pending,
        sensor_token_hash: Some(token_hash),
        token_version: 1,
        last_seen: Some(now),
        created_at: now,
        updated_at: now,
    };

    state
        .devices
        .upsert_pending_registration(&device)
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.clone(),
        })?;

    let _ = state
        .audit
        .record(&AuditLogEntry {
            id: Uuid::new_v4(),
            org_id: org.id,
            actor_user_id: None,
            action: "device.registered_pending".to_string(),
            target_type: "device".to_string(),
            target_id: device_id.clone(),
            metadata: serde_json::json!({ "hostname": device.hostname, "os": device.os }),
            created_at: now,
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(SensorRegisterResponse {
            status: DeviceTrustStatus::Pending.as_str().to_string(),
            device_id,
            registered: true,
            token: Some(raw_token),
            message: Some("Device registration pending administrator approval".to_string()),
        }),
    )
        .into_response())
}
