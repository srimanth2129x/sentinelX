use std::sync::Arc;

use axum::extract::{Extension, Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use sentineltwin_domain::{AuditLogEntry, Device, DeviceTrustStatus};
use serde::Serialize;
use uuid::Uuid;

use crate::app::AppState;
use crate::auth::middleware::{require_admin, AuthenticatedUser};
use crate::auth::tokens::{generate_prefixed_token, sha256_hex};
use crate::error::AppError;
use crate::middleware::request_id::RequestId;

#[derive(Debug, Serialize)]
pub struct DeviceListResponse {
    pub devices: Vec<Device>,
}

#[derive(Debug, Serialize)]
pub struct DeviceActionResponse {
    pub device: Device,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token: Option<String>,
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/devices", get(list_devices))
        .route("/devices/:device_id/authorize", post(authorize_device))
        .route("/devices/:device_id/revoke", post(revoke_device))
        .route("/devices/:device_id/rotate-token", post(rotate_device_token))
}

async fn list_devices(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
) -> Result<Json<DeviceListResponse>, AppError> {
    let request_id = req_id
        .map(|Extension(r)| r.0)
        .unwrap_or_else(|| "unknown".to_string());

    let devices = state
        .devices
        .list_by_org(ctx.org_id)
        .await
        .map_err(|_| AppError::Internal { request_id })?;

    Ok(Json(DeviceListResponse { devices }))
}

async fn authorize_device(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
    Path(device_id): Path<String>,
) -> Result<Json<DeviceActionResponse>, AppError> {
    let request_id = req_id
        .map(|Extension(r)| r.0)
        .unwrap_or_else(|| "unknown".to_string());
    require_admin(&ctx, &request_id)?;

    let existing = state
        .devices
        .find_by_id_in_org(&device_id, ctx.org_id)
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.clone(),
        })?
        .ok_or_else(|| AppError::NotFound {
            message: format!("Device '{device_id}' not found"),
            request_id: request_id.clone(),
        })?;

    let (issued_token, token_hash) =
        if existing.sensor_token_hash.is_none() || existing.auth_status == DeviceTrustStatus::Revoked
        {
            let tok = generate_prefixed_token("st-tok-");
            let hash = sha256_hex(&tok);
            (Some(tok), Some(hash))
        } else {
            (None, None)
        };

    let updated = state
        .devices
        .update_trust_status_in_org(
            &device_id,
            ctx.org_id,
            DeviceTrustStatus::Authorized,
            token_hash.as_deref(),
            Utc::now(),
        )
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.clone(),
        })?
        .ok_or_else(|| AppError::NotFound {
            message: format!("Device '{device_id}' not found"),
            request_id: request_id.clone(),
        })?;

    let _ = state
        .audit
        .record(&AuditLogEntry {
            id: Uuid::new_v4(),
            org_id: ctx.org_id,
            actor_user_id: Some(ctx.user_id),
            action: "device.authorized".to_string(),
            target_type: "device".to_string(),
            target_id: device_id,
            metadata: serde_json::json!({ "token_issued": issued_token.is_some() }),
            created_at: Utc::now(),
        })
        .await;

    Ok(Json(DeviceActionResponse {
        device: updated,
        issued_token,
    }))
}

async fn revoke_device(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
    Path(device_id): Path<String>,
) -> Result<Json<DeviceActionResponse>, AppError> {
    let request_id = req_id
        .map(|Extension(r)| r.0)
        .unwrap_or_else(|| "unknown".to_string());
    require_admin(&ctx, &request_id)?;

    let updated = state
        .devices
        .update_trust_status_in_org(
            &device_id,
            ctx.org_id,
            DeviceTrustStatus::Revoked,
            None,
            Utc::now(),
        )
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.clone(),
        })?
        .ok_or_else(|| AppError::NotFound {
            message: format!("Device '{device_id}' not found"),
            request_id: request_id.clone(),
        })?;

    let _ = state
        .audit
        .record(&AuditLogEntry {
            id: Uuid::new_v4(),
            org_id: ctx.org_id,
            actor_user_id: Some(ctx.user_id),
            action: "device.revoked".to_string(),
            target_type: "device".to_string(),
            target_id: device_id,
            metadata: serde_json::json!({}),
            created_at: Utc::now(),
        })
        .await;

    Ok(Json(DeviceActionResponse {
        device: updated,
        issued_token: None,
    }))
}

async fn rotate_device_token(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
    Path(device_id): Path<String>,
) -> Result<Json<DeviceActionResponse>, AppError> {
    let request_id = req_id
        .map(|Extension(r)| r.0)
        .unwrap_or_else(|| "unknown".to_string());
    require_admin(&ctx, &request_id)?;

    let existing = state
        .devices
        .find_by_id_in_org(&device_id, ctx.org_id)
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.clone(),
        })?
        .ok_or_else(|| AppError::NotFound {
            message: format!("Device '{device_id}' not found"),
            request_id: request_id.clone(),
        })?;

    if existing.auth_status != DeviceTrustStatus::Authorized {
        return Err(AppError::Forbidden {
            message: "Only AUTHORIZED devices can rotate sensor tokens".to_string(),
            request_id,
        });
    }

    let new_token = generate_prefixed_token("st-tok-");
    let new_hash = sha256_hex(&new_token);
    let updated = state
        .devices
        .rotate_token_in_org(&device_id, ctx.org_id, &new_hash, Utc::now())
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.clone(),
        })?
        .ok_or_else(|| AppError::NotFound {
            message: format!("Device '{device_id}' not found"),
            request_id: request_id.clone(),
        })?;

    let _ = state
        .audit
        .record(&AuditLogEntry {
            id: Uuid::new_v4(),
            org_id: ctx.org_id,
            actor_user_id: Some(ctx.user_id),
            action: "device.token_rotated".to_string(),
            target_type: "device".to_string(),
            target_id: device_id,
            metadata: serde_json::json!({ "token_version": updated.token_version }),
            created_at: Utc::now(),
        })
        .await;

    Ok(Json(DeviceActionResponse {
        device: updated,
        issued_token: Some(new_token),
    }))
}
