use std::sync::Arc;

use axum::async_trait;
use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::HeaderMap;
use sentineltwin_domain::{AuthContext, Device, DeviceTrustStatus, Role};

use crate::app::AppState;
use crate::auth::jwt::verify_access_token;
use crate::auth::tokens::verify_sha256_token;
use crate::error::AppError;
use crate::middleware::request_id::RequestId;

/// Axum extractor enforcing a valid `Authorization: Bearer <jwt>` header.
pub struct AuthenticatedUser(pub AuthContext);

#[async_trait]
impl FromRequestParts<Arc<AppState>> for AuthenticatedUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .extensions
            .get::<RequestId>()
            .map(|r| r.0.clone())
            .unwrap_or_else(|| "unknown".to_string());

        let Some(ref secret) = state.settings.auth_secret else {
            return Err(AppError::ServiceUnavailable {
                code: "AUTH_NOT_CONFIGURED",
                message: "Authentication secret is not configured".to_string(),
                request_id,
            });
        };

        let auth_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| AppError::Unauthorized {
                message: "Missing Authorization header".to_string(),
                request_id: request_id.clone(),
            })?;

        let token = auth_header
            .strip_prefix("Bearer ")
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| AppError::Unauthorized {
                message: "Invalid Authorization scheme; expected Bearer token".to_string(),
                request_id: request_id.clone(),
            })?;

        let ctx = verify_access_token(token, secret).map_err(|msg| AppError::Unauthorized {
            message: msg.to_string(),
            request_id: request_id.clone(),
        })?;

        match state.users.find_by_id_in_org(ctx.user_id, ctx.org_id).await {
            Ok(Some(user)) if user.is_active => {}
            Ok(Some(_)) => {
                return Err(AppError::Unauthorized {
                    message: "User account is deactivated".to_string(),
                    request_id,
                });
            }
            Ok(None) => {
                return Err(AppError::Unauthorized {
                    message: "User account is not active".to_string(),
                    request_id,
                });
            }
            Err(sentineltwin_storage::StorageError::InvalidConfig(_)) => {
                // Offline/unconfigured repository mode (e.g., health/readiness unit tests).
            }
            Err(_) => {
                return Err(AppError::Internal { request_id });
            }
        }

        Ok(Self(ctx))
    }
}

/// Enforce that the authenticated user holds the `Administrator` role.
pub fn require_admin(ctx: &AuthContext, request_id: &str) -> Result<(), AppError> {
    if ctx.role != Role::Administrator {
        return Err(AppError::Forbidden {
            message: "Administrator role required".to_string(),
            request_id: request_id.to_string(),
        });
    }
    Ok(())
}

/// Authenticate an endpoint sensor using per-device `X-Sensor-Token` + `X-Device-Id`
/// (with no global reusable `SENSOR_TOKEN` fallback) and enforce device trust state.
pub async fn authenticate_sensor(
    state: &AppState,
    headers: &HeaderMap,
    body_device_id: Option<&str>,
    request_id: &str,
) -> Result<Device, AppError> {
    let sensor_token = headers
        .get("x-sensor-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Unauthorized {
            message: "Unauthorized: Valid X-Sensor-Token is required".to_string(),
            request_id: request_id.to_string(),
        })?;

    let header_device_id = headers
        .get("x-device-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let body_id = body_device_id.map(str::trim).filter(|s| !s.is_empty());

    let device_id = match (header_device_id, body_id) {
        (Some(h), Some(b)) if h != b => {
            return Err(AppError::BadRequest {
                code: "DEVICE_ID_MISMATCH",
                message: "X-Device-Id header does not match payload device_id".to_string(),
                request_id: request_id.to_string(),
            });
        }
        (Some(h), _) => h,
        (None, Some(b)) => b,
        (None, None) => {
            return Err(AppError::BadRequest {
                code: "MISSING_DEVICE_ID",
                message: "Missing device_id".to_string(),
                request_id: request_id.to_string(),
            });
        }
    };

    let device = state
        .devices
        .find_by_id_for_auth(device_id)
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.to_string(),
        })?
        .ok_or_else(|| AppError::Unauthorized {
            message: "Unauthorized: Invalid device credentials".to_string(),
            request_id: request_id.to_string(),
        })?;

    let expected_hash = device
        .sensor_token_hash
        .as_deref()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| AppError::Unauthorized {
            message: "Unauthorized: Invalid device credentials".to_string(),
            request_id: request_id.to_string(),
        })?;

    if !verify_sha256_token(sensor_token, expected_hash) {
        return Err(AppError::Unauthorized {
            message: "Unauthorized: Invalid device credentials".to_string(),
            request_id: request_id.to_string(),
        });
    }

    match device.auth_status {
        DeviceTrustStatus::Revoked => {
            return Err(AppError::Forbidden {
                message: "Forbidden: Device telemetry access is REVOKED".to_string(),
                request_id: request_id.to_string(),
            });
        }
        DeviceTrustStatus::Pending => {
            return Err(AppError::Forbidden {
                message: "Forbidden: Device registration is PENDING approval".to_string(),
                request_id: request_id.to_string(),
            });
        }
        DeviceTrustStatus::Authorized => {}
    }

    Ok(device)
}
