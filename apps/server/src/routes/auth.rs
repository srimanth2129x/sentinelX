use std::sync::Arc;

use axum::extract::{Extension, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use sentineltwin_domain::{AuditLogEntry, AuthContext};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app::AppState;
use crate::auth::jwt::{sign_access_token, ACCESS_TOKEN_TTL_SECS};
use crate::auth::middleware::AuthenticatedUser;
use crate::auth::password::verify_password;
use crate::error::AppError;
use crate::middleware::request_id::RequestId;

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
}

#[derive(Debug, Serialize)]
pub struct MeResponse {
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub role: String,
    pub email: String,
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/login", post(login))
        .route("/auth/me", get(me))
}

async fn login(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    let request_id = req_id
        .map(|Extension(r)| r.0)
        .unwrap_or_else(|| "unknown".to_string());

    let Some(ref secret) = state.settings.auth_secret else {
        return Err(AppError::ServiceUnavailable {
            code: "AUTH_NOT_CONFIGURED",
            message: "Authentication secret is not configured".to_string(),
            request_id,
        });
    };

    let Some(user) = state
        .users
        .find_by_email(&payload.email)
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.clone(),
        })?
    else {
        return Err(AppError::Unauthorized {
            message: "Invalid email or password".to_string(),
            request_id,
        });
    };

    let password = payload.password;
    let password_hash = user.password_hash.clone();
    let password_ok = tokio::task::spawn_blocking(move || verify_password(&password, &password_hash))
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.clone(),
        })?;

    if !user.is_active || !password_ok {
        return Err(AppError::Unauthorized {
            message: "Invalid email or password".to_string(),
            request_id,
        });
    }

    let ctx = AuthContext {
        user_id: user.id,
        org_id: user.org_id,
        role: user.role,
    };
    let access_token = sign_access_token(&ctx, secret).map_err(|_| AppError::Internal {
        request_id: request_id.clone(),
    })?;

    let _ = state
        .audit
        .record(&AuditLogEntry {
            id: Uuid::new_v4(),
            org_id: user.org_id,
            actor_user_id: Some(user.id),
            action: "auth.login".to_string(),
            target_type: "user".to_string(),
            target_id: user.id.to_string(),
            metadata: serde_json::json!({ "role": user.role.as_str() }),
            created_at: Utc::now(),
        })
        .await;

    Ok(Json(LoginResponse {
        access_token,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECS,
    }))
}

async fn me(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
) -> Result<Json<MeResponse>, AppError> {
    let request_id = req_id
        .map(|Extension(r)| r.0)
        .unwrap_or_else(|| "unknown".to_string());

    let user = state
        .users
        .find_by_id_in_org(ctx.user_id, ctx.org_id)
        .await
        .map_err(|_| AppError::Internal {
            request_id: request_id.clone(),
        })?
        .ok_or_else(|| AppError::Unauthorized {
            message: "User account not found in organization".to_string(),
            request_id,
        })?;

    Ok(Json(MeResponse {
        user_id: user.id,
        org_id: user.org_id,
        role: user.role.as_str().to_string(),
        email: user.email,
    }))
}
