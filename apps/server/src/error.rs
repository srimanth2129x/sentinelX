use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde::Serialize;

/// Standard API error envelope matching API_CONTRACT.md.
#[derive(Debug, Serialize)]
pub struct ErrorEnvelope {
    pub error: ErrorBody,
}

#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub code: &'static str,
    pub message: String,
    pub request_id: String,
    pub timestamp: String,
    pub details: Option<serde_json::Value>,
}

/// Centralized application error type mapped to HTTP status codes and uniform JSON envelopes.
#[derive(Debug)]
pub enum AppError {
    BadRequest {
        code: &'static str,
        message: String,
        request_id: String,
    },
    Unauthorized {
        message: String,
        request_id: String,
    },
    Forbidden {
        message: String,
        request_id: String,
    },
    NotFound {
        message: String,
        request_id: String,
    },
    Conflict {
        code: &'static str,
        message: String,
        request_id: String,
    },
    PayloadTooLarge {
        message: String,
        request_id: String,
    },
    UnprocessableEntity {
        code: &'static str,
        message: String,
        request_id: String,
    },
    ServiceUnavailable {
        code: &'static str,
        message: String,
        request_id: String,
    },
    Internal {
        request_id: String,
    },
}

impl AppError {
    pub fn not_found(path: &str, request_id: impl Into<String>) -> Self {
        Self::NotFound {
            message: format!("Route '{path}' not found"),
            request_id: request_id.into(),
        }
    }

    fn status_and_body(self) -> (StatusCode, ErrorEnvelope) {
        let (status, code, message, request_id) = match self {
            Self::BadRequest {
                code,
                message,
                request_id,
            } => (StatusCode::BAD_REQUEST, code, message, request_id),
            Self::Unauthorized {
                message,
                request_id,
            } => (
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                message,
                request_id,
            ),
            Self::Forbidden {
                message,
                request_id,
            } => (StatusCode::FORBIDDEN, "FORBIDDEN", message, request_id),
            Self::NotFound {
                message,
                request_id,
            } => (StatusCode::NOT_FOUND, "NOT_FOUND", message, request_id),
            Self::Conflict {
                code,
                message,
                request_id,
            } => (StatusCode::CONFLICT, code, message, request_id),
            Self::PayloadTooLarge {
                message,
                request_id,
            } => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "PAYLOAD_TOO_LARGE",
                message,
                request_id,
            ),
            Self::UnprocessableEntity {
                code,
                message,
                request_id,
            } => (StatusCode::UNPROCESSABLE_ENTITY, code, message, request_id),
            Self::ServiceUnavailable {
                code,
                message,
                request_id,
            } => (StatusCode::SERVICE_UNAVAILABLE, code, message, request_id),
            Self::Internal { request_id } => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "An internal server error occurred".to_string(),
                request_id,
            ),
        };

        (
            status,
            ErrorEnvelope {
                error: ErrorBody {
                    code,
                    message,
                    request_id,
                    timestamp: Utc::now().to_rfc3339(),
                    details: None,
                },
            },
        )
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, body) = self.status_and_body();
        (status, Json(body)).into_response()
    }
}
