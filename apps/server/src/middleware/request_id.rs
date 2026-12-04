use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Request};
use axum::middleware::Next;
use axum::response::Response;
use tracing::Instrument;
use uuid::Uuid;

pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Request correlation identifier attached to request extensions and response headers.
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

fn sanitize_request_id(val: &HeaderValue) -> Option<String> {
    let s = val.to_str().ok()?.trim();
    if s.is_empty() || s.len() > 128 || s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s.to_string())
}

/// Middleware that extracts or generates `X-Request-ID`, traces the request span, and echoes the header.
pub async fn request_id_middleware(mut req: Request<Body>, next: Next) -> Response {
    let id = req
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(sanitize_request_id)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    req.extensions_mut().insert(RequestId(id.clone()));

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let span = tracing::info_span!(
        "http_request",
        request_id = %id,
        method = %method,
        path = %path
    );

    let mut response = next.run(req).instrument(span).await;

    if let Ok(header_val) = HeaderValue::from_str(&id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(REQUEST_ID_HEADER), header_val);
    }

    response
}
