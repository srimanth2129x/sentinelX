use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use sentineltwin_api_contracts::{
    is_watched_event_id, BatchIngestRequest, BatchIngestResponse, NormalizedEventPayload,
    SingleEventIngestResponse,
};
use sentineltwin_domain::{SingleIngestOutcome, TelemetryEventRecord};
use sentineltwin_ingestion::EnqueueError;
use uuid::Uuid;

use crate::app::AppState;
use crate::auth::middleware::authenticate_sensor;
use crate::error::AppError;
use crate::middleware::request_id::RequestId;

pub fn v1_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/events", post(ingest_single_event))
        .route("/events/batch", post(ingest_batch_events))
}

pub fn compat_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/events", post(ingest_single_event))
        .route("/events/ingest", post(ingest_single_event))
        .route("/events/batch", post(ingest_batch_events))
}

fn parse_event_timestamp(
    payload: &NormalizedEventPayload,
    now: DateTime<Utc>,
    request_id: &str,
) -> Result<DateTime<Utc>, AppError> {
    let raw = payload
        .event_timestamp
        .as_deref()
        .or(payload.timestamp.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match raw {
        None => Ok(now),
        Some(s) => DateTime::parse_from_rfc3339(s)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|_| AppError::BadRequest {
                code: "INVALID_TIMESTAMP",
                message: "Malformed event_timestamp; expected RFC3339".to_string(),
                request_id: request_id.to_string(),
            }),
    }
}

fn to_telemetry_record(
    org_id: Uuid,
    device_id: &str,
    transport: &str,
    payload: &NormalizedEventPayload,
    now: DateTime<Utc>,
    request_id: &str,
) -> Result<TelemetryEventRecord, AppError> {
    let event_timestamp = parse_event_timestamp(payload, now, request_id)?;
    let raw_payload = serde_json::to_value(payload).unwrap_or(serde_json::Value::Null);
    Ok(TelemetryEventRecord {
        id: Uuid::new_v4(),
        org_id,
        device_id: device_id.to_string(),
        channel: payload.channel.clone(),
        record_id: payload.record_id,
        event_id: payload.event_id,
        event_timestamp,
        source: payload.source.clone(),
        event_type: payload.event_type.clone(),
        hostname: payload.hostname.clone().or_else(|| payload.computer.clone()),
        username: payload.username.clone(),
        process_name: payload.process_name.clone(),
        command_line: payload.command_line.clone(),
        source_ip: payload.source_ip.clone(),
        transport: transport.to_string(),
        raw_payload,
        ingested_at: now,
    })
}

fn map_enqueue_error(err: EnqueueError, request_id: String) -> AppError {
    match err {
        EnqueueError::QueueFull => AppError::ServiceUnavailable {
            code: "INGESTION_QUEUE_FULL",
            message: "Ingestion queue capacity reached; retry later".to_string(),
            request_id,
        },
        EnqueueError::Closed | EnqueueError::WorkerCancelled => AppError::ServiceUnavailable {
            code: "INGESTION_UNAVAILABLE",
            message: "Ingestion worker pool is shutting down or unavailable".to_string(),
            request_id,
        },
        EnqueueError::Storage(_) => AppError::Internal { request_id },
    }
}

async fn ingest_single_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    body: Bytes,
) -> Result<Response, AppError> {
    let request_id = req_id
        .map(|Extension(r)| r.0)
        .unwrap_or_else(|| "unknown".to_string());

    if body.len() > state.settings.ingestion.max_event_payload_bytes {
        return Err(AppError::PayloadTooLarge {
            message: format!(
                "Event payload exceeds max_event_payload_bytes ({})",
                state.settings.ingestion.max_event_payload_bytes
            ),
            request_id,
        });
    }

    let payload: NormalizedEventPayload =
        serde_json::from_slice(&body).map_err(|_| AppError::BadRequest {
            code: "INVALID_EVENT_PAYLOAD",
            message: "Malformed single-event JSON payload".to_string(),
            request_id: request_id.clone(),
        })?;

    let device = authenticate_sensor(
        &state,
        &headers,
        payload.device_id.as_deref(),
        &request_id,
    )
    .await?;

    if !is_watched_event_id(payload.event_id) {
        return Err(AppError::BadRequest {
            code: "UNSUPPORTED_EVENT_ID",
            message: format!("Event ID {} is not in the approved watch list", payload.event_id),
            request_id,
        });
    }

    let transport = headers
        .get("x-transport-mode")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| payload.transport.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("DIRECT");

    let record = to_telemetry_record(
        device.org_id,
        &device.id,
        transport,
        &payload,
        Utc::now(),
        &request_id,
    )?;

    let outcome = state
        .ingestion
        .ingest_single(record)
        .await
        .map_err(|e| map_enqueue_error(e, request_id.clone()))?;

    match outcome {
        SingleIngestOutcome::Ingested => Ok((
            StatusCode::CREATED,
            Json(SingleEventIngestResponse {
                status: "ingested".to_string(),
                event_id: payload.event_id,
                record_id: payload.record_id,
            }),
        )
            .into_response()),
        SingleIngestOutcome::DuplicateIgnored => Ok((
            StatusCode::CONFLICT,
            Json(SingleEventIngestResponse {
                status: "duplicate_ignored".to_string(),
                event_id: payload.event_id,
                record_id: payload.record_id,
            }),
        )
            .into_response()),
    }
}

async fn ingest_batch_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    body: Bytes,
) -> Result<Response, AppError> {
    let request_id = req_id
        .map(|Extension(r)| r.0)
        .unwrap_or_else(|| "unknown".to_string());

    if body.len() > state.settings.ingestion.max_event_payload_bytes {
        return Err(AppError::PayloadTooLarge {
            message: format!(
                "Batch payload exceeds max_event_payload_bytes ({})",
                state.settings.ingestion.max_event_payload_bytes
            ),
            request_id,
        });
    }

    let payload: BatchIngestRequest =
        serde_json::from_slice(&body).map_err(|_| AppError::BadRequest {
            code: "INVALID_BATCH_PAYLOAD",
            message: "Malformed batch ingestion JSON payload".to_string(),
            request_id: request_id.clone(),
        })?;

    if payload.batch_id.trim().is_empty() || payload.device_id.trim().is_empty() {
        return Err(AppError::BadRequest {
            code: "MISSING_BATCH_FIELDS",
            message: "Missing batch_id or device_id".to_string(),
            request_id,
        });
    }

    let device = authenticate_sensor(
        &state,
        &headers,
        Some(payload.device_id.as_str()),
        &request_id,
    )
    .await?;

    if payload.events.len() > state.settings.ingestion.max_batch_events {
        return Err(AppError::BadRequest {
            code: "BATCH_TOO_LARGE",
            message: format!(
                "Batch event count {} exceeds MAX_BATCH_EVENTS ({})",
                payload.events.len(),
                state.settings.ingestion.max_batch_events
            ),
            request_id,
        });
    }

    for ev in &payload.events {
        if !is_watched_event_id(ev.event_id) {
            return Err(AppError::BadRequest {
                code: "UNSUPPORTED_EVENT_ID",
                message: format!("Event ID {} is not in the approved watch list", ev.event_id),
                request_id,
            });
        }
    }

    let transport = payload
        .transport
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-transport-mode")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("DIRECT")
        .to_string();

    let now = Utc::now();
    let mut records: Vec<TelemetryEventRecord> = payload
        .events
        .iter()
        .map(|ev| to_telemetry_record(device.org_id, &device.id, &transport, ev, now, &request_id))
        .collect::<Result<Vec<_>, _>>()?;

    records.sort_by(|a, b| {
        a.event_timestamp
            .cmp(&b.event_timestamp)
            .then_with(|| a.record_id.cmp(&b.record_id))
    });

    let outcome = state
        .ingestion
        .ingest_batch(
            device.org_id,
            device.id,
            payload.batch_id.clone(),
            transport,
            records,
            now,
        )
        .await
        .map_err(|e| map_enqueue_error(e, request_id.clone()))?;

    if outcome.duplicate_batch {
        Ok((
            StatusCode::OK,
            Json(BatchIngestResponse {
                status: "duplicate_ignored".to_string(),
                batch_id: payload.batch_id,
                processed_events: None,
                duplicate_events: None,
                total_events: None,
                message: Some("Batch already processed".to_string()),
            }),
        )
            .into_response())
    } else {
        Ok((
            StatusCode::CREATED,
            Json(BatchIngestResponse {
                status: "processed".to_string(),
                batch_id: payload.batch_id,
                processed_events: Some(outcome.processed_events),
                duplicate_events: Some(outcome.duplicate_events),
                total_events: Some(outcome.total_events),
                message: None,
            }),
        )
            .into_response())
    }
}
