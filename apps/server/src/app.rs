use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Extension;
use axum::http::{header, HeaderName, Method, Uri};
use axum::middleware;
use axum::Router;
use sentineltwin_analytics_bridge::AnalyticsBridgePool;
use sentineltwin_domain::{
    AuditLogEntry, BatchIngestOutcome, Device, DeviceTrustStatus, Organization,
    SingleIngestOutcome, TelemetryEventRecord, User,
};
use sentineltwin_graph::{
    GraphLimits, GraphSnapshot, OrgTwinGraph, RelationshipKind, TwinNode, TwinRelationship,
};
use sentineltwin_ingestion::{
    IngestionConfig, IngestionQueue, IngestionSupervisor, IntelligenceEvaluator,
    NoopIntelligenceEvaluator, PyO3IntelligenceEvaluator,
};
use sentineltwin_storage::repositories::{
    AuditRepository, DeviceRepository, OrganizationRepository, PgAuditRepository,
    PgDeviceRepository, PgOrganizationRepository, PgTelemetryRepository, PgTwinRepository,
    PgUserRepository, TelemetryRepository, TwinRepository, UserRepository,
};
use sentineltwin_storage::{create_lazy_pool, probe_postgres, DbPoolConfig, PgPool, StorageError};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::config::Settings;
use crate::error::AppError;
use crate::middleware::request_id::{request_id_middleware, RequestId, REQUEST_ID_HEADER};
use crate::routes::{
    auth as auth_routes, devices as device_routes, events as events_routes,
    health::{self, BlockedPostgresReadiness, DatabaseStatus, ReadinessChecker},
    sensor as sensor_routes, twin as twin_routes,
};

struct UnconfiguredRepo;

#[async_trait::async_trait]
impl OrganizationRepository for UnconfiguredRepo {
    async fn count_all(&self) -> Result<i64, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn find_by_enrollment_key_hash(
        &self,
        _: &str,
    ) -> Result<Option<Organization>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn create(&self, _: &Organization) -> Result<(), StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
}

#[async_trait::async_trait]
impl UserRepository for UnconfiguredRepo {
    async fn find_by_email(&self, _: &str) -> Result<Option<User>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn find_by_id_in_org(&self, _: Uuid, _: Uuid) -> Result<Option<User>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn create(&self, _: &User) -> Result<(), StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
}

#[async_trait::async_trait]
impl DeviceRepository for UnconfiguredRepo {
    async fn list_by_org(&self, _: Uuid) -> Result<Vec<Device>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn find_by_id_for_auth(&self, _: &str) -> Result<Option<Device>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn find_by_id_in_org(&self, _: &str, _: Uuid) -> Result<Option<Device>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn upsert_pending_registration(&self, _: &Device) -> Result<(), StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn touch_last_seen_in_org(
        &self,
        _: &str,
        _: Uuid,
        _: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn update_trust_status_in_org(
        &self,
        _: &str,
        _: Uuid,
        _: DeviceTrustStatus,
        _: Option<&str>,
        _: chrono::DateTime<chrono::Utc>,
    ) -> Result<Option<Device>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn rotate_token_in_org(
        &self,
        _: &str,
        _: Uuid,
        _: &str,
        _: chrono::DateTime<chrono::Utc>,
    ) -> Result<Option<Device>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
}

#[async_trait::async_trait]
impl AuditRepository for UnconfiguredRepo {
    async fn record(&self, _: &AuditLogEntry) -> Result<(), StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
}

#[async_trait::async_trait]
impl TelemetryRepository for UnconfiguredRepo {
    async fn ingest_single(
        &self,
        _: &TelemetryEventRecord,
    ) -> Result<SingleIngestOutcome, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn ingest_batch(
        &self,
        _: Uuid,
        _: &str,
        _: &str,
        _: &str,
        _: &[TelemetryEventRecord],
        _: chrono::DateTime<chrono::Utc>,
    ) -> Result<BatchIngestOutcome, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
}

#[async_trait::async_trait]
impl TwinRepository for UnconfiguredRepo {
    async fn save_node(&self, _: Uuid, _: &TwinNode) -> Result<(), StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn save_nodes(&self, _: Uuid, _: &[TwinNode]) -> Result<(), StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn get_node(&self, _: Uuid, _: &str) -> Result<Option<TwinNode>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn get_nodes(&self, _: Uuid, _: usize) -> Result<Vec<TwinNode>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn delete_node(&self, _: Uuid, _: &str) -> Result<bool, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn save_relationship(
        &self,
        _: Uuid,
        _: &TwinRelationship,
        _: GraphLimits,
    ) -> Result<Uuid, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn save_relationships(
        &self,
        _: Uuid,
        _: &[TwinRelationship],
        _: GraphLimits,
    ) -> Result<Vec<Uuid>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn get_relationships(
        &self,
        _: Uuid,
        _: usize,
    ) -> Result<Vec<TwinRelationship>, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn delete_relationship(
        &self,
        _: Uuid,
        _: &str,
        _: &str,
        _: RelationshipKind,
        _: Option<&str>,
        _: Option<u16>,
    ) -> Result<bool, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn load_graph_snapshot(
        &self,
        _: Uuid,
        _: GraphLimits,
    ) -> Result<GraphSnapshot, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
    async fn load_org_graph(&self, _: Uuid, _: GraphLimits) -> Result<OrgTwinGraph, StorageError> {
        Err(StorageError::InvalidConfig(
            "PostgreSQL not configured".to_string(),
        ))
    }
}

/// Live SQLx PostgreSQL readiness checker executing `SELECT 1` via the managed pool.
pub struct SqlxPostgresReadiness {
    pub pool: PgPool,
    pub timeout_secs: u64,
}

impl ReadinessChecker for SqlxPostgresReadiness {
    fn check_database(&self) -> Pin<Box<dyn Future<Output = DatabaseStatus> + Send + '_>> {
        Box::pin(async move {
            match probe_postgres(&self.pool, self.timeout_secs).await {
                Ok(()) => DatabaseStatus {
                    connected: true,
                    dialect: "postgresql",
                    error: None,
                },
                Err(err) => DatabaseStatus {
                    connected: false,
                    dialect: "postgresql",
                    error: Some(err.to_string()),
                },
            }
        })
    }
}

/// Shared application state injected into Axum handlers.
pub struct AppState {
    pub settings: Settings,
    pub readiness: Arc<dyn ReadinessChecker>,
    pub orgs: Arc<dyn OrganizationRepository>,
    pub users: Arc<dyn UserRepository>,
    pub devices: Arc<dyn DeviceRepository>,
    pub audit: Arc<dyn AuditRepository>,
    pub twin: Arc<dyn TwinRepository>,
    pub ingestion: IngestionQueue,
}

impl AppState {
    pub fn new(settings: Settings) -> Self {
        let (state, _supervisor) = Self::new_with_supervisor(settings);
        state
    }

    pub fn new_with_supervisor(settings: Settings) -> (Self, IngestionSupervisor) {
        if let Some(ref url) = settings.database_url {
            if let Ok(mut db_cfg) = DbPoolConfig::new(url) {
                db_cfg.max_connections = settings.db_max_connections;
                db_cfg.acquire_timeout_secs = settings.db_acquire_timeout_secs;
                if let Ok(pool) = create_lazy_pool(&db_cfg) {
                    let devices: Arc<dyn DeviceRepository> =
                        Arc::new(PgDeviceRepository::new(pool.clone()));
                    let telemetry: Arc<dyn TelemetryRepository> =
                        Arc::new(PgTelemetryRepository::new(pool.clone()));
                    let evaluator = build_evaluator(&settings.ingestion);
                    let (ingestion, supervisor) = IngestionQueue::start_with_evaluator(
                        settings.ingestion,
                        telemetry,
                        devices.clone(),
                        evaluator,
                        None,
                    );
                    let state = Self {
                        readiness: Arc::new(SqlxPostgresReadiness {
                            pool: pool.clone(),
                            timeout_secs: settings.db_acquire_timeout_secs,
                        }),
                        orgs: Arc::new(PgOrganizationRepository::new(pool.clone())),
                        users: Arc::new(PgUserRepository::new(pool.clone())),
                        devices,
                        audit: Arc::new(PgAuditRepository::new(pool.clone())),
                        twin: Arc::new(PgTwinRepository::new(pool)),
                        ingestion,
                        settings,
                    };
                    return (state, supervisor);
                }
            }
        }
        let database_configured = settings.database_url.is_some();
        let unconfigured = Arc::new(UnconfiguredRepo);
        let (ingestion, supervisor) = IngestionQueue::start(
            settings.ingestion,
            unconfigured.clone(),
            unconfigured.clone(),
        );
        let state = Self {
            settings,
            readiness: Arc::new(BlockedPostgresReadiness {
                database_configured,
            }),
            orgs: unconfigured.clone(),
            users: unconfigured.clone(),
            devices: unconfigured.clone(),
            audit: unconfigured.clone(),
            twin: unconfigured,
            ingestion,
        };
        (state, supervisor)
    }

    pub fn with_readiness(settings: Settings, readiness: Arc<dyn ReadinessChecker>) -> Self {
        let unconfigured = Arc::new(UnconfiguredRepo);
        let (ingestion, _supervisor) = IngestionQueue::start(
            settings.ingestion,
            unconfigured.clone(),
            unconfigured.clone(),
        );
        Self {
            settings,
            readiness,
            orgs: unconfigured.clone(),
            users: unconfigured.clone(),
            devices: unconfigured.clone(),
            audit: unconfigured.clone(),
            twin: unconfigured,
            ingestion,
        }
    }

    pub fn with_repositories(
        settings: Settings,
        readiness: Arc<dyn ReadinessChecker>,
        orgs: Arc<dyn OrganizationRepository>,
        users: Arc<dyn UserRepository>,
        devices: Arc<dyn DeviceRepository>,
        audit: Arc<dyn AuditRepository>,
    ) -> Self {
        let unconfigured = Arc::new(UnconfiguredRepo);
        let (ingestion, _supervisor) =
            IngestionQueue::start(settings.ingestion, unconfigured.clone(), devices.clone());
        Self {
            settings,
            readiness,
            orgs,
            users,
            devices,
            audit,
            twin: unconfigured,
            ingestion,
        }
    }

    pub fn with_ingestion(
        settings: Settings,
        readiness: Arc<dyn ReadinessChecker>,
        orgs: Arc<dyn OrganizationRepository>,
        users: Arc<dyn UserRepository>,
        devices: Arc<dyn DeviceRepository>,
        audit: Arc<dyn AuditRepository>,
        ingestion: IngestionQueue,
    ) -> Self {
        Self {
            settings,
            readiness,
            orgs,
            users,
            devices,
            audit,
            twin: Arc::new(UnconfiguredRepo),
            ingestion,
        }
    }

    pub fn with_twin_repo(mut self, twin: Arc<dyn TwinRepository>) -> Self {
        self.twin = twin;
        self
    }
}

/// Build the configured Axum application router with `/api/v1`, `/api` sensor compat, CORS, tracing, and request IDs.
pub fn build_router(state: Arc<AppState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(state.settings.cors_origins.clone()))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            HeaderName::from_static(REQUEST_ID_HEADER),
            HeaderName::from_static("x-enrollment-key"),
            HeaderName::from_static("x-sensor-token"),
            HeaderName::from_static("x-device-id"),
            HeaderName::from_static("x-transport-mode"),
        ])
        .allow_credentials(true)
        .expose_headers([HeaderName::from_static(REQUEST_ID_HEADER)]);

    let v1_router = Router::new()
        .merge(health::router())
        .merge(auth_routes::router())
        .merge(device_routes::router())
        .merge(events_routes::v1_router())
        .merge(twin_routes::router());

    let compat_router = Router::new()
        .merge(sensor_routes::compat_router())
        .merge(events_routes::compat_router());

    Router::new()
        .nest("/api/v1", v1_router)
        .nest("/api", compat_router)
        .fallback(not_found_handler)
        .with_state(state)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .layer(middleware::from_fn(request_id_middleware))
}

fn build_evaluator(cfg: &IngestionConfig) -> Arc<dyn IntelligenceEvaluator> {
    if !cfg.enable_analytics_bridge {
        return Arc::new(NoopIntelligenceEvaluator);
    }
    match AnalyticsBridgePool::new_with_timeout(
        PathBuf::from("."),
        cfg.pyo3_max_concurrent_calls,
        Duration::from_millis(cfg.pyo3_call_timeout_ms),
    ) {
        Ok(pool) => Arc::new(PyO3IntelligenceEvaluator::with_all_native_options(
            pool,
            cfg.use_native_mitre,
            cfg.use_native_risk,
            cfg.use_native_correlator,
            cfg.use_native_cyberdna,
        )),
        Err(err) => {
            tracing::warn!(error = %err, "Failed to initialize PyO3 bridge pool; falling back to no-op evaluator");
            Arc::new(NoopIntelligenceEvaluator)
        }
    }
}

async fn not_found_handler(uri: Uri, req_id: Option<Extension<RequestId>>) -> AppError {
    let request_id = req_id
        .map(|Extension(r)| r.0)
        .unwrap_or_else(|| "unknown".to_string());
    AppError::not_found(uri.path(), request_id)
}
