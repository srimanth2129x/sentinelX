use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use sentineltwin_api_contracts::twin::{
    TwinComponentsResponse, TwinNeighborhoodResponse, TwinNodeDetailResponse,
    TwinReachabilityResponse, TwinRelationshipsResponse, TwinRiskPathsResponse,
    TwinTopologyResponse,
};
use sentineltwin_domain::{
    AuditLogEntry, AuthContext, Device, DeviceTrustStatus, Organization, Role, User,
};
use sentineltwin_graph::{
    EvidenceRef, GraphLimits, GraphSnapshot, NodeKind, OrgTwinGraph, RelationshipKind,
    RelationshipProvenance, SensorHealth, TwinNode, TwinRelationship,
};
use sentineltwin_server::app::{build_router, AppState};
use sentineltwin_server::auth::jwt::sign_access_token;
use sentineltwin_server::config::Settings;
use sentineltwin_server::routes::health::ReadinessChecker;
use sentineltwin_storage::repositories::{
    AuditRepository, DeviceRepository, OrganizationRepository, PgOrganizationRepository,
    PgTwinRepository, PgUserRepository, TwinRepository, UserRepository,
};
use sentineltwin_storage::{create_lazy_pool, run_migrations, DbPoolConfig, PgPool, StorageError};
use sqlx::postgres::PgConnectOptions;
use tower::ServiceExt;
use uuid::Uuid;

struct MockReady;
impl ReadinessChecker for MockReady {
    fn check_database(
        &self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = sentineltwin_server::routes::health::DatabaseStatus>
                + Send
                + '_,
        >,
    > {
        Box::pin(async {
            sentineltwin_server::routes::health::DatabaseStatus {
                connected: true,
                dialect: "postgresql",
                error: None,
            }
        })
    }
}

#[derive(Default)]
struct NoopIdentityRepo;

#[async_trait]
impl OrganizationRepository for NoopIdentityRepo {
    async fn count_all(&self) -> Result<i64, StorageError> {
        Ok(0)
    }
    async fn find_by_enrollment_key_hash(
        &self,
        _: &str,
    ) -> Result<Option<Organization>, StorageError> {
        Ok(None)
    }
    async fn create(&self, _: &Organization) -> Result<(), StorageError> {
        Ok(())
    }
}

#[async_trait]
impl UserRepository for NoopIdentityRepo {
    async fn find_by_email(&self, _: &str) -> Result<Option<User>, StorageError> {
        Ok(None)
    }
    async fn find_by_id_in_org(&self, user_id: Uuid, org_id: Uuid) -> Result<Option<User>, StorageError> {
        Ok(Some(User {
            id: user_id,
            org_id,
            email: "twin-test@example.com".to_string(),
            password_hash: String::new(),
            role: Role::Viewer,
            is_active: true,
            created_at: Utc::now(),
        }))
    }
    async fn create(&self, _: &User) -> Result<(), StorageError> {
        Ok(())
    }
}

#[async_trait]
impl DeviceRepository for NoopIdentityRepo {
    async fn list_by_org(&self, _: Uuid) -> Result<Vec<Device>, StorageError> {
        Ok(vec![])
    }
    async fn find_by_id_for_auth(&self, _: &str) -> Result<Option<Device>, StorageError> {
        Ok(None)
    }
    async fn find_by_id_in_org(&self, _: &str, _: Uuid) -> Result<Option<Device>, StorageError> {
        Ok(None)
    }
    async fn upsert_pending_registration(&self, _: &Device) -> Result<(), StorageError> {
        Ok(())
    }
    async fn touch_last_seen_in_org(
        &self,
        _: &str,
        _: Uuid,
        _: chrono::DateTime<Utc>,
    ) -> Result<(), StorageError> {
        Ok(())
    }
    async fn update_trust_status_in_org(
        &self,
        _: &str,
        _: Uuid,
        _: DeviceTrustStatus,
        _: Option<&str>,
        _: chrono::DateTime<Utc>,
    ) -> Result<Option<Device>, StorageError> {
        Ok(None)
    }
    async fn rotate_token_in_org(
        &self,
        _: &str,
        _: Uuid,
        _: &str,
        _: chrono::DateTime<Utc>,
    ) -> Result<Option<Device>, StorageError> {
        Ok(None)
    }
}

#[async_trait]
impl AuditRepository for NoopIdentityRepo {
    async fn record(&self, _: &AuditLogEntry) -> Result<(), StorageError> {
        Ok(())
    }
}

#[derive(Default)]
struct InMemoryTwinRepo {
    nodes: Mutex<Vec<TwinNode>>,
    rels: Mutex<Vec<TwinRelationship>>,
}

#[async_trait]
impl TwinRepository for InMemoryTwinRepo {
    async fn save_node(&self, org_id: Uuid, node: &TwinNode) -> Result<(), StorageError> {
        node.validate(org_id)
            .map_err(|e| StorageError::Query(e.to_string()))?;
        self.nodes.lock().unwrap().push(node.clone());
        Ok(())
    }
    async fn save_nodes(&self, org_id: Uuid, nodes: &[TwinNode]) -> Result<(), StorageError> {
        for n in nodes {
            self.save_node(org_id, n).await?;
        }
        Ok(())
    }
    async fn get_node(
        &self,
        org_id: Uuid,
        node_id: &str,
    ) -> Result<Option<TwinNode>, StorageError> {
        Ok(self
            .nodes
            .lock()
            .unwrap()
            .iter()
            .find(|n| n.org_id == org_id && n.node_id == node_id)
            .cloned())
    }
    async fn get_nodes(&self, org_id: Uuid, limit: usize) -> Result<Vec<TwinNode>, StorageError> {
        Ok(self
            .nodes
            .lock()
            .unwrap()
            .iter()
            .filter(|n| n.org_id == org_id)
            .take(limit)
            .cloned()
            .collect())
    }
    async fn delete_node(&self, org_id: Uuid, node_id: &str) -> Result<bool, StorageError> {
        let mut nodes = self.nodes.lock().unwrap();
        let before = nodes.len();
        nodes.retain(|n| !(n.org_id == org_id && n.node_id == node_id));
        Ok(nodes.len() < before)
    }
    async fn save_relationship(
        &self,
        org_id: Uuid,
        rel: &TwinRelationship,
        _: GraphLimits,
    ) -> Result<Uuid, StorageError> {
        rel.validate(org_id)
            .map_err(|e| StorageError::Query(e.to_string()))?;
        self.rels.lock().unwrap().push(rel.clone());
        Ok(Uuid::new_v4())
    }
    async fn save_relationships(
        &self,
        org_id: Uuid,
        rels: &[TwinRelationship],
        limits: GraphLimits,
    ) -> Result<Vec<Uuid>, StorageError> {
        let mut ids = Vec::new();
        for r in rels {
            ids.push(self.save_relationship(org_id, r, limits).await?);
        }
        Ok(ids)
    }
    async fn get_relationships(
        &self,
        org_id: Uuid,
        limit: usize,
    ) -> Result<Vec<TwinRelationship>, StorageError> {
        Ok(self
            .rels
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.org_id == org_id)
            .take(limit)
            .cloned()
            .collect())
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
        Ok(false)
    }
    async fn load_graph_snapshot(
        &self,
        org_id: Uuid,
        limits: GraphLimits,
    ) -> Result<GraphSnapshot, StorageError> {
        let nodes = self.get_nodes(org_id, limits.max_nodes + 1).await?;
        if nodes.len() > limits.max_nodes {
            return Err(StorageError::Query(
                "persisted twin node count exceeds configured GraphLimits::max_nodes".to_string(),
            ));
        }
        let relationships = self.get_relationships(org_id, limits.max_edges + 1).await?;
        if relationships.len() > limits.max_edges {
            return Err(StorageError::Query(
                "persisted twin relationship count exceeds configured GraphLimits::max_edges"
                    .to_string(),
            ));
        }
        Ok(GraphSnapshot {
            org_id,
            captured_at: Utc::now(),
            nodes,
            relationships,
        })
    }
    async fn load_org_graph(
        &self,
        org_id: Uuid,
        limits: GraphLimits,
    ) -> Result<OrgTwinGraph, StorageError> {
        let snap = self.load_graph_snapshot(org_id, limits).await?;
        OrgTwinGraph::from_snapshot(snap, limits).map_err(|e| StorageError::Query(e.to_string()))
    }
}

fn test_settings(secret: &str) -> Settings {
    let mut vars = HashMap::new();
    vars.insert("SENTINEL_AUTH_SECRET".to_string(), secret.to_string());
    Settings::from_map(&vars).unwrap()
}

fn make_node(org_id: Uuid, id: &str, kind: NodeKind, crit: u8, risk: f64) -> TwinNode {
    let now = Utc::now();
    TwinNode {
        org_id,
        node_id: id.to_string(),
        hostname: format!("HOST-{id}"),
        ip_addresses: vec!["10.0.0.1".to_string()],
        kind,
        trust_status: DeviceTrustStatus::Authorized,
        sensor_health: SensorHealth::Online,
        criticality: crit,
        risk_score: risk,
        severity: "Medium".to_string(),
        mitre_techniques: vec!["T1059.001".to_string()],
        cyberdna_anomaly: false,
        tags: vec!["tier-1".to_string()],
        first_seen: now - Duration::minutes(5),
        last_seen: now,
    }
}

fn make_rel(
    org_id: Uuid,
    src: &str,
    dst: &str,
    kind: RelationshipKind,
    prov: RelationshipProvenance,
    port: u16,
) -> TwinRelationship {
    let now = Utc::now();
    TwinRelationship {
        org_id,
        source_id: src.to_string(),
        target_id: dst.to_string(),
        kind,
        provenance: prov,
        confidence: 0.9,
        protocol: Some("TCP".to_string()),
        port: Some(port),
        evidence: vec![EvidenceRef {
            evidence_id: format!("ev-{src}-{dst}-{port}"),
            source_sensor_id: Some(src.to_string()),
            event_id: Some(3),
            record_id: Some(1),
            observed_at: now,
            summary: "observed".to_string(),
        }],
        observation_count: 1,
        first_seen: now - Duration::minutes(2),
        last_seen: now,
        valid_until: None,
    }
}

async fn seed_sample_twin(repo: &dyn TwinRepository, org_a: Uuid, org_b: Uuid) {
    let limits = GraphLimits::default();
    repo.save_nodes(
        org_a,
        &[
            make_node(org_a, "ws-1", NodeKind::Endpoint, 2, 40.0),
            make_node(org_a, "app-1", NodeKind::Server, 4, 60.0),
            make_node(org_a, "dc-1", NodeKind::Server, 5, 85.0),
            make_node(org_a, "iso-1", NodeKind::Endpoint, 1, 5.0),
        ],
    )
    .await
    .unwrap();
    repo.save_relationships(
        org_a,
        &[
            make_rel(
                org_a,
                "ws-1",
                "app-1",
                RelationshipKind::NetworkFlow,
                RelationshipProvenance::Observed,
                443,
            ),
            make_rel(
                org_a,
                "app-1",
                "dc-1",
                RelationshipKind::Authentication,
                RelationshipProvenance::Verified,
                88,
            ),
        ],
        limits,
    )
    .await
    .unwrap();

    // Isolated Org B data
    repo.save_node(
        org_b,
        &make_node(org_b, "b-only", NodeKind::Endpoint, 1, 10.0),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn twin_api_enforces_auth_tenant_isolation_limits_and_serves_all_endpoints() {
    let secret = "test-jwt-secret-key-for-twin-api-32b";
    let org_a = Uuid::new_v4();
    let org_b = Uuid::new_v4();
    let repo = Arc::new(InMemoryTwinRepo::default());
    seed_sample_twin(repo.as_ref(), org_a, org_b).await;

    let identity = Arc::new(NoopIdentityRepo);
    let state = Arc::new(
        AppState::with_repositories(
            test_settings(secret),
            Arc::new(MockReady),
            identity.clone(),
            identity.clone(),
            identity.clone(),
            identity,
        )
        .with_twin_repo(repo),
    );
    let app = build_router(state);

    let token_a_viewer = sign_access_token(
        &AuthContext {
            user_id: Uuid::new_v4(),
            org_id: org_a,
            role: Role::Viewer,
        },
        secret,
    )
    .unwrap();
    let token_b_admin = sign_access_token(
        &AuthContext {
            user_id: Uuid::new_v4(),
            org_id: org_b,
            role: Role::Administrator,
        },
        secret,
    )
    .unwrap();

    // 1. Unauthenticated requests -> 401
    for uri in [
        "/api/v1/twin/topology",
        "/api/v1/twin/nodes/ws-1",
        "/api/v1/twin/nodes/ws-1/relationships",
        "/api/v1/twin/relationships",
        "/api/v1/twin/nodes/ws-1/neighborhood",
        "/api/v1/twin/analysis/reachability?origin_id=ws-1",
        "/api/v1/twin/analysis/risk-paths?origin_id=ws-1",
        "/api/v1/twin/analysis/components",
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
    }

    // 2. Topology (bounded + truncation indicator)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/topology?node_limit=2")
                .header(header::AUTHORIZATION, format!("Bearer {token_a_viewer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let topo: TwinTopologyResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(topo.org_id, org_a);
    assert_eq!(topo.node_count, 2);
    assert!(topo.truncated);

    // 3. Individual node & cross-org isolation (org_b cannot see ws-1)
    let resp_a = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/nodes/ws-1")
                .header(header::AUTHORIZATION, format!("Bearer {token_a_viewer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_a.status(), StatusCode::OK);
    let detail: TwinNodeDetailResponse =
        serde_json::from_slice(&resp_a.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(detail.node.node_id, "ws-1");

    let resp_b = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/nodes/ws-1")
                .header(header::AUTHORIZATION, format!("Bearer {token_b_admin}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_b.status(), StatusCode::NOT_FOUND);

    // 4. Node relationships & filtered relationships
    let resp_nrel = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/nodes/app-1/relationships")
                .header(header::AUTHORIZATION, format!("Bearer {token_a_viewer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_nrel.status(), StatusCode::OK);
    let nrels: TwinRelationshipsResponse =
        serde_json::from_slice(&resp_nrel.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(nrels.pagination.total, 2);

    let resp_frel = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/relationships?kind=authentication&port=88")
                .header(header::AUTHORIZATION, format!("Bearer {token_a_viewer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_frel.status(), StatusCode::OK);
    let frels: TwinRelationshipsResponse =
        serde_json::from_slice(&resp_frel.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(frels.relationships.len(), 1);
    assert_eq!(frels.relationships[0].target_id, "dc-1");

    let resp_bad_kind = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/relationships?kind=bogus")
                .header(header::AUTHORIZATION, format!("Bearer {token_a_viewer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_bad_kind.status(), StatusCode::BAD_REQUEST);

    // 5. Neighborhood & depth limit (422 when depth > 8)
    let resp_nb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/nodes/ws-1/neighborhood?depth=1")
                .header(header::AUTHORIZATION, format!("Bearer {token_a_viewer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_nb.status(), StatusCode::OK);
    let nb: TwinNeighborhoodResponse =
        serde_json::from_slice(&resp_nb.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(nb.center.node_id, "ws-1");
    assert_eq!(nb.neighbors.len(), 1);
    assert_eq!(nb.neighbors[0].node_id, "app-1");

    let resp_nb_limit = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/nodes/ws-1/neighborhood?depth=9")
                .header(header::AUTHORIZATION, format!("Bearer {token_a_viewer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_nb_limit.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 6. Reachability
    let resp_reach = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/analysis/reachability?origin_id=ws-1&depth=2")
                .header(header::AUTHORIZATION, format!("Bearer {token_a_viewer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_reach.status(), StatusCode::OK);
    let reach: TwinReachabilityResponse =
        serde_json::from_slice(&resp_reach.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(reach.reachable_count, 2);

    // 7. Risk-paths
    let resp_rp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/analysis/risk-paths?origin_id=ws-1&top_k=5")
                .header(header::AUTHORIZATION, format!("Bearer {token_a_viewer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_rp.status(), StatusCode::OK);
    let rp: TwinRiskPathsResponse =
        serde_json::from_slice(&resp_rp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(rp.reachable_count, 2);
    assert_eq!(rp.top_risk_paths[0].target_id, "dc-1");

    // 8. Connected components (ws-1/app-1/dc-1 + iso-1 => 2 components for org_a)
    let resp_comp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/analysis/components")
                .header(header::AUTHORIZATION, format!("Bearer {token_a_viewer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_comp.status(), StatusCode::OK);
    let comps: TwinComponentsResponse =
        serde_json::from_slice(&resp_comp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(comps.component_count, 2);
}

#[tokio::test]
async fn unconfigured_twin_storage_returns_503() {
    let secret = "test-jwt-secret-key-for-twin-api-32b";
    let state = Arc::new(AppState::with_readiness(
        test_settings(secret),
        Arc::new(MockReady),
    ));
    let app = build_router(state);
    let token = sign_access_token(
        &AuthContext {
            user_id: Uuid::new_v4(),
            org_id: Uuid::new_v4(),
            role: Role::Viewer,
        },
        secret,
    )
    .unwrap();

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/topology")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

fn validated_test_pool() -> PgPool {
    let raw_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set to run ignored live-PostgreSQL Twin API tests");
    let cfg = DbPoolConfig::new(raw_url).expect("DATABASE_URL must be a valid PostgreSQL URL");
    let opts = PgConnectOptions::from_str(&cfg.database_url)
        .expect("DATABASE_URL could not be parsed as PgConnectOptions");
    let db_name = opts
        .get_database()
        .expect("DATABASE_URL must specify a database name");
    assert_eq!(
        db_name, "sentineltwin_test",
        "Refusing to run against '{db_name}'; expected 'sentineltwin_test'"
    );
    create_lazy_pool(&cfg).expect("failed to construct lazy PgPool")
}

#[tokio::test]
#[ignore = "requires dedicated live PostgreSQL sentineltwin_test database"]
async fn live_pg_twin_api_endpoints_and_tenant_isolation() {
    let pool = validated_test_pool();
    run_migrations(&pool).await.unwrap();

    let org_repo = PgOrganizationRepository::new(pool.clone());
    let twin_repo = PgTwinRepository::new(pool.clone());
    let user_repo = PgUserRepository::new(pool.clone());

    let org_a_id = Uuid::new_v4();
    let org_b_id = Uuid::new_v4();
    let user_a_id = Uuid::new_v4();
    let user_b_id = Uuid::new_v4();
    for (id, user_id, tag) in [(org_a_id, user_a_id, "api-a"), (org_b_id, user_b_id, "api-b")] {
        org_repo
            .create(&Organization {
                id,
                name: format!("API Test {tag}"),
                slug: format!("api-test-{tag}-{id}"),
                enrollment_key_hash: format!("hash-{id}"),
                created_at: Utc::now(),
            })
            .await
            .unwrap();
        user_repo
            .create(&User {
                id: user_id,
                org_id: id,
                email: format!("viewer-{tag}-{id}@example.test"),
                password_hash: "not-used-in-jwt-test".to_string(),
                role: Role::Viewer,
                is_active: true,
                created_at: Utc::now(),
            })
            .await
            .unwrap();
    }

    seed_sample_twin(&twin_repo, org_a_id, org_b_id).await;

    let secret = "live-pg-twin-api-secret-key-32bytes";
    let mut vars = HashMap::new();
    vars.insert("SENTINEL_AUTH_SECRET".to_string(), secret.to_string());
    vars.insert(
        "DATABASE_URL".to_string(),
        std::env::var("DATABASE_URL").unwrap(),
    );
    let settings = Settings::from_map(&vars).unwrap();
    let (state, supervisor) = AppState::new_with_supervisor(settings);
    let app = build_router(Arc::new(state));

    let token_a = sign_access_token(
        &AuthContext {
            user_id: user_a_id,
            org_id: org_a_id,
            role: Role::Viewer,
        },
        secret,
    )
    .unwrap();
    let token_b = sign_access_token(
        &AuthContext {
            user_id: user_b_id,
            org_id: org_b_id,
            role: Role::Viewer,
        },
        secret,
    )
    .unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/analysis/risk-paths?origin_id=ws-1")
                .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let cross = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/twin/nodes/ws-1")
                .header(header::AUTHORIZATION, format!("Bearer {token_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross.status(), StatusCode::NOT_FOUND);

    drop(app);
    supervisor.shutdown().await;
    for id in [org_a_id, org_b_id] {
        let _ = sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await;
    }
}
