use std::str::FromStr;
use std::time::Instant;

use chrono::{Duration, Utc};
use sentineltwin_domain::{DeviceTrustStatus, Organization};
use sentineltwin_graph::{
    EdgeFilter, EvidenceRef, GraphLimits, NodeKind, RelationshipKind, RelationshipProvenance,
    SensorHealth, TwinNode, TwinRelationship,
};
use sentineltwin_storage::repositories::{
    OrganizationRepository, PgOrganizationRepository, PgTwinRepository, TwinRepository,
};
use sentineltwin_storage::{create_lazy_pool, run_migrations, DbPoolConfig, PgPool};
use sqlx::postgres::PgConnectOptions;
use uuid::Uuid;

const REQUIRED_TEST_DB_NAME: &str = "sentineltwin_test";

fn validated_test_pool() -> PgPool {
    let raw_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set to run ignored live-PostgreSQL tests");
    let cfg = DbPoolConfig::new(raw_url).expect("DATABASE_URL must be a valid PostgreSQL URL");
    let opts = PgConnectOptions::from_str(&cfg.database_url)
        .expect("DATABASE_URL could not be parsed as PgConnectOptions");
    let db_name = opts
        .get_database()
        .expect("DATABASE_URL must explicitly specify a database name");
    assert_eq!(
        db_name, REQUIRED_TEST_DB_NAME,
        "Refusing to run live-PostgreSQL tests against '{db_name}'; expected '{REQUIRED_TEST_DB_NAME}'"
    );
    create_lazy_pool(&cfg).expect("failed to construct lazy PgPool for test database")
}

async fn cleanup_org(pool: &PgPool, org_id: Uuid) {
    let _ = sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org_id)
        .execute(pool)
        .await;
}

fn make_org(tag: &str) -> Organization {
    let id = Uuid::new_v4();
    Organization {
        id,
        name: format!("Twin Test Org {tag}"),
        slug: format!("twin-org-{tag}-{id}"),
        enrollment_key_hash: format!("hash-{id}"),
        created_at: Utc::now(),
    }
}

fn make_node(org_id: Uuid, id: &str, risk: f64, now: chrono::DateTime<Utc>) -> TwinNode {
    TwinNode {
        org_id,
        node_id: id.to_string(),
        hostname: format!("HOST-{id}"),
        ip_addresses: vec!["10.1.0.10".to_string()],
        kind: NodeKind::Endpoint,
        trust_status: DeviceTrustStatus::Authorized,
        sensor_health: SensorHealth::Online,
        criticality: 2,
        risk_score: risk,
        severity: "Low".to_string(),
        mitre_techniques: vec!["T1059.001".to_string()],
        cyberdna_anomaly: false,
        tags: vec!["test".to_string()],
        first_seen: now,
        last_seen: now,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_rel(
    org_id: Uuid,
    src: &str,
    dst: &str,
    kind: RelationshipKind,
    prov: RelationshipProvenance,
    conf: f64,
    port: Option<u16>,
    now: chrono::DateTime<Utc>,
    ev_id: Option<&str>,
) -> TwinRelationship {
    TwinRelationship {
        org_id,
        source_id: src.to_string(),
        target_id: dst.to_string(),
        kind,
        provenance: prov,
        confidence: conf,
        protocol: Some("TCP".to_string()),
        port,
        evidence: ev_id
            .map(|id| {
                vec![EvidenceRef {
                    evidence_id: id.to_string(),
                    source_sensor_id: Some(src.to_string()),
                    event_id: Some(3),
                    record_id: Some(1),
                    observed_at: now,
                    summary: format!("evidence {id}"),
                }]
            })
            .unwrap_or_default(),
        observation_count: 1,
        first_seen: now,
        last_seen: now,
        valid_until: None,
    }
}

#[tokio::test]
#[ignore = "requires dedicated live PostgreSQL sentineltwin_test database"]
async fn live_pg_twin_persistence_isolation_recovery_and_perf() {
    let pool = validated_test_pool();
    run_migrations(&pool)
        .await
        .expect("run_migrations failed for 0003_digital_twin_graph.sql");

    let org_repo = PgOrganizationRepository::new(pool.clone());
    let twin_repo = PgTwinRepository::new(pool.clone());

    let org_a = make_org("a");
    let org_b = make_org("b");
    org_repo.create(&org_a).await.unwrap();
    org_repo.create(&org_b).await.unwrap();

    let t0 = Utc::now();
    let limits = GraphLimits::default();

    // 1. Save & retrieve nodes + batch transaction
    let n1 = make_node(org_a.id, "ws-1", 20.0, t0);
    let n2 = make_node(org_a.id, "srv-1", 65.0, t0);
    twin_repo
        .save_nodes(org_a.id, &[n1.clone(), n2.clone()])
        .await
        .unwrap();
    twin_repo
        .save_node(org_b.id, &make_node(org_b.id, "ws-1", 90.0, t0))
        .await
        .unwrap();

    // 2. Org isolation: org_a cannot read org_b's node or vice versa
    assert_eq!(
        twin_repo
            .get_node(org_a.id, "ws-1")
            .await
            .unwrap()
            .unwrap()
            .risk_score,
        20.0
    );
    assert_eq!(
        twin_repo
            .get_node(org_b.id, "ws-1")
            .await
            .unwrap()
            .unwrap()
            .risk_score,
        90.0
    );
    assert!(twin_repo
        .get_node(org_b.id, "srv-1")
        .await
        .unwrap()
        .is_none());

    // 3. Missing node FK rejection & transaction rollback
    let bad_rel = make_rel(
        org_a.id,
        "ws-1",
        "nonexistent",
        RelationshipKind::NetworkFlow,
        RelationshipProvenance::Observed,
        0.9,
        Some(445),
        t0,
        Some("ev-missing"),
    );
    assert!(twin_repo
        .save_relationship(org_a.id, &bad_rel, limits)
        .await
        .is_err());

    // 4. Parallel relationships + provenance promotion (Inferred -> Observed -> Verified)
    let inf = make_rel(
        org_a.id,
        "ws-1",
        "srv-1",
        RelationshipKind::NetworkFlow,
        RelationshipProvenance::Inferred,
        0.5,
        Some(445),
        t0,
        None,
    );
    twin_repo
        .save_relationship(org_a.id, &inf, limits)
        .await
        .unwrap();

    let obs = make_rel(
        org_a.id,
        "ws-1",
        "srv-1",
        RelationshipKind::NetworkFlow,
        RelationshipProvenance::Observed,
        0.85,
        Some(445),
        t0 + Duration::seconds(5),
        Some("ev-obs-445"),
    );
    twin_repo
        .save_relationship(org_a.id, &obs, limits)
        .await
        .unwrap();

    // Parallel auth relationship on port 88
    let auth_rel = make_rel(
        org_a.id,
        "ws-1",
        "srv-1",
        RelationshipKind::Authentication,
        RelationshipProvenance::Verified,
        0.98,
        Some(88),
        t0 + Duration::seconds(10),
        Some("ev-ver-88"),
    );
    twin_repo
        .save_relationship(org_a.id, &auth_rel, limits)
        .await
        .unwrap();

    // 5. Restart recovery via load_org_graph
    let recovered = twin_repo.load_org_graph(org_a.id, limits).await.unwrap();
    assert_eq!(recovered.node_count(), 2);
    assert_eq!(recovered.edge_count(), 2);
    let rels = recovered.query_relationships(&EdgeFilter::default());
    assert_eq!(rels.len(), 2);
    let auth_recovered = rels
        .iter()
        .find(|r| r.kind == RelationshipKind::Authentication)
        .expect("missing Authentication relationship after recovery");
    let flow_recovered = rels
        .iter()
        .find(|r| r.kind == RelationshipKind::NetworkFlow)
        .expect("missing NetworkFlow relationship after recovery");
    assert_eq!(auth_recovered.provenance, RelationshipProvenance::Verified);
    assert_eq!(flow_recovered.provenance, RelationshipProvenance::Observed);
    assert_eq!(flow_recovered.observation_count, 2);

    // 6. Capacity enforcement
    let tiny = GraphLimits {
        max_nodes: 1,
        ..limits
    };
    assert!(twin_repo.load_org_graph(org_a.id, tiny).await.is_err());

    // 7. Bounded bulk performance check (100 nodes, 99 edges)
    let perf_org = make_org("perf");
    org_repo.create(&perf_org).await.unwrap();
    let bulk_nodes: Vec<TwinNode> = (0..100)
        .map(|i| make_node(perf_org.id, &format!("p-{i}"), 10.0, t0))
        .collect();
    let bulk_rels: Vec<TwinRelationship> = (0..99)
        .map(|i| {
            make_rel(
                perf_org.id,
                &format!("p-{i}"),
                &format!("p-{}", i + 1),
                RelationshipKind::NetworkFlow,
                RelationshipProvenance::Observed,
                0.85,
                Some(443),
                t0,
                Some(&format!("ev-p-{i}")),
            )
        })
        .collect();

    let t_save = Instant::now();
    twin_repo
        .save_nodes(perf_org.id, &bulk_nodes)
        .await
        .unwrap();
    twin_repo
        .save_relationships(perf_org.id, &bulk_rels, limits)
        .await
        .unwrap();
    let save_ms = t_save.elapsed().as_millis();

    let t_load = Instant::now();
    let perf_graph = twin_repo.load_org_graph(perf_org.id, limits).await.unwrap();
    let load_ms = t_load.elapsed().as_millis();
    assert_eq!(perf_graph.node_count(), 100);
    assert_eq!(perf_graph.edge_count(), 99);
    eprintln!(
        "Live PG Twin: save 100 nodes + 99 edges = {save_ms}ms; load_org_graph = {load_ms}ms"
    );

    cleanup_org(&pool, org_a.id).await;
    cleanup_org(&pool, org_b.id).await;
    cleanup_org(&pool, perf_org.id).await;
}
