use std::collections::HashMap;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentineltwin_analytics_bridge::AnalyticsBridgePool;
use sentineltwin_domain::{DeviceTrustStatus, Role, User};
use sentineltwin_ingestion::{
    EvaluationObserver, EvaluationSummary, IngestionQueue, PyO3IntelligenceEvaluator,
};
use sentineltwin_server::app::{build_router, AppState, SqlxPostgresReadiness};
use sentineltwin_server::auth::password::hash_password;
use sentineltwin_server::auth::tokens::sha256_hex;
use sentineltwin_server::config::Settings;
use sentineltwin_storage::repositories::{
    AuditRepository, DeviceRepository, OrganizationRepository, PgAuditRepository,
    PgDeviceRepository, PgOrganizationRepository, PgTelemetryRepository, PgUserRepository,
    UserRepository,
};
use sentineltwin_storage::{create_lazy_pool, run_migrations, DbPoolConfig, PgPool};
use serde_json::{json, Value};
use sqlx::postgres::PgConnectOptions;
use tower::ServiceExt;
use uuid::Uuid;

const REQUIRED_TEST_DB_NAME: &str = "sentineltwin_test";

fn validated_test_pool_and_url() -> (PgPool, String) {
    let raw_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set to run ignored live-PostgreSQL E2E tests");
    let cfg = DbPoolConfig::new(raw_url).expect("DATABASE_URL must be a valid PostgreSQL URL");
    let opts = PgConnectOptions::from_str(&cfg.database_url)
        .expect("DATABASE_URL could not be parsed as PgConnectOptions");
    let db_name = opts
        .get_database()
        .expect("DATABASE_URL must specify a database name");
    assert_eq!(
        db_name, REQUIRED_TEST_DB_NAME,
        "Refusing to run E2E tests against '{db_name}'; expected '{REQUIRED_TEST_DB_NAME}'"
    );
    let pool = create_lazy_pool(&cfg).expect("failed to create PgPool");
    (pool, cfg.database_url)
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

async fn cleanup_org(pool: &PgPool, org_id: Uuid) {
    let _ = sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org_id)
        .execute(pool)
        .await;
}

fn current_rss_bytes() -> Option<u64> {
    let pid = std::process::id().to_string();
    #[cfg(windows)]
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!("(Get-Process -Id {pid}).WorkingSet64"),
        ])
        .output()
        .ok()?;
    #[cfg(not(windows))]
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let val = text.parse::<u64>().ok()?;
    #[cfg(not(windows))]
    return Some(val * 1024);
    #[cfg(windows)]
    Some(val)
}

#[tokio::test]
#[ignore = "requires dedicated live PostgreSQL sentineltwin_test database and Python 3.14 runtime"]
async fn e2e_server_ingestion_with_pyo3_bridge_on_sentineltwin_test() {
    let (pool, db_url) = validated_test_pool_and_url();
    run_migrations(&pool).await.expect("migrations failed");

    let orgs: Arc<dyn OrganizationRepository> = Arc::new(PgOrganizationRepository::new(pool.clone()));
    let users: Arc<dyn UserRepository> = Arc::new(PgUserRepository::new(pool.clone()));
    let devices: Arc<dyn DeviceRepository> = Arc::new(PgDeviceRepository::new(pool.clone()));
    let audit: Arc<dyn AuditRepository> = Arc::new(PgAuditRepository::new(pool.clone()));
    let telemetry = Arc::new(PgTelemetryRepository::new(pool.clone()));

    let org_id = Uuid::new_v4();
    let enr_key = format!("st-enr-e2e-{}", Uuid::new_v4());
    orgs.create(&sentineltwin_domain::Organization {
        id: org_id,
        name: "E2E Org".to_string(),
        slug: format!("e2e-org-{org_id}"),
        enrollment_key_hash: sha256_hex(&enr_key),
        created_at: chrono::Utc::now(),
    })
    .await
    .unwrap();

    let admin_email = format!("admin-{}@e2e.test", Uuid::new_v4());
    let admin_pass = "E2EAdminPass!1234";
    users
        .create(&User {
            id: Uuid::new_v4(),
            org_id,
            email: admin_email.clone(),
            password_hash: hash_password(admin_pass).unwrap(),
            role: Role::Administrator,
            is_active: true,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    let mut vars = HashMap::new();
    vars.insert("DATABASE_URL".to_string(), db_url);
    vars.insert(
        "SENTINEL_AUTH_SECRET".to_string(),
        "e2e-only-signing-secret-at-least-32-bytes".to_string(),
    );
    vars.insert(
        "INGEST_ENABLE_ANALYTICS_BRIDGE".to_string(),
        "true".to_string(),
    );
    let settings = Settings::from_map(&vars).unwrap();

    let bridge_pool = AnalyticsBridgePool::new_with_timeout(
        repo_root(),
        settings.ingestion.pyo3_max_concurrent_calls,
        Duration::from_millis(settings.ingestion.pyo3_call_timeout_ms),
    )
    .unwrap();

    let observed: Arc<Mutex<Vec<EvaluationSummary>>> = Arc::new(Mutex::new(Vec::new()));
    let obs_clone = observed.clone();
    let observer: EvaluationObserver = Arc::new(move |s| {
        obs_clone.lock().unwrap().push(s.clone());
    });

    let (queue, supervisor) = IngestionQueue::start_with_evaluator(
        settings.ingestion,
        telemetry,
        devices.clone(),
        Arc::new(PyO3IntelligenceEvaluator::new(bridge_pool)),
        Some(observer),
    );
    let state = Arc::new(AppState::with_ingestion(
        settings.clone(),
        Arc::new(SqlxPostgresReadiness {
            pool: pool.clone(),
            timeout_secs: settings.db_acquire_timeout_secs,
        }),
        orgs,
        users,
        devices,
        audit,
        queue,
    ));
    let app = build_router(state);

    // 1. Register device -> 201 PENDING
    let dev_id = format!("DEV-E2E-{}", Uuid::new_v4());
    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sensor/register")
                .header("content-type", "application/json")
                .header("x-enrollment-key", &enr_key)
                .body(Body::from(
                    json!({ "device_id": dev_id, "hostname": "HOST-E2E", "os": "Windows" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_json: Value =
        serde_json::from_slice(&reg.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let sensor_tok = reg_json["token"].as_str().unwrap().to_string();

    // 2. Login as Admin and authorize device
    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": admin_email, "password": admin_pass }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let login_json: Value =
        serde_json::from_slice(&login.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let jwt = login_json["access_token"].as_str().unwrap().to_string();

    let authz = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/devices/{dev_id}/authorize"))
                .header("authorization", format!("Bearer {jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authz.status(), StatusCode::OK);

    // 3. Ingest PowerShell 4688 event -> 201 + DB persistence + PyO3 evaluation
    let ev_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/events")
                .header("content-type", "application/json")
                .header("x-device-id", &dev_id)
                .header("x-sensor-token", &sensor_tok)
                .body(Body::from(
                    json!({
                        "event_id": 4688,
                        "record_id": 1,
                        "channel": "Security",
                        "device_id": dev_id,
                        "process_name": "powershell.exe",
                        "command_line": "powershell.exe -EncodedCommand SQBFAFgA"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ev_resp.status(), StatusCode::CREATED);

    let db_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM telemetry_events WHERE org_id = $1 AND device_id = $2",
    )
    .bind(org_id)
    .bind(&dev_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(db_count, 1);

    {
        let summaries = observed.lock().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].mitre_technique_id.as_deref(), Some("T1059.001"));
        assert!(summaries[0].risk_score > 0);
    }

    drop(app);
    supervisor.shutdown().await;
    cleanup_org(&pool, org_id).await;
}

#[tokio::test]
#[ignore = "requires dedicated live PostgreSQL sentineltwin_test database and Python 3.14 runtime"]
async fn bounded_load_and_memory_validation_on_sentineltwin_test() {
    let (pool, db_url) = validated_test_pool_and_url();
    run_migrations(&pool).await.expect("migrations failed");

    let orgs: Arc<dyn OrganizationRepository> = Arc::new(PgOrganizationRepository::new(pool.clone()));
    let devices: Arc<dyn DeviceRepository> = Arc::new(PgDeviceRepository::new(pool.clone()));
    let users: Arc<dyn UserRepository> = Arc::new(PgUserRepository::new(pool.clone()));
    let audit: Arc<dyn AuditRepository> = Arc::new(PgAuditRepository::new(pool.clone()));
    let telemetry = Arc::new(PgTelemetryRepository::new(pool.clone()));

    let org_id = Uuid::new_v4();
    orgs.create(&sentineltwin_domain::Organization {
        id: org_id,
        name: "Load Org".to_string(),
        slug: format!("load-org-{org_id}"),
        enrollment_key_hash: sha256_hex("load-enr-key"),
        created_at: chrono::Utc::now(),
    })
    .await
    .unwrap();

    let dev_id = format!("DEV-LOAD-{}", Uuid::new_v4());
    let sensor_tok = format!("st-tok-load-{}", Uuid::new_v4());
    let now = chrono::Utc::now();
    devices
        .upsert_pending_registration(&sentineltwin_domain::Device {
            id: dev_id.clone(),
            org_id,
            hostname: "HOST-LOAD".to_string(),
            os: "Windows".to_string(),
            source_ip: Some("127.0.0.1".to_string()),
            auth_status: DeviceTrustStatus::Authorized,
            sensor_token_hash: Some(sha256_hex(&sensor_tok)),
            token_version: 1,
            last_seen: Some(now),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let mut vars = HashMap::new();
    vars.insert("DATABASE_URL".to_string(), db_url);
    vars.insert(
        "INGEST_ENABLE_ANALYTICS_BRIDGE".to_string(),
        "true".to_string(),
    );
    let settings = Settings::from_map(&vars).unwrap();

    let bridge_pool = AnalyticsBridgePool::new_with_timeout(
        repo_root(),
        settings.ingestion.pyo3_max_concurrent_calls,
        Duration::from_millis(settings.ingestion.pyo3_call_timeout_ms),
    )
    .unwrap();

    let (queue, supervisor) = IngestionQueue::start_with_evaluator(
        settings.ingestion,
        telemetry,
        devices.clone(),
        Arc::new(PyO3IntelligenceEvaluator::new(bridge_pool)),
        None,
    );
    let state = Arc::new(AppState::with_ingestion(
        settings.clone(),
        Arc::new(SqlxPostgresReadiness {
            pool: pool.clone(),
            timeout_secs: settings.db_acquire_timeout_secs,
        }),
        orgs,
        users,
        devices,
        audit,
        queue,
    ));
    let app = build_router(state);

    let rss_before = current_rss_bytes();
    let total_events = 200usize;
    let workers = 4usize;
    let per_worker = total_events / workers;

    let start = Instant::now();
    let mut handles = Vec::with_capacity(workers);
    for w in 0..workers {
        let app_c = app.clone();
        let dev_c = dev_id.clone();
        let tok_c = sensor_tok.clone();
        handles.push(tokio::spawn(async move {
            let mut latencies_us = Vec::with_capacity(per_worker);
            for i in 0..per_worker {
                let rec_id = (w * per_worker + i + 1) as i64;
                let t0 = Instant::now();
                let resp = app_c
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/api/events")
                            .header("content-type", "application/json")
                            .header("x-device-id", &dev_c)
                            .header("x-sensor-token", &tok_c)
                            .body(Body::from(
                                json!({
                                    "event_id": 4624,
                                    "record_id": rec_id,
                                    "channel": "Security",
                                    "device_id": dev_c
                                })
                                .to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::CREATED);
                latencies_us.push(t0.elapsed().as_micros() as u64);
            }
            latencies_us
        }));
    }

    let mut all_latencies = tokio::time::timeout(Duration::from_secs(60), async move {
        let mut combined = Vec::with_capacity(total_events);
        for h in handles {
            combined.extend(h.await.unwrap());
        }
        combined
    })
    .await
    .expect("bounded load test exceeded 60s timeout");

    let elapsed = start.elapsed();
    let rss_after = current_rss_bytes();
    all_latencies.sort_unstable();
    let p50 = all_latencies[all_latencies.len() / 2];
    let p95 = all_latencies[(all_latencies.len() * 95) / 100];
    let p99 = all_latencies[(all_latencies.len() * 99) / 100];
    let throughput = total_events as f64 / elapsed.as_secs_f64();

    println!(
        "[BOUNDED LOAD] events={total_events}, workers={workers}, elapsed_ms={:.2}, throughput_eps={:.1}, p50_us={p50}, p95_us={p95}, p99_us={p99}, rss_before={rss_before:?}, rss_after={rss_after:?}",
        elapsed.as_secs_f64() * 1000.0,
        throughput
    );

    let db_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM telemetry_events WHERE org_id = $1")
            .bind(org_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(db_count, total_events as i64);

    drop(app);
    supervisor.shutdown().await;
    cleanup_org(&pool, org_id).await;
}
