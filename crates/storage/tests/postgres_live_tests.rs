use std::str::FromStr;
use std::time::Duration;

use chrono::Utc;
use sentineltwin_domain::{
    AuditLogEntry, Device, DeviceTrustStatus, Organization, Role, SingleIngestOutcome,
    TelemetryEventRecord, User,
};
use sentineltwin_storage::repositories::{
    AuditRepository, DeviceRepository, OrganizationRepository, PgAuditRepository,
    PgDeviceRepository, PgOrganizationRepository, PgTelemetryRepository, PgUserRepository,
    TelemetryRepository, UserRepository,
};
use sentineltwin_storage::{
    begin_tx, create_lazy_pool, probe_postgres, run_migrations, DbPoolConfig, PgPool,
};
use serde_json::json;
use sqlx::postgres::PgConnectOptions;
use uuid::Uuid;

const REQUIRED_TEST_DB_NAME: &str = "sentineltwin_test";

/// Fail-closed guard: refuses to run unless `DATABASE_URL` is set, valid PostgreSQL,
/// and explicitly targets the dedicated `sentineltwin_test` database.
/// Never logs or prints `DATABASE_URL` or credentials.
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
        "Refusing to run live-PostgreSQL tests against database '{db_name}'; expected '{REQUIRED_TEST_DB_NAME}'"
    );

    create_lazy_pool(&cfg).expect("failed to construct lazy PgPool for test database")
}

async fn cleanup_org(pool: &PgPool, org_id: Uuid) {
    // Cascade deletes users, devices, audit_logs, telemetry_events, and processed_batches for this org only.
    let _ = sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org_id)
        .execute(pool)
        .await;
}

fn make_org(tag: &str) -> Organization {
    let id = Uuid::new_v4();
    Organization {
        id,
        name: format!("Test Org {tag}"),
        slug: format!("test-org-{tag}-{id}"),
        enrollment_key_hash: format!("hash-{id}"),
        created_at: Utc::now(),
    }
}

fn make_device(org_id: Uuid, tag: &str) -> Device {
    let now = Utc::now();
    Device {
        id: format!("dev-{tag}-{}", Uuid::new_v4()),
        org_id,
        hostname: format!("HOST-{tag}"),
        os: "Windows".to_string(),
        source_ip: Some("127.0.0.1".to_string()),
        auth_status: DeviceTrustStatus::Pending,
        sensor_token_hash: Some(format!("tok-hash-{}", Uuid::new_v4())),
        token_version: 1,
        last_seen: Some(now),
        created_at: now,
        updated_at: now,
    }
}

fn make_event(
    org_id: Uuid,
    device_id: &str,
    channel: &str,
    record_id: Option<i64>,
) -> TelemetryEventRecord {
    let now = Utc::now();
    TelemetryEventRecord {
        id: Uuid::new_v4(),
        org_id,
        device_id: device_id.to_string(),
        channel: channel.to_string(),
        record_id,
        event_id: 4624,
        event_timestamp: now,
        source: Some("Security".to_string()),
        event_type: Some("logon".to_string()),
        hostname: Some("HOST-TEST".to_string()),
        username: Some("Administrator".to_string()),
        process_name: Some("svchost.exe".to_string()),
        command_line: Some(String::new()),
        source_ip: Some("127.0.0.1".to_string()),
        transport: "DIRECT".to_string(),
        raw_payload: json!({ "event_id": 4624, "record_id": record_id }),
        ingested_at: now,
    }
}

#[tokio::test]
#[ignore = "requires dedicated live PostgreSQL sentineltwin_test database"]
async fn live_pg_migrations_and_schema_bookkeeping() {
    let pool = validated_test_pool();
    probe_postgres(&pool, 5)
        .await
        .expect("PostgreSQL readiness probe failed");

    // Applying migrations twice verifies idempotency.
    run_migrations(&pool)
        .await
        .expect("first run_migrations failed");
    run_migrations(&pool)
        .await
        .expect("second run_migrations failed");

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM _sqlx_migrations WHERE success = TRUE",
    )
    .fetch_one(&pool)
    .await
    .expect("failed to query _sqlx_migrations");
    assert!(count >= 2, "expected at least 2 applied migrations, got {count}");

    for table in [
        "organizations",
        "users",
        "devices",
        "audit_logs",
        "telemetry_events",
        "processed_batches",
    ] {
        let reg: Option<String> = sqlx::query_scalar("SELECT to_regclass($1)::text")
            .bind(format!("public.{table}"))
            .fetch_one(&pool)
            .await
            .expect("to_regclass query failed");
        assert!(reg.is_some(), "expected table '{table}' to exist");
    }
}

#[tokio::test]
#[ignore = "requires dedicated live PostgreSQL sentineltwin_test database"]
async fn live_pg_identity_rbac_device_trust_and_audit_repositories() {
    let pool = validated_test_pool();
    run_migrations(&pool).await.expect("migrations failed");

    let orgs = PgOrganizationRepository::new(pool.clone());
    let users = PgUserRepository::new(pool.clone());
    let devices = PgDeviceRepository::new(pool.clone());
    let audit = PgAuditRepository::new(pool.clone());

    let org_a = make_org("a");
    let org_b = make_org("b");
    orgs.create(&org_a).await.expect("create org_a");
    orgs.create(&org_b).await.expect("create org_b");

    let found_org = orgs
        .find_by_enrollment_key_hash(&org_a.enrollment_key_hash)
        .await
        .expect("find_by_enrollment_key_hash")
        .expect("org_a should exist");
    assert_eq!(found_org.id, org_a.id);

    // User round-trip & global email uniqueness
    let user_a = User {
        id: Uuid::new_v4(),
        org_id: org_a.id,
        email: format!("Admin+{}@Example.TEST", Uuid::new_v4()),
        password_hash: "$argon2id$v=19$m=19456,t=2,p=1$salt$hash".to_string(),
        role: Role::Administrator,
        is_active: true,
        created_at: Utc::now(),
    };
    users.create(&user_a).await.expect("create user_a");

    let by_email = users
        .find_by_email(&user_a.email.to_ascii_lowercase())
        .await
        .expect("find_by_email")
        .expect("user_a should exist");
    assert_eq!(by_email.id, user_a.id);

    // Cross-tenant user lookup must return None
    assert!(users
        .find_by_id_in_org(user_a.id, org_b.id)
        .await
        .expect("cross-tenant user lookup")
        .is_none());

    // Duplicate email in org_b must fail global UNIQUE constraint
    let dup_user = User {
        id: Uuid::new_v4(),
        org_id: org_b.id,
        email: user_a.email.clone(),
        password_hash: user_a.password_hash.clone(),
        role: Role::Viewer,
        is_active: true,
        created_at: Utc::now(),
    };
    assert!(users.create(&dup_user).await.is_err());

    // Device trust lifecycle & tenant isolation
    let dev_a = make_device(org_a.id, "a");
    devices
        .upsert_pending_registration(&dev_a)
        .await
        .expect("register dev_a");

    assert!(devices
        .find_by_id_in_org(&dev_a.id, org_b.id)
        .await
        .expect("cross-tenant device lookup")
        .is_none());

    let auth_dev = devices
        .update_trust_status_in_org(
            &dev_a.id,
            org_a.id,
            DeviceTrustStatus::Authorized,
            None,
            Utc::now(),
        )
        .await
        .expect("authorize dev_a")
        .expect("dev_a updated");
    assert_eq!(auth_dev.auth_status, DeviceTrustStatus::Authorized);

    let rotated = devices
        .rotate_token_in_org(&dev_a.id, org_a.id, "new-rotated-hash", Utc::now())
        .await
        .expect("rotate_token_in_org")
        .expect("authorized device rotated");
    assert_eq!(rotated.token_version, 2);

    let revoked = devices
        .update_trust_status_in_org(
            &dev_a.id,
            org_a.id,
            DeviceTrustStatus::Revoked,
            None,
            Utc::now(),
        )
        .await
        .expect("revoke dev_a")
        .expect("dev_a revoked");
    assert_eq!(revoked.auth_status, DeviceTrustStatus::Revoked);

    // Revoked device cannot rotate token
    assert!(devices
        .rotate_token_in_org(&dev_a.id, org_a.id, "blocked-hash", Utc::now())
        .await
        .expect("rotate on revoked")
        .is_none());

    // Audit log JSONB insert
    audit
        .record(&AuditLogEntry {
            id: Uuid::new_v4(),
            org_id: org_a.id,
            actor_user_id: Some(user_a.id),
            action: "live_pg.test".to_string(),
            target_type: "device".to_string(),
            target_id: dev_a.id.clone(),
            metadata: json!({ "verified": true }),
            created_at: Utc::now(),
        })
        .await
        .expect("audit record");

    cleanup_org(&pool, org_a.id).await;
    cleanup_org(&pool, org_b.id).await;
}

#[tokio::test]
#[ignore = "requires dedicated live PostgreSQL sentineltwin_test database"]
async fn live_pg_transaction_commit_and_rollback() {
    let pool = validated_test_pool();
    run_migrations(&pool).await.expect("migrations failed");

    let org_committed = make_org("tx-commit");
    let org_rolled_back = make_org("tx-rollback");

    // 1. Committed transaction persists
    let mut tx_ok = begin_tx(&pool).await.expect("begin commit tx");
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, enrollment_key_hash, created_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(org_committed.id)
    .bind(&org_committed.name)
    .bind(&org_committed.slug)
    .bind(&org_committed.enrollment_key_hash)
    .bind(org_committed.created_at)
    .execute(&mut *tx_ok)
    .await
    .expect("insert committed org");
    tx_ok.commit().await.expect("commit tx");

    // 2. Rolled-back transaction does not persist
    let mut tx_rb = begin_tx(&pool).await.expect("begin rollback tx");
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, enrollment_key_hash, created_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(org_rolled_back.id)
    .bind(&org_rolled_back.name)
    .bind(&org_rolled_back.slug)
    .bind(&org_rolled_back.enrollment_key_hash)
    .bind(org_rolled_back.created_at)
    .execute(&mut *tx_rb)
    .await
    .expect("insert rolled-back org");
    tx_rb.rollback().await.expect("rollback tx");

    let committed_row = sqlx::query("SELECT id FROM organizations WHERE id = $1")
        .bind(org_committed.id)
        .fetch_optional(&pool)
        .await
        .expect("query committed");
    let rolled_back_row = sqlx::query("SELECT id FROM organizations WHERE id = $1")
        .bind(org_rolled_back.id)
        .fetch_optional(&pool)
        .await
        .expect("query rolled back");

    assert!(committed_row.is_some());
    assert!(rolled_back_row.is_none());

    cleanup_org(&pool, org_committed.id).await;
}

#[tokio::test]
#[ignore = "requires dedicated live PostgreSQL sentineltwin_test database"]
async fn live_pg_tenant_scoped_batch_idempotency_and_event_dedup() {
    let pool = validated_test_pool();
    run_migrations(&pool).await.expect("migrations failed");

    let orgs = PgOrganizationRepository::new(pool.clone());
    let devices = PgDeviceRepository::new(pool.clone());
    let telemetry = PgTelemetryRepository::new(pool.clone());

    let org_a = make_org("tel-a");
    let org_b = make_org("tel-b");
    orgs.create(&org_a).await.expect("create org_a");
    orgs.create(&org_b).await.expect("create org_b");

    let dev_a = make_device(org_a.id, "tel-a");
    let dev_b = make_device(org_b.id, "tel-b");
    devices
        .upsert_pending_registration(&dev_a)
        .await
        .expect("create dev_a");
    devices
        .upsert_pending_registration(&dev_b)
        .await
        .expect("create dev_b");

    // 1. Single-event deduplication on (device_id, channel, record_id)
    let ev1 = make_event(org_a.id, &dev_a.id, "Security", Some(1001));
    let ev1_dup = make_event(org_a.id, &dev_a.id, "Security", Some(1001));
    assert_eq!(
        telemetry.ingest_single(&ev1).await.expect("ingest ev1"),
        SingleIngestOutcome::Ingested
    );
    assert_eq!(
        telemetry
            .ingest_single(&ev1_dup)
            .await
            .expect("ingest ev1_dup"),
        SingleIngestOutcome::DuplicateIgnored
    );

    // 2. Partial unique index allows multiple rows when record_id is NULL
    let ev_null_1 = make_event(org_a.id, &dev_a.id, "Security", None);
    let ev_null_2 = make_event(org_a.id, &dev_a.id, "Security", None);
    assert_eq!(
        telemetry
            .ingest_single(&ev_null_1)
            .await
            .expect("ingest null 1"),
        SingleIngestOutcome::Ingested
    );
    assert_eq!(
        telemetry
            .ingest_single(&ev_null_2)
            .await
            .expect("ingest null 2"),
        SingleIngestOutcome::Ingested
    );

    // 3. Tenant-scoped batch idempotency: same batch_id allowed in org_a and org_b
    let shared_batch = format!("batch-shared-{}", Uuid::new_v4());
    let now = Utc::now();

    let batch_a1 = telemetry
        .ingest_batch(
            org_a.id,
            &dev_a.id,
            &shared_batch,
            "DIRECT",
            &[make_event(org_a.id, &dev_a.id, "Security", Some(2001))],
            now,
        )
        .await
        .expect("batch_a1");
    assert!(!batch_a1.duplicate_batch);
    assert_eq!(batch_a1.processed_events, 1);

    let batch_b1 = telemetry
        .ingest_batch(
            org_b.id,
            &dev_b.id,
            &shared_batch,
            "DIRECT",
            &[make_event(org_b.id, &dev_b.id, "Security", Some(2001))],
            now,
        )
        .await
        .expect("batch_b1");
    assert!(!batch_b1.duplicate_batch);
    assert_eq!(batch_b1.processed_events, 1);

    // Repeated batch_id in org_a must be idempotent
    let batch_a_repeat = telemetry
        .ingest_batch(
            org_a.id,
            &dev_a.id,
            &shared_batch,
            "DIRECT",
            &[make_event(org_a.id, &dev_a.id, "Security", Some(2002))],
            now,
        )
        .await
        .expect("batch_a_repeat");
    assert!(batch_a_repeat.duplicate_batch);
    assert_eq!(batch_a_repeat.processed_events, 0);

    cleanup_org(&pool, org_a.id).await;
    cleanup_org(&pool, org_b.id).await;
}

#[tokio::test]
#[ignore = "requires dedicated live PostgreSQL sentineltwin_test database"]
async fn live_pg_bounded_concurrent_ingestion() {
    let pool = validated_test_pool();
    run_migrations(&pool).await.expect("migrations failed");

    let orgs = PgOrganizationRepository::new(pool.clone());
    let devices = PgDeviceRepository::new(pool.clone());
    let telemetry = PgTelemetryRepository::new(pool.clone());

    let org = make_org("concurrent");
    orgs.create(&org).await.expect("create org");
    let dev = make_device(org.id, "concurrent");
    devices
        .upsert_pending_registration(&dev)
        .await
        .expect("create dev");

    let task_count = 4i64;
    let mut handles = Vec::with_capacity(task_count as usize);
    for i in 0..task_count {
        let tel = PgTelemetryRepository::new(pool.clone());
        let ev = make_event(org.id, &dev.id, "Security", Some(5000 + i));
        handles.push(tokio::spawn(async move { tel.ingest_single(&ev).await }));
    }

    let outcomes = tokio::time::timeout(Duration::from_secs(10), async move {
        let mut results = Vec::new();
        for h in handles {
            results.push(h.await.expect("task join").expect("ingest_single"));
        }
        results
    })
    .await
    .expect("concurrent ingestion timed out");

    assert_eq!(outcomes.len(), task_count as usize);
    assert!(outcomes
        .into_iter()
        .all(|o| o == SingleIngestOutcome::Ingested));

    // Also verify duplicate concurrent insert of an existing record_id yields DuplicateIgnored
    let dup = make_event(org.id, &dev.id, "Security", Some(5000));
    assert_eq!(
        telemetry.ingest_single(&dup).await.expect("dup check"),
        SingleIngestOutcome::DuplicateIgnored
    );

    cleanup_org(&pool, org.id).await;
}
