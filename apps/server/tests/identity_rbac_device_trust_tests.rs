use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{DateTime, Utc};
use http_body_util::BodyExt;
use sentineltwin_domain::{AuditLogEntry, Device, DeviceTrustStatus, Organization, Role, User};
use sentineltwin_server::app::{build_router, AppState};
use sentineltwin_server::auth::password::hash_password;
use sentineltwin_server::auth::tokens::{sha256_hex, verify_sha256_token};
use sentineltwin_server::bootstrap::{bootstrap_initial_admin, BootstrapAdminInput};
use sentineltwin_server::config::Settings;
use sentineltwin_server::routes::health::{DatabaseStatus, ReadinessChecker};
use sentineltwin_storage::repositories::{
    AuditRepository, DeviceRepository, OrganizationRepository, UserRepository,
};
use sentineltwin_storage::StorageError;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Default)]
struct InMemoryStore {
    orgs: Mutex<Vec<Organization>>,
    users: Mutex<Vec<User>>,
    devices: Mutex<Vec<Device>>,
    audit_logs: Mutex<Vec<AuditLogEntry>>,
}

struct MockReady;
impl ReadinessChecker for MockReady {
    fn check_database(&self) -> Pin<Box<dyn Future<Output = DatabaseStatus> + Send + '_>> {
        Box::pin(async {
            DatabaseStatus {
                connected: true,
                dialect: "postgresql",
                error: None,
            }
        })
    }
}

#[async_trait]
impl OrganizationRepository for InMemoryStore {
    async fn count_all(&self) -> Result<i64, StorageError> {
        Ok(self.orgs.lock().unwrap().len() as i64)
    }

    async fn find_by_enrollment_key_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<Organization>, StorageError> {
        Ok(self
            .orgs
            .lock()
            .unwrap()
            .iter()
            .find(|o| o.enrollment_key_hash == key_hash)
            .cloned())
    }

    async fn create(&self, org: &Organization) -> Result<(), StorageError> {
        self.orgs.lock().unwrap().push(org.clone());
        Ok(())
    }
}

#[async_trait]
impl UserRepository for InMemoryStore {
    async fn find_by_email(&self, email: &str) -> Result<Option<User>, StorageError> {
        let target = email.trim().to_ascii_lowercase();
        Ok(self
            .users
            .lock()
            .unwrap()
            .iter()
            .find(|u| u.email.to_ascii_lowercase() == target)
            .cloned())
    }

    async fn find_by_id_in_org(
        &self,
        user_id: Uuid,
        org_id: Uuid,
    ) -> Result<Option<User>, StorageError> {
        Ok(self
            .users
            .lock()
            .unwrap()
            .iter()
            .find(|u| u.id == user_id && u.org_id == org_id)
            .cloned())
    }

    async fn create(&self, user: &User) -> Result<(), StorageError> {
        let mut guard = self.users.lock().unwrap();
        if guard
            .iter()
            .any(|u| u.email.eq_ignore_ascii_case(&user.email))
        {
            return Err(StorageError::Query("duplicate email".to_string()));
        }
        guard.push(user.clone());
        Ok(())
    }
}

#[async_trait]
impl DeviceRepository for InMemoryStore {
    async fn list_by_org(&self, org_id: Uuid) -> Result<Vec<Device>, StorageError> {
        Ok(self
            .devices
            .lock()
            .unwrap()
            .iter()
            .filter(|d| d.org_id == org_id)
            .cloned()
            .collect())
    }

    async fn find_by_id_for_auth(&self, device_id: &str) -> Result<Option<Device>, StorageError> {
        Ok(self
            .devices
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.id == device_id)
            .cloned())
    }

    async fn find_by_id_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
    ) -> Result<Option<Device>, StorageError> {
        Ok(self
            .devices
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.id == device_id && d.org_id == org_id)
            .cloned())
    }

    async fn upsert_pending_registration(&self, device: &Device) -> Result<(), StorageError> {
        self.devices.lock().unwrap().push(device.clone());
        Ok(())
    }

    async fn touch_last_seen_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), StorageError> {
        if let Some(d) = self
            .devices
            .lock()
            .unwrap()
            .iter_mut()
            .find(|d| d.id == device_id && d.org_id == org_id)
        {
            d.last_seen = Some(now);
            d.updated_at = now;
        }
        Ok(())
    }

    async fn update_trust_status_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
        status: DeviceTrustStatus,
        token_hash: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<Device>, StorageError> {
        let mut guard = self.devices.lock().unwrap();
        if let Some(d) = guard
            .iter_mut()
            .find(|d| d.id == device_id && d.org_id == org_id)
        {
            d.auth_status = status;
            if let Some(h) = token_hash {
                d.sensor_token_hash = Some(h.to_string());
            }
            d.updated_at = now;
            return Ok(Some(d.clone()));
        }
        Ok(None)
    }

    async fn rotate_token_in_org(
        &self,
        device_id: &str,
        org_id: Uuid,
        new_token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Device>, StorageError> {
        let mut guard = self.devices.lock().unwrap();
        if let Some(d) = guard.iter_mut().find(|d| {
            d.id == device_id
                && d.org_id == org_id
                && d.auth_status == DeviceTrustStatus::Authorized
        }) {
            d.sensor_token_hash = Some(new_token_hash.to_string());
            d.token_version += 1;
            d.updated_at = now;
            return Ok(Some(d.clone()));
        }
        Ok(None)
    }
}

#[async_trait]
impl AuditRepository for InMemoryStore {
    async fn record(&self, entry: &AuditLogEntry) -> Result<(), StorageError> {
        self.audit_logs.lock().unwrap().push(entry.clone());
        Ok(())
    }
}

fn test_settings(with_secret: bool) -> Settings {
    let mut vars = HashMap::new();
    if with_secret {
        vars.insert(
            "SENTINEL_AUTH_SECRET".to_string(),
            "test-only-signing-secret-at-least-32-bytes".to_string(),
        );
    }
    Settings::from_map(&vars).unwrap()
}

fn build_test_app(store: Arc<InMemoryStore>, settings: Settings) -> axum::Router {
    let state = Arc::new(AppState::with_repositories(
        settings,
        Arc::new(MockReady),
        store.clone(),
        store.clone(),
        store.clone(),
        store,
    ));
    build_router(state)
}

async fn login_token(app: &axum::Router, email: &str, password: &str) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": email, "password": password }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["expires_in"], 900);
    json["access_token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn bootstrap_is_one_time_and_hashes_credentials() {
    let store = Arc::new(InMemoryStore::default());
    let res = bootstrap_initial_admin(
        store.as_ref(),
        store.as_ref(),
        store.as_ref(),
        BootstrapAdminInput {
            org_name: "Acme Corp".to_string(),
            org_slug: "acme".to_string(),
            email: "admin@acme.test".to_string(),
            password: "StrongPassword!123".to_string(),
        },
    )
    .await
    .expect("initial bootstrap should succeed");

    assert!(res.enrollment_key.starts_with("st-enr-"));
    {
        let orgs = store.orgs.lock().unwrap();
        assert_eq!(orgs.len(), 1);
        assert_ne!(orgs[0].enrollment_key_hash, res.enrollment_key);
        assert!(verify_sha256_token(
            &res.enrollment_key,
            &orgs[0].enrollment_key_hash
        ));
    }

    let err = bootstrap_initial_admin(
        store.as_ref(),
        store.as_ref(),
        store.as_ref(),
        BootstrapAdminInput {
            org_name: "Second".to_string(),
            org_slug: "second".to_string(),
            email: "admin2@second.test".to_string(),
            password: "StrongPassword!123".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert!(err.contains("already exists"));
}

#[tokio::test]
async fn unauthenticated_and_unconfigured_secret_fail_closed() {
    let store = Arc::new(InMemoryStore::default());
    let app_no_secret = build_test_app(store.clone(), test_settings(false));

    let resp = app_no_secret
        .oneshot(
            Request::builder()
                .uri("/api/v1/devices")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let app = build_test_app(store, test_settings(true));
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/devices")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let bad_jwt = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/me")
                .header("authorization", "Bearer not.a.jwt")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_jwt.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rbac_cross_tenant_isolation_and_device_lifecycle() {
    let store = Arc::new(InMemoryStore::default());

    // Bootstrap Org A + Admin A
    let boot = bootstrap_initial_admin(
        store.as_ref(),
        store.as_ref(),
        store.as_ref(),
        BootstrapAdminInput {
            org_name: "Org Alpha".to_string(),
            org_slug: "alpha".to_string(),
            email: "admin@alpha.test".to_string(),
            password: "AlphaAdminPass!123".to_string(),
        },
    )
    .await
    .unwrap();

    // Add Viewer A
    UserRepository::create(
        store.as_ref(),
        &User {
            id: Uuid::new_v4(),
            org_id: boot.org_id,
            email: "viewer@alpha.test".to_string(),
            password_hash: hash_password("AlphaViewerPass!123").unwrap(),
            role: Role::Viewer,
            is_active: true,
            created_at: Utc::now(),
        },
    )
    .await
    .unwrap();

    // Add Org B + Admin B + Device B
    let org_b_id = Uuid::new_v4();
    let enr_b = "st-enr-orgb-secret-key";
    OrganizationRepository::create(
        store.as_ref(),
        &Organization {
            id: org_b_id,
            name: "Org Beta".to_string(),
            slug: "beta".to_string(),
            enrollment_key_hash: sha256_hex(enr_b),
            created_at: Utc::now(),
        },
    )
    .await
    .unwrap();
    UserRepository::create(
        store.as_ref(),
        &User {
            id: Uuid::new_v4(),
            org_id: org_b_id,
            email: "admin@beta.test".to_string(),
            password_hash: hash_password("BetaAdminPass!123").unwrap(),
            role: Role::Administrator,
            is_active: true,
            created_at: Utc::now(),
        },
    )
    .await
    .unwrap();

    let app = build_test_app(store.clone(), test_settings(true));

    // Reject sensor registration without valid enrollment key
    let no_key = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sensor/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "device_id": "DEV-A1", "hostname": "HOST-A1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_key.status(), StatusCode::UNAUTHORIZED);

    // Register DEV-A1 in Org A -> 201 PENDING
    let reg_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sensor/register")
                .header("content-type", "application/json")
                .header("x-enrollment-key", &boot.enrollment_key)
                .body(Body::from(
                    json!({ "device_id": "DEV-A1", "hostname": "HOST-A1", "os": "Windows" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_a.status(), StatusCode::CREATED);
    let reg_a_json: Value =
        serde_json::from_slice(&reg_a.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(reg_a_json["status"], "PENDING");
    let initial_tok = reg_a_json["token"].as_str().unwrap().to_string();

    // Register DEV-B1 in Org B -> 201 PENDING
    let reg_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sensor/register")
                .header("content-type", "application/json")
                .header("x-enrollment-key", enr_b)
                .body(Body::from(
                    json!({ "device_id": "DEV-B1", "hostname": "HOST-B1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_b.status(), StatusCode::CREATED);

    let admin_a_jwt = login_token(&app, "admin@alpha.test", "AlphaAdminPass!123").await;
    let viewer_a_jwt = login_token(&app, "viewer@alpha.test", "AlphaViewerPass!123").await;
    let admin_b_jwt = login_token(&app, "admin@beta.test", "BetaAdminPass!123").await;

    // Viewer A can list Org A devices only (DEV-B1 must not appear)
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/devices")
                .header("authorization", format!("Bearer {viewer_a_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json: Value =
        serde_json::from_slice(&list_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let arr = list_json["devices"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], "DEV-A1");

    // Viewer A cannot authorize DEV-A1 -> 403 Forbidden
    let viewer_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/devices/DEV-A1/authorize")
                .header("authorization", format!("Bearer {viewer_a_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(viewer_auth.status(), StatusCode::FORBIDDEN);

    // Cross-tenant: Admin B cannot authorize DEV-A1 -> 404 Not Found
    let cross_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/devices/DEV-A1/authorize")
                .header("authorization", format!("Bearer {admin_b_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_auth.status(), StatusCode::NOT_FOUND);

    // Admin A authorizes DEV-A1 -> 200 AUTHORIZED
    let auth_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/devices/DEV-A1/authorize")
                .header("authorization", format!("Bearer {admin_a_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_ok.status(), StatusCode::OK);

    // Admin A rotates DEV-A1 token -> token_version increments and old token is invalidated
    let rot_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/devices/DEV-A1/rotate-token")
                .header("authorization", format!("Bearer {admin_a_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rot_json: Value =
        serde_json::from_slice(&rot_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let rotated_tok = rot_json["issued_token"].as_str().unwrap().to_string();
    assert_ne!(rotated_tok, initial_tok);
    assert_eq!(rot_json["device"]["token_version"], 2);

    let stored_hash = DeviceRepository::find_by_id_in_org(store.as_ref(), "DEV-A1", boot.org_id)
        .await
        .unwrap()
        .unwrap()
        .sensor_token_hash
        .unwrap();
    assert!(!verify_sha256_token(&initial_tok, &stored_hash));
    assert!(verify_sha256_token(&rotated_tok, &stored_hash));

    // Admin A revokes DEV-A1 -> 200 REVOKED
    let rev_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/devices/DEV-A1/revoke")
                .header("authorization", format!("Bearer {admin_a_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::OK);

    // Revoked device polling /api/sensor/register -> 403 Forbidden
    let rev_poll = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sensor/register")
                .header("content-type", "application/json")
                .header("x-enrollment-key", &boot.enrollment_key)
                .body(Body::from(json!({ "device_id": "DEV-A1" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_poll.status(), StatusCode::FORBIDDEN);

    // Revoked device cannot rotate token -> 403 Forbidden
    let rev_rot = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/devices/DEV-A1/rotate-token")
                .header("authorization", format!("Bearer {admin_a_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_rot.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cross_tenant_device_registration_returns_conflict() {
    let store = Arc::new(InMemoryStore::default());
    let settings = test_settings(true);

    let boot_a = bootstrap_initial_admin(
        store.as_ref(),
        store.as_ref(),
        store.as_ref(),
        BootstrapAdminInput {
            org_name: "Org Alpha".to_string(),
            org_slug: "alpha-reg".to_string(),
            email: "admin-a@alpha.local".to_string(),
            password: "AlphaPassword!123".to_string(),
        },
    )
    .await
    .unwrap();

    // Create Org Beta directly in the store
    let org_b_id = Uuid::new_v4();
    let org_b_enroll_key = "enroll-beta-key-secret";
    OrganizationRepository::create(
        store.as_ref(),
        &Organization {
            id: org_b_id,
            name: "Org Beta".to_string(),
            slug: "beta-reg".to_string(),
            enrollment_key_hash: sha256_hex(org_b_enroll_key),
            created_at: Utc::now(),
        },
    )
    .await
    .unwrap();

    let app = build_test_app(store, settings);

    let reg_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sensor/register")
                .header("content-type", "application/json")
                .header("x-enrollment-key", &boot_a.enrollment_key)
                .body(Body::from(
                    json!({ "device_id": "SHARED-DEV-1", "hostname": "HOST-1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_a.status(), StatusCode::CREATED);

    let reg_b = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sensor/register")
                .header("content-type", "application/json")
                .header("x-enrollment-key", org_b_enroll_key)
                .body(Body::from(
                    json!({ "device_id": "SHARED-DEV-1", "hostname": "HOST-2" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_b.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn deactivated_user_jwt_rejected_and_sensor_auth_errors_uniform() {
    let store = Arc::new(InMemoryStore::default());
    let settings = test_settings(true);
    let boot = bootstrap_initial_admin(
        store.as_ref(),
        store.as_ref(),
        store.as_ref(),
        BootstrapAdminInput {
            org_name: "Org Sec".to_string(),
            org_slug: "org-sec".to_string(),
            email: "admin@sec.local".to_string(),
            password: "SecPassword!123".to_string(),
        },
    )
    .await
    .unwrap();

    let app = build_test_app(store.clone(), settings);

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": "admin@sec.local", "password": "SecPassword!123" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_json: Value =
        serde_json::from_slice(&login_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let jwt = login_json["access_token"].as_str().unwrap().to_string();

    // Deactivate user in store
    {
        let mut users = store.users.lock().unwrap();
        users.iter_mut().for_each(|u| u.is_active = false);
    }

    let me_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/auth/me")
                .header("authorization", format!("Bearer {jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_resp.status(), StatusCode::UNAUTHORIZED);

    // Seed a revoked device and compare against unknown device
    let now = Utc::now();
    store.devices.lock().unwrap().push(Device {
        id: "DEV-REVOKED".to_string(),
        org_id: boot.org_id,
        hostname: "HOST-REVOKED".to_string(),
        os: "Windows".to_string(),
        source_ip: None,
        auth_status: DeviceTrustStatus::Revoked,
        sensor_token_hash: Some(sha256_hex("valid-but-revoked-tok")),
        token_version: 1,
        last_seen: Some(now),
        created_at: now,
        updated_at: now,
    });

    let unknown_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/events")
                .header("content-type", "application/json")
                .header("x-device-id", "DEV-DOES-NOT-EXIST")
                .header("x-sensor-token", "any-token")
                .body(Body::from(json!({ "event_id": 4688 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_resp.status(), StatusCode::UNAUTHORIZED);
    let unknown_body = unknown_resp.into_body().collect().await.unwrap().to_bytes();

    let revoked_bad_tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/events")
                .header("content-type", "application/json")
                .header("x-device-id", "DEV-REVOKED")
                .header("x-sensor-token", "wrong-token")
                .body(Body::from(json!({ "event_id": 4688 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked_bad_tok_resp.status(), StatusCode::UNAUTHORIZED);
    let revoked_bad_body = revoked_bad_tok_resp.into_body().collect().await.unwrap().to_bytes();
    let unknown_json: Value = serde_json::from_slice(&unknown_body).unwrap();
    let revoked_bad_json: Value = serde_json::from_slice(&revoked_bad_body).unwrap();
    assert_eq!(unknown_json["error"]["code"], revoked_bad_json["error"]["code"]);
    assert_eq!(unknown_json["error"]["message"], revoked_bad_json["error"]["message"]);
    assert_eq!(unknown_json["error"]["details"], revoked_bad_json["error"]["details"]);

    let revoked_valid_tok_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/events")
                .header("content-type", "application/json")
                .header("x-device-id", "DEV-REVOKED")
                .header("x-sensor-token", "valid-but-revoked-tok")
                .body(Body::from(json!({ "event_id": 4688 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked_valid_tok_resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn revoked_device_reauthorization_rotates_token() {
    let store = Arc::new(InMemoryStore::default());
    let settings = test_settings(true);
    let boot = bootstrap_initial_admin(
        store.as_ref(),
        store.as_ref(),
        store.as_ref(),
        BootstrapAdminInput {
            org_name: "Org Rot".to_string(),
            org_slug: "org-rot".to_string(),
            email: "admin@rot.local".to_string(),
            password: "RotPassword!123".to_string(),
        },
    )
    .await
    .unwrap();
    let app = build_test_app(store.clone(), settings);

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": "admin@rot.local", "password": "RotPassword!123" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let login_json: Value =
        serde_json::from_slice(&login_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let jwt = login_json["access_token"].as_str().unwrap().to_string();

    // Register DEV-REAUTH
    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sensor/register")
                .header("content-type", "application/json")
                .header("x-enrollment-key", &boot.enrollment_key)
                .body(Body::from(
                    json!({ "device_id": "DEV-REAUTH", "hostname": "HOST-REAUTH" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_json: Value =
        serde_json::from_slice(&reg.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let initial_tok = reg_json["token"].as_str().unwrap().to_string();

    // Revoke DEV-REAUTH
    let rev = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/devices/DEV-REAUTH/revoke")
                .header("authorization", format!("Bearer {jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev.status(), StatusCode::OK);

    // Re-authorize DEV-REAUTH -> must issue a new token and invalidate the old one
    let reauth = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/devices/DEV-REAUTH/authorize")
                .header("authorization", format!("Bearer {jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reauth.status(), StatusCode::OK);
    let reauth_json: Value =
        serde_json::from_slice(&reauth.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let new_tok = reauth_json["issued_token"]
        .as_str()
        .expect("re-authorizing revoked device must issue a fresh token");
    assert_ne!(new_tok, initial_tok);

    let stored_hash = DeviceRepository::find_by_id_in_org(store.as_ref(), "DEV-REAUTH", boot.org_id)
        .await
        .unwrap()
        .unwrap()
        .sensor_token_hash
        .unwrap();
    assert!(!verify_sha256_token(&initial_tok, &stored_hash));
    assert!(verify_sha256_token(new_tok, &stored_hash));
}
