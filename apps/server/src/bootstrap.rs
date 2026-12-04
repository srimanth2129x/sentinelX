use chrono::Utc;
use sentineltwin_domain::{AuditLogEntry, Organization, Role, User};
use sentineltwin_storage::repositories::{
    AuditRepository, OrganizationRepository, UserRepository,
};
use uuid::Uuid;

use crate::auth::password::hash_password;
use crate::auth::tokens::{generate_prefixed_token, sha256_hex};

#[derive(Debug, Clone)]
pub struct BootstrapAdminInput {
    pub org_name: String,
    pub org_slug: String,
    pub email: String,
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct BootstrapAdminResult {
    pub org_id: Uuid,
    pub admin_user_id: Uuid,
    pub enrollment_key: String,
}

/// Explicit, one-time CLI bootstrap to create the first organization and Administrator.
/// Fails closed if any organization already exists.
pub async fn bootstrap_initial_admin(
    orgs: &dyn OrganizationRepository,
    users: &dyn UserRepository,
    audit: &dyn AuditRepository,
    input: BootstrapAdminInput,
) -> Result<BootstrapAdminResult, String> {
    let existing = orgs.count_all().await.map_err(|e| e.to_string())?;
    if existing > 0 {
        return Err("bootstrap refused: an organization already exists".to_string());
    }

    let org_name = input.org_name.trim().to_string();
    let org_slug = input.org_slug.trim().to_ascii_lowercase();
    let email = input.email.trim().to_ascii_lowercase();
    if org_name.is_empty() || org_slug.is_empty() || !email.contains('@') {
        return Err("invalid bootstrap arguments: org_name, org_slug, and valid email are required".to_string());
    }

    let password_hash = hash_password(&input.password).map_err(|e| e.to_string())?;
    let enrollment_key = generate_prefixed_token("st-enr-");
    let enrollment_key_hash = sha256_hex(&enrollment_key);
    let now = Utc::now();

    let org = Organization {
        id: Uuid::new_v4(),
        name: org_name,
        slug: org_slug,
        enrollment_key_hash,
        created_at: now,
    };
    orgs.create(&org).await.map_err(|e| e.to_string())?;

    let admin = User {
        id: Uuid::new_v4(),
        org_id: org.id,
        email,
        password_hash,
        role: Role::Administrator,
        is_active: true,
        created_at: now,
    };
    users.create(&admin).await.map_err(|e| e.to_string())?;

    let entry = AuditLogEntry {
        id: Uuid::new_v4(),
        org_id: org.id,
        actor_user_id: Some(admin.id),
        action: "bootstrap.admin_created".to_string(),
        target_type: "organization".to_string(),
        target_id: org.id.to_string(),
        metadata: serde_json::json!({ "role": "Administrator" }),
        created_at: now,
    };
    audit.record(&entry).await.map_err(|e| e.to_string())?;

    Ok(BootstrapAdminResult {
        org_id: org.id,
        admin_user_id: admin.id,
        enrollment_key,
    })
}
