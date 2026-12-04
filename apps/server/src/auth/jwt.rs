use chrono::Utc;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use sentineltwin_domain::{AuthContext, Role};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// 15-minute access token lifetime per Milestone 3 decision.
pub const ACCESS_TOKEN_TTL_SECS: i64 = 15 * 60;

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    org_id: String,
    role: String,
    iat: i64,
    exp: i64,
}

/// Sign a short-lived (15-minute) HS256 JWT using `SENTINEL_AUTH_SECRET`.
pub fn sign_access_token(ctx: &AuthContext, secret: &str) -> Result<String, &'static str> {
    if secret.trim().is_empty() {
        return Err("SENTINEL_AUTH_SECRET is not configured");
    }
    let now = Utc::now().timestamp();
    let claims = Claims {
        sub: ctx.user_id.to_string(),
        org_id: ctx.org_id.to_string(),
        role: ctx.role.as_str().to_string(),
        iat: now,
        exp: now + ACCESS_TOKEN_TTL_SECS,
    };

    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|_| "failed to sign JWT")
}

/// Verify an HS256 JWT and extract the authenticated `AuthContext`.
pub fn verify_access_token(token: &str, secret: &str) -> Result<AuthContext, &'static str> {
    if secret.trim().is_empty() {
        return Err("SENTINEL_AUTH_SECRET is not configured");
    }
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    validation.leeway = 0;

    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map_err(|_| "invalid or expired token")?;

    let user_id = Uuid::parse_str(&data.claims.sub).map_err(|_| "invalid subject claim")?;
    let org_id = Uuid::parse_str(&data.claims.org_id).map_err(|_| "invalid org_id claim")?;
    let role = Role::parse(&data.claims.role).ok_or("invalid role claim")?;

    Ok(AuthContext {
        user_id,
        org_id,
        role,
    })
}
