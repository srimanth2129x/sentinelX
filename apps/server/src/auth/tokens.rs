use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Generate a cryptographically random token with a domain prefix (e.g. `st-tok-` or `st-enr-`).
pub fn generate_prefixed_token(prefix: &str) -> String {
    let mut bytes = [0u8; 24];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", hex::encode(bytes))
}

/// Compute lowercase hex SHA-256 digest of a credential.
pub fn sha256_hex(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time verification of a raw token against a stored SHA-256 hex digest.
pub fn verify_sha256_token(raw: &str, expected_hash_hex: &str) -> bool {
    let actual = sha256_hex(raw);
    let a = actual.as_bytes();
    let b = expected_hash_hex.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
