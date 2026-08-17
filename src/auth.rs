//! Authentication: zero-knowledge registration/login.
//!
//! The client derives two things from the master password:
//!   1. `auth_verifier` = PBKDF2(password, auth_salt), sent to the server.
//!      This is a strong one-way verifier; the password and the client-side
//!      `master_key` (used to decrypt the user's RSA private key) never leave
//!      the browser.
//!   2. `master_key` (a different salt) used client-side to wrap the RSA
//!      private key before it is stored on the server.
//!
//! The server stores only `auth_salt` + `auth_verifier` and the RSA keypair
//! material (public key plain, private key encrypted). It can never derive the
//! user's master key or read their vault.
#![allow(dead_code)]

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use uuid::Uuid;

/// Iterations for the auth verifier. Must match the web client's WebCrypto
/// PBKDF2 exactly (see `web/src/crypto.ts`): same algorithm (PBKDF2-HMAC-
/// SHA-256), same salt bytes (base64-decoded), same iteration count.
pub const VERIFIER_ITERATIONS: u32 = 600_000;

pub fn new_salt() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

/// Derive the auth verifier (PBKDF2-HMAC-SHA-256, 256-bit output).
///
/// `salt` is the base64 string the client generated; it is base64-decoded to
/// the same raw bytes the browser used, so both sides derive the identical
/// value.
pub fn derive_verifier(password: &str, salt: &str, iterations: u32) -> String {
    use pbkdf2::pbkdf2_hmac;
    use sha2::Sha256;
    let salt_bytes = B64
        .decode(salt)
        .unwrap_or_else(|_| salt.as_bytes().to_vec());
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt_bytes, iterations, &mut out);
    B64.encode(out)
}

pub fn verify(password: &str, salt: &str, expected: &str, iterations: u32) -> bool {
    let derived = derive_verifier(password, salt, iterations);
    constant_time_eq(derived.as_bytes(), expected.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn new_id() -> String {
    Uuid::new_v4().to_string()
}

/// A session token (random, opaque, stored server-side). Hex-encoded so it's
/// safe in URLs (path segments, query params) without escaping.
pub fn new_session_token() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

pub fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The JWT signing key, loaded from config. HS256 is fine for a self-hosted
/// service where the secret is server-held.
pub fn make_jwt(secret: &[u8], sub: &str, orgs: &[String], exp_secs: i64) -> Result<String> {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    #[derive(serde::Serialize)]
    struct Claims {
        sub: String,
        orgs: Vec<String>,
        exp: usize,
        iat: usize,
    }
    let now = chrono::Utc::now().timestamp() as usize;
    let claims = Claims {
        sub: sub.to_string(),
        orgs: orgs.to_vec(),
        exp: now + exp_secs as usize,
        iat: now,
    };
    let header = Header::new(Algorithm::HS256);
    Ok(encode(&header, &claims, &EncodingKey::from_secret(secret))?)
}

pub fn b64encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}
pub fn b64decode(s: &str) -> Result<Vec<u8>> {
    Ok(B64.decode(s)?)
}

pub fn parse_uuid(s: &str) -> Result<Uuid> {
    Ok(Uuid::parse_str(s)?)
}
