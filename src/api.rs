//! HTTP API: authentication, orgs, members, vault items, audit.
//!
//! Zero-knowledge contract with the client:
//! - The client sends `auth_verifier` (a strong hash), never the password.
//! - Vault item payloads are ciphertext; the server stores opaque blobs.
//! - Org keys are wrapped per-member with RSA-OAEP; the server stores only
//!   the wrapped copies.

use crate::audit::{self, AuditConfig};
use crate::auth;
use crate::db::Db;
use crate::oidc::IdpState;
use crate::rbac::Role;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

use crate::middleware::{self, RateLimiter};

/// Build the full API router from the two state halves. Reused by tests.
pub fn router(api: AppState, idp: IdpState) -> Router {
    #[derive(Clone)]
    struct ServerState {
        api: AppState,
        idp: IdpState,
    }
    impl axum::extract::FromRef<ServerState> for AppState {
        fn from_ref(s: &ServerState) -> Self {
            s.api.clone()
        }
    }
    impl axum::extract::FromRef<ServerState> for IdpState {
        fn from_ref(s: &ServerState) -> Self {
            s.idp.clone()
        }
    }
    let state = ServerState {
        api: api.clone(),
        idp,
    };
    Router::new()
        .route(
            "/api/register",
            post(register).layer(axum::middleware::from_fn_with_state(
                api.clone(),
                middleware::rate_limit_auth,
            )),
        )
        .route(
            "/api/login",
            post(login).layer(axum::middleware::from_fn_with_state(
                api.clone(),
                middleware::rate_limit_auth,
            )),
        )
        .route("/api/logout", post(logout))
        .route("/api/me", get(get_me).delete(delete_account))
        .route("/api/me/keys", post(set_keys))
        .route("/api/orgs", get(list_orgs).post(create_org))
        .route(
            "/api/orgs/:org_id/members",
            get(list_members).post(add_member),
        )
        .route("/api/orgs/:org_id/members/:user_id", delete(remove_member))
        .route(
            "/api/orgs/:org_id/members/:user_id/grant",
            post(grant_access),
        )
        .route("/api/orgs/:org_id/invites", post(create_invite))
        .route("/api/invites/:token", get(get_invite))
        .route("/api/invites/:token/accept", post(accept_invite))
        .route("/api/users/lookup", get(lookup_pubkey))
        .route("/api/orgs/:org_id/items", get(list_items).post(create_item))
        .route(
            "/api/orgs/:org_id/items/:item_id",
            put(update_item).delete(delete_item),
        )
        .route(
            "/api/orgs/:org_id/items/:item_id/restore",
            post(restore_item),
        )
        .route(
            "/api/orgs/:org_id/settings",
            get(get_org_settings).put(put_org_settings),
        )
        .route("/api/audit", get(get_audit))
        .route("/api/audit/export", get(export_audit))
        // sessions & account
        .route(
            "/api/sessions",
            get(list_sessions).delete(revoke_all_sessions),
        )
        .route("/api/sessions/:token", delete(revoke_session))
        .route("/api/me/password", post(change_password))
        .route("/api/me/export", get(export_account))
        // SSO
        .route("/oauth/authorize", get(crate::oidc::authorize))
        .route("/oauth/callback", get(crate::oidc::callback))
        // SCIM
        .route(
            "/scim/v2/Users",
            get(crate::scim::scim_list_users).post(crate::scim::scim_create_user),
        )
        .route(
            "/scim/v2/Users/:id",
            get(crate::scim::scim_get_user).delete(crate::scim::scim_delete_user),
        )
        .route(
            "/scim/v2/ServiceProviderConfig",
            get(crate::scim::scim_service_config),
        )
        .layer(axum::middleware::from_fn(middleware::security_headers))
        .with_state(state)
}

/// API error carrying an HTTP status and a JSON body.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for ApiError {}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

/// Shorthand for internal errors.
pub fn internal<E: std::fmt::Display>(e: E) -> ApiError {
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub jwt_secret: Arc<Vec<u8>>,
    pub audit_cfg: Arc<std::sync::RwLock<AuditConfig>>,
    pub session_ttl_secs: i64,
    pub rate_limiter: RateLimiter,
    /// Whether self-service `/api/register` is allowed. Enterprise default is
    /// OFF, users are provisioned via invites, SSO, or SCIM.
    pub registration_open: bool,
}

impl AppState {
    pub async fn audit(&self, actor: &str, action: &str, resource: &str, detail: &str, ip: &str) {
        let cfg = self.audit_cfg.read().unwrap().clone();
        let _ = audit::record(&self.db, actor, action, resource, detail, ip, &cfg).await;
    }
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RegisterReq {
    pub email: String,
    /// Present for protocol clarity; the client MUST send auth_verifier
    /// instead. The server never stores or verifies the raw password.
    #[allow(dead_code)]
    pub password: String,
    pub display_name: Option<String>,
    /// client-chosen salt (hex)
    pub auth_salt: String,
    pub auth_verifier: String,
    pub pubkey: String,      // RSA-4096 SPKI, base64
    pub enc_privkey: String, // AES-256-GCM encrypted private key (base64)
    pub enc_privkey_nonce: String,
}

#[derive(Serialize)]
pub struct RegisterResp {
    pub id: String,
    pub email: String,
    pub session: String,
    pub jwt: String,
}

pub async fn register(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<RegisterReq>,
) -> impl IntoResponse {
    // Enterprise default: no self-service signup. Exception: an empty
    // database bootstraps its first admin automatically.
    if !st.registration_open {
        let user_count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users")
            .fetch_one(&st.db)
            .await
            .map_err(internal)?;
        if user_count > 0 {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "self-registration is disabled, an admin must invite you (or use SSO)",
            ));
        }
        // First user bootstraps the instance (becomes the owner of any org
        // they create). This only works while the user table is empty.
    }
    let email = req.email.trim().to_lowercase();
    if !email.contains('@') {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid email"));
    }
    if req.auth_verifier.len() < 16 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "auth_verifier too short",
        ));
    }
    if req.pubkey.is_empty() || req.enc_privkey.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "key material required",
        ));
    }

    let id = auth::new_id();
    let now = auth::now_secs();
    let exists = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE email = ?1")
        .bind(&email)
        .fetch_one(&st.db)
        .await
        .unwrap_or(0);
    if exists > 0 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "email already registered",
        ));
    }

    let res = sqlx::query(
        "INSERT INTO users (id, email, display_name, auth_salt, auth_verifier, pubkey, enc_privkey, enc_privkey_nonce, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
    )
    .bind(&id)
    .bind(&email)
    .bind(req.display_name.unwrap_or_default())
    .bind(&req.auth_salt)
    .bind(&req.auth_verifier)
    .bind(&req.pubkey)
    .bind(&req.enc_privkey)
    .bind(&req.enc_privkey_nonce)
    .bind(now)
    .execute(&st.db)
    .await;
    if res.is_err() {
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "registration failed",
        ));
    }

    let ip = client_ip_str(&headers);
    let session = create_session(&st, &id, &ua_str(&headers), &ip).await?;
    st.audit(&id, "register", "user", &email, &format!("ip={ip}"))
        .await;
    Ok(Json(RegisterResp {
        id,
        email,
        session: session.0,
        jwt: session.1,
    }))
}

#[derive(Deserialize)]
pub struct LoginReq {
    pub email: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct LoginResp {
    pub id: String,
    pub email: String,
    pub session: String,
    pub jwt: String,
    pub pubkey: String,
    pub enc_privkey: String,
    pub enc_privkey_nonce: String,
    pub auth_salt: String,
    pub orgs: Vec<Value>,
    /// Wrapped org keys for the user's orgs: [{ org_id, wrapped }]. The
    /// client unwraps these with its private key in memory; nothing
    /// decryptable is ever persisted by the client.
    pub org_keys: Vec<Value>,
}

pub async fn login(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LoginReq>,
) -> Result<Json<LoginResp>, ApiError> {
    let email = req.email.trim().to_lowercase();
    let row = sqlx::query_as::<_, (String, String, String, String, String, String, String, i64)>(
        "SELECT id, auth_salt, auth_verifier, pubkey, enc_privkey, enc_privkey_nonce, display_name, created_at FROM users WHERE email = ?1",
    )
    .bind(&email)
    .fetch_optional(&st.db)
    .await
    .map_err(internal)?;

    let Some((id, auth_salt, verifier, pubkey, enc_privkey, enc_privkey_nonce, _name, _created)) =
        row
    else {
        // Constant-ish failure path (no user).
        let _ = auth::derive_verifier(&req.password, &auth::new_salt(), auth::VERIFIER_ITERATIONS);
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ));
    };

    if !auth::verify(
        &req.password,
        &auth_salt,
        &verifier,
        auth::VERIFIER_ITERATIONS,
    ) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ));
    }

    let ip = client_ip_str(&headers);
    let (session, jwt) = create_session(&st, &id, &ua_str(&headers), &ip).await?;
    st.audit(&id, "login", "user", &email, &format!("ip={ip}"))
        .await;

    let orgs = user_orgs(&st, &id).await?;
    let org_keys = user_org_keys(&st, &id).await?;
    Ok(Json(LoginResp {
        id,
        email,
        session,
        jwt,
        pubkey,
        enc_privkey,
        enc_privkey_nonce,
        auth_salt,
        orgs,
        org_keys,
    }))
}

/// Return the wrapped org keys for a user (org_id → wrapped base64).
pub async fn user_org_keys(st: &AppState, user_id: &str) -> Result<Vec<Value>, ApiError> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT org_id, wrapped FROM org_keys WHERE user_id = ?1",
    )
    .bind(user_id)
    .fetch_all(&st.db)
    .await
    .map_err(internal)?;
    Ok(rows
        .into_iter()
        .map(|(org_id, wrapped)| json!({ "org_id": org_id, "wrapped": wrapped }))
        .collect())
}

pub async fn logout(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    if let Some(uid) = bearer_user(&st, &headers).await {
        st.audit(&uid, "logout", "user", "", "").await;
    }
    StatusCode::NO_CONTENT
}

pub async fn create_session_helper(
    st: &AppState,
    user_id: &str,
) -> Result<(String, String), ApiError> {
    create_session(st, user_id, "", "").await
}

async fn create_session(
    st: &AppState,
    user_id: &str,
    ua: &str,
    ip: &str,
) -> Result<(String, String), ApiError> {
    let token = auth::new_session_token();
    let now = auth::now_secs();
    sqlx::query("INSERT INTO sessions (token, user_id, created_at, expires_at, user_agent, ip, last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7)")
        .bind(&token)
        .bind(user_id)
        .bind(now)
        .bind(now + st.session_ttl_secs)
        .bind(ua)
        .bind(ip)
        .bind(now)
        .execute(&st.db)
        .await
        .map_err(internal)?;
    let orgs: Vec<String> = user_orgs(st, user_id)
        .await?
        .iter()
        .map(|o| o["id"].as_str().unwrap_or("").to_string())
        .collect();
    let jwt =
        auth::make_jwt(&st.jwt_secret, user_id, &orgs, st.session_ttl_secs).map_err(internal)?;
    Ok((token, jwt))
}

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

pub fn bearer_token(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|s| s.to_string())
}

/// Best-effort client IP (X-Forwarded-For first, set by reverse proxies).
fn client_ip_str(headers: &axum::http::HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for") {
        if let Ok(s) = xff.to_str() {
            if let Some(first) = s.split(',').next() {
                return first.trim().to_string();
            }
        }
    }
    "unknown".into()
}

fn ua_str(headers: &axum::http::HeaderMap) -> String {
    headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// Resolve the user id from a Bearer session token.
pub async fn bearer_user(st: &AppState, headers: &axum::http::HeaderMap) -> Option<String> {
    let token = bearer_token(headers)?;
    let now = auth::now_secs();
    let row = sqlx::query_scalar::<_, String>(
        "SELECT user_id FROM sessions WHERE token = ?1 AND expires_at > ?2",
    )
    .bind(&token)
    .bind(now)
    .fetch_optional(&st.db)
    .await
    .ok()??;
    // Track activity (fire-and-forget).
    let _ = sqlx::query("UPDATE sessions SET last_seen = ?1 WHERE token = ?2")
        .bind(now)
        .bind(&token)
        .execute(&st.db)
        .await;
    Some(row)
}

/// Resolve user + role for an org, or None.
pub async fn user_role(st: &AppState, user_id: &str, org_id: &str) -> Option<Role> {
    let row = sqlx::query_scalar::<_, String>(
        "SELECT role FROM org_members WHERE org_id = ?1 AND user_id = ?2",
    )
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(&st.db)
    .await
    .ok()??;
    Role::parse(&row)
}

pub async fn user_orgs(st: &AppState, user_id: &str) -> Result<Vec<Value>, ApiError> {
    let rows = sqlx::query_as::<_, (String, String, String)>(
        "SELECT o.id, o.name, m.role FROM orgs o JOIN org_members m ON m.org_id = o.id WHERE m.user_id = ?1",
    )
    .bind(user_id)
    .fetch_all(&st.db)
    .await
    .map_err(internal)?;
    Ok(rows
        .into_iter()
        .map(|(id, name, role)| json!({"id": id, "name": name, "role": role}))
        .collect())
}

// ---------------------------------------------------------------------------
// Orgs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateOrgReq {
    pub name: String,
    /// Base64 RSA-OAEP(AES-256 org key, owner public key).
    pub wrapped_org_key: String,
}

#[derive(Serialize)]
pub struct CreateOrgResp {
    pub id: String,
    pub name: String,
}

pub async fn create_org(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<CreateOrgReq>,
) -> impl IntoResponse {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    if req.wrapped_org_key.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "wrapped_org_key required",
        ));
    }
    let org_id = auth::new_id();
    let now = auth::now_secs();
    let mut tx = st.db.begin().await.map_err(internal)?;
    sqlx::query("INSERT INTO orgs (id, name, created_at) VALUES (?1,?2,?3)")
        .bind(&org_id)
        .bind(&req.name)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query(
        "INSERT INTO org_members (org_id, user_id, role, created_at) VALUES (?1,?2,'owner',?3)",
    )
    .bind(&org_id)
    .bind(&uid)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(internal)?;
    sqlx::query("INSERT INTO org_keys (org_id, user_id, wrapped, created_at) VALUES (?1,?2,?3,?4)")
        .bind(&org_id)
        .bind(&uid)
        .bind(&req.wrapped_org_key)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    st.audit(&uid, "org.create", "org", &org_id, &req.name)
        .await;
    Ok(Json(CreateOrgResp {
        id: org_id,
        name: req.name,
    }))
}

pub async fn list_orgs(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    Ok::<_, ApiError>(Json(user_orgs(&st, &uid).await?))
}

// ---------------------------------------------------------------------------
// Members
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct AddMemberReq {
    pub email: String,
    pub role: String,
    /// Base64 RSA-OAEP(org key, member public key), computed client-side.
    pub wrapped_org_key: String,
}

pub async fn add_member(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(org_id): Path<String>,
    Json(req): Json<AddMemberReq>,
) -> impl IntoResponse {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let role =
        Role::parse(&req.role).ok_or(ApiError::new(StatusCode::BAD_REQUEST, "invalid role"))?;
    let my_role = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    if !my_role.can_manage_members() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "insufficient role"));
    }
    let target =
        sqlx::query_as::<_, (String, String)>("SELECT id, pubkey FROM users WHERE email = ?1")
            .bind(req.email.trim().to_lowercase())
            .fetch_optional(&st.db)
            .await
            .map_err(internal)?;
    let Some((target_id, target_pub)) = target else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no user with that email",
        ));
    };
    if req.wrapped_org_key.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "wrapped_org_key required",
        ));
    }
    sqlx::query("INSERT OR IGNORE INTO org_members (org_id, user_id, role, created_at) VALUES (?1,?2,?3,?4)")
        .bind(&org_id).bind(&target_id).bind(role.to_string()).bind(auth::now_secs())
        .execute(&st.db).await.map_err(internal)?;
    sqlx::query("INSERT OR REPLACE INTO org_keys (org_id, user_id, wrapped, created_at) VALUES (?1,?2,?3,?4)")
        .bind(&org_id).bind(&target_id).bind(&req.wrapped_org_key).bind(auth::now_secs())
        .execute(&st.db).await.map_err(internal)?;
    st.audit(
        &uid,
        "org.add_member",
        "org",
        &org_id,
        &format!("{} -> {}", target_id, role),
    )
    .await;
    let _ = target_pub;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_member(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path((org_id, user_id)): Path<(String, String)>,
) -> impl IntoResponse {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let my_role = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    if !my_role.can_manage_members() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "insufficient role"));
    }
    if uid == user_id {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "cannot remove yourself",
        ));
    }
    let mut tx = st.db.begin().await.map_err(internal)?;
    sqlx::query("DELETE FROM org_members WHERE org_id=?1 AND user_id=?2")
        .bind(&org_id)
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("DELETE FROM org_keys WHERE org_id=?1 AND user_id=?2")
        .bind(&org_id)
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    st.audit(&uid, "org.remove_member", "org", &org_id, &user_id)
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct MemberDto {
    pub user_id: String,
    pub email: String,
    pub role: String,
    /// Whether the org key is wrapped for this member (has access).
    pub has_access: bool,
}

pub async fn list_members(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(org_id): Path<String>,
) -> impl IntoResponse {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let _ = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    let rows = sqlx::query_as::<_, (String, String, String, i64)>(
        "SELECT u.id, u.email, m.role, CASE WHEN k.user_id IS NULL THEN 0 ELSE 1 END FROM org_members m JOIN users u ON u.id = m.user_id LEFT JOIN org_keys k ON k.org_id = m.org_id AND k.user_id = m.user_id WHERE m.org_id = ?1 ORDER BY m.created_at",
    )
    .bind(&org_id)
    .fetch_all(&st.db)
    .await
    .map_err(internal)?;
    let out: Vec<MemberDto> = rows
        .into_iter()
        .map(|(user_id, email, role, has_access)| MemberDto {
            user_id,
            email,
            role,
            has_access: has_access != 0,
        })
        .collect();
    Ok::<_, ApiError>(Json(out))
}

// ---------------------------------------------------------------------------
// Key setup for provisioned users (SSO / SCIM)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct SetKeysReq {
    pub auth_salt: String,
    pub auth_verifier: String,
    pub pubkey: String,
    pub enc_privkey: String,
    pub enc_privkey_nonce: String,
}

/// POST /api/me/keys, provisioned users (SSO/SCIM) with no keys set their
/// master password + keypair here. Zero-knowledge, same as register.
pub async fn set_keys(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<SetKeysReq>,
) -> impl IntoResponse {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    if req.auth_verifier.len() < 16 || req.pubkey.is_empty() || req.enc_privkey.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "key material required",
        ));
    }
    sqlx::query("UPDATE users SET auth_salt=?1, auth_verifier=?2, pubkey=?3, enc_privkey=?4, enc_privkey_nonce=?5, needs_setup=0 WHERE id=?6")
        .bind(&req.auth_salt).bind(&req.auth_verifier).bind(&req.pubkey)
        .bind(&req.enc_privkey).bind(&req.enc_privkey_nonce).bind(&uid)
        .execute(&st.db).await.map_err(internal)?;
    st.audit(&uid, "user.keys_setup", "user", &uid, "").await;
    // Return the full user record so the client can continue.
    let (id, email, auth_salt, pubkey, enc_privkey, enc_privkey_nonce) =
        sqlx::query_as::<_, (String, String, String, String, String, String)>(
            "SELECT id, email, auth_salt, pubkey, enc_privkey, enc_privkey_nonce FROM users WHERE id=?1",
        )
        .bind(&uid)
        .fetch_one(&st.db)
        .await
        .map_err(internal)?;
    let orgs = user_orgs(&st, &uid).await?;
    let org_keys = user_org_keys(&st, &uid).await?;
    // Echo the caller's existing session token back.
    let session = bearer_token(&headers).unwrap_or_default();
    Ok(Json(LoginResp {
        id,
        email,
        session,
        jwt: String::new(),
        pubkey,
        enc_privkey,
        enc_privkey_nonce,
        auth_salt,
        orgs,
        org_keys,
    }))
}

/// GET /api/me, return the full user record for the current session
/// (used to resume after SSO redirect).
pub async fn get_me(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<LoginResp>, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let (id, email, auth_salt, pubkey, enc_privkey, enc_privkey_nonce) =
        sqlx::query_as::<_, (String, String, String, String, String, String)>(
            "SELECT id, email, auth_salt, pubkey, enc_privkey, enc_privkey_nonce FROM users WHERE id=?1",
        )
        .bind(&uid)
        .fetch_one(&st.db)
        .await
        .map_err(internal)?;
    let session = bearer_token(&headers).unwrap_or_default();
    let orgs = user_orgs(&st, &uid).await?;
    let org_keys = user_org_keys(&st, &uid).await?;
    Ok(Json(LoginResp {
        id,
        email,
        session,
        jwt: String::new(),
        pubkey,
        enc_privkey,
        enc_privkey_nonce,
        auth_salt,
        orgs,
        org_keys,
    }))
}

// ---------------------------------------------------------------------------
// Sessions (device management)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct SessionDto {
    pub token: String,
    pub user_agent: String,
    pub ip: String,
    pub created_at: i64,
    pub last_seen: i64,
    pub expires_at: i64,
    pub current: bool,
}

/// GET /api/sessions, list the user's active sessions (devices).
pub async fn list_sessions(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<SessionDto>>, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let current = bearer_token(&headers).unwrap_or_default();
    let rows = sqlx::query_as::<_, (String, String, String, i64, i64, i64)>(
        "SELECT token, user_agent, ip, created_at, last_seen, expires_at FROM sessions WHERE user_id = ?1 AND expires_at > ?2 ORDER BY created_at DESC",
    )
    .bind(&uid)
    .bind(auth::now_secs())
    .fetch_all(&st.db)
    .await
    .map_err(internal)?;
    Ok(Json(
        rows.into_iter()
            .map(|(tok, ua, ip, ca, ls, ex)| {
                let is_current = tok == current;
                SessionDto {
                    token: tok,
                    user_agent: ua,
                    ip,
                    created_at: ca,
                    last_seen: ls,
                    expires_at: ex,
                    current: is_current,
                }
            })
            .collect(),
    ))
}

/// DELETE /api/sessions/:token, revoke a session (log out a device).
pub async fn revoke_session(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(token): Path<String>,
) -> Result<StatusCode, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let current = bearer_token(&headers).unwrap_or_default();
    let n = sqlx::query("DELETE FROM sessions WHERE token = ?1 AND user_id = ?2")
        .bind(&token)
        .bind(&uid)
        .execute(&st.db)
        .await
        .map_err(internal)?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "session not found"));
    }
    if token == current {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "use logout to revoke your current session",
        ));
    }
    st.audit(&uid, "session.revoke", "session", &token, "")
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /api/sessions, revoke all sessions except the current one.
pub async fn revoke_all_sessions(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<StatusCode, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let current = bearer_token(&headers).unwrap_or_default();
    sqlx::query("DELETE FROM sessions WHERE user_id = ?1 AND token != ?2")
        .bind(&uid)
        .bind(&current)
        .execute(&st.db)
        .await
        .map_err(internal)?;
    st.audit(&uid, "session.revoke_all", "user", &uid, "").await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Org settings / password policy
// ---------------------------------------------------------------------------

/// GET /api/orgs/:org_id/settings
pub async fn get_org_settings(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(org_id): Path<String>,
) -> Result<Json<crate::settings::OrgSettings>, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let _ = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    let raw = sqlx::query_scalar::<_, String>("SELECT settings FROM orgs WHERE id = ?1")
        .bind(&org_id)
        .fetch_one(&st.db)
        .await
        .map_err(internal)?;
    let settings: crate::settings::OrgSettings = serde_json::from_str(&raw).unwrap_or_default();
    Ok(Json(settings))
}

/// PUT /api/orgs/:org_id/settings, owner/admin only.
pub async fn put_org_settings(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(org_id): Path<String>,
    Json(settings): Json<crate::settings::OrgSettings>,
) -> Result<StatusCode, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let role = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    if !role.can_manage_members() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "insufficient role"));
    }
    let raw = serde_json::to_string(&settings).map_err(internal)?;
    sqlx::query("UPDATE orgs SET settings = ?1 WHERE id = ?2")
        .bind(&raw)
        .bind(&org_id)
        .execute(&st.db)
        .await
        .map_err(internal)?;
    st.audit(&uid, "org.settings", "org", &org_id, "policy updated")
        .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Trash / soft delete / search
// ---------------------------------------------------------------------------

/// DELETE /api/orgs/:org_id/items/:item_id?trash=1, soft delete to trash.
pub async fn delete_item(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path((org_id, item_id)): Path<(String, String)>,
    Query(q): Query<TrashQuery>,
) -> Result<StatusCode, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let role = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    if !role.can_write_items() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "viewer cannot write"));
    }
    let now = auth::now_secs();
    let n = if q.trash.is_some() {
        // Soft delete → trash.
        sqlx::query(
            "UPDATE items SET deleted=1, deleted_at=?1, updated_at=?1 WHERE id=?2 AND org_id=?3",
        )
        .bind(now)
        .bind(&item_id)
        .bind(&org_id)
        .execute(&st.db)
        .await
        .map_err(internal)?
        .rows_affected()
    } else {
        // Hard delete (only used from the trash / permanent).
        sqlx::query("DELETE FROM items WHERE id=?1 AND org_id=?2")
            .bind(&item_id)
            .bind(&org_id)
            .execute(&st.db)
            .await
            .map_err(internal)?
            .rows_affected()
    };
    if n == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "item not found"));
    }
    st.audit(
        &uid,
        if q.trash.is_some() {
            "item.trash"
        } else {
            "item.delete"
        },
        "item",
        &item_id,
        &org_id,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct TrashQuery {
    /// Present if trash should be listed/deleted (`?trash=1`).
    pub trash: Option<String>,
}

/// POST /api/orgs/:org_id/items/:item_id/restore, restore from trash.
pub async fn restore_item(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path((org_id, item_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let role = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    if !role.can_write_items() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "viewer cannot write"));
    }
    let n = sqlx::query("UPDATE items SET deleted=0, deleted_at=0 WHERE id=?1 AND org_id=?2")
        .bind(&item_id)
        .bind(&org_id)
        .execute(&st.db)
        .await
        .map_err(internal)?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "item not found"));
    }
    st.audit(&uid, "item.restore", "item", &item_id, &org_id)
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// GET /api/orgs/:org_id/items?trash=1, list items (optionally trash only).
pub async fn list_items(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(org_id): Path<String>,
    Query(q): Query<TrashQuery>,
) -> Result<Json<Vec<ItemDto>>, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let _ = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    let rows = if q.trash.is_some() {
        sqlx::query_as::<_, (String, String, String, String, String, String, i64, i64, i64)>(
            "SELECT id, title_enc, title_nonce, payload_enc, payload_nonce, cipher, created_at, updated_at, deleted_at FROM items WHERE org_id = ?1 AND deleted=1 ORDER BY deleted_at DESC",
        )
        .bind(&org_id)
        .fetch_all(&st.db)
        .await
        .map_err(internal)?
    } else {
        sqlx::query_as::<_, (String, String, String, String, String, String, i64, i64, i64)>(
            "SELECT id, title_enc, title_nonce, payload_enc, payload_nonce, cipher, created_at, updated_at, 0 FROM items WHERE org_id = ?1 AND deleted=0 ORDER BY updated_at DESC",
        )
        .bind(&org_id)
        .fetch_all(&st.db)
        .await
        .map_err(internal)?
    };
    let out: Vec<ItemDto> = rows
        .into_iter()
        .map(|(id, t, tn, p, pn, _c, ca, ua, _da)| ItemDto {
            id,
            org_id: org_id.clone(),
            title_enc: t,
            title_nonce: tn,
            payload_enc: p,
            payload_nonce: pn,
            created_at: ca,
            updated_at: ua,
        })
        .collect();
    Ok(Json(out))
}

// ---------------------------------------------------------------------------
// Account self-service
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ChangePasswordReq {
    pub current_password: String,
    /// New zero-knowledge key material (client re-wraps the RSA key).
    pub new_auth_salt: String,
    pub new_auth_verifier: String,
    pub new_enc_privkey: String,
    pub new_enc_privkey_nonce: String,
}

/// POST /api/me/password, change the master password (client re-derives and
/// re-encrypts the private key; the server just swaps the verifier + key blob).
pub async fn change_password(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Result<StatusCode, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    // Verify the current password before allowing the change.
    let (salt, verifier) = sqlx::query_as::<_, (String, String)>(
        "SELECT auth_salt, auth_verifier FROM users WHERE id = ?1",
    )
    .bind(&uid)
    .fetch_one(&st.db)
    .await
    .map_err(internal)?;
    if !auth::verify(
        &req.current_password,
        &salt,
        &verifier,
        auth::VERIFIER_ITERATIONS,
    ) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "current password incorrect",
        ));
    }
    if req.new_auth_verifier.len() < 16 || req.new_enc_privkey.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "key material required",
        ));
    }
    sqlx::query("UPDATE users SET auth_salt=?1, auth_verifier=?2, enc_privkey=?3, enc_privkey_nonce=?4 WHERE id=?5")
        .bind(&req.new_auth_salt).bind(&req.new_auth_verifier)
        .bind(&req.new_enc_privkey).bind(&req.new_enc_privkey_nonce).bind(&uid)
        .execute(&st.db).await.map_err(internal)?;
    // Revoke all other sessions after a password change (security).
    let current = bearer_token(&headers).unwrap_or_default();
    sqlx::query("DELETE FROM sessions WHERE user_id=?1 AND token != ?2")
        .bind(&uid)
        .bind(&current)
        .execute(&st.db)
        .await
        .map_err(internal)?;
    st.audit(&uid, "user.password_change", "user", &uid, "")
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// GET /api/me/export, GDPR-style export of the account's non-secret data.
pub async fn export_account(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let (email, display_name, created_at, pubkey) =
        sqlx::query_as::<_, (String, String, i64, String)>(
            "SELECT email, display_name, created_at, pubkey FROM users WHERE id=?1",
        )
        .bind(&uid)
        .fetch_one(&st.db)
        .await
        .map_err(internal)?;
    let orgs = user_orgs(&st, &uid).await?;
    let org_keys = user_org_keys(&st, &uid).await?;
    st.audit(&uid, "user.export", "user", &uid, "GDPR export")
        .await;
    Ok(Json(json!({
        "email": email,
        "display_name": display_name,
        "created_at": created_at,
        "public_key": pubkey,
        "orgs": orgs,
        "wrapped_org_keys": org_keys,
        "note": "Vault item contents are encrypted and can only be exported by the client with your master password."
    })))
}

/// DELETE /api/me, erase the account (GDPR data erasure).
pub async fn delete_account(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<StatusCode, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let mut tx = st.db.begin().await.map_err(internal)?;
    sqlx::query("DELETE FROM sessions WHERE user_id=?1")
        .bind(&uid)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("DELETE FROM org_keys WHERE user_id=?1")
        .bind(&uid)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("DELETE FROM org_members WHERE user_id=?1")
        .bind(&uid)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("DELETE FROM users WHERE id=?1")
        .bind(&uid)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    st.audit(&uid, "user.delete", "user", &uid, "account erased")
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// GET /api/audit/export, full audit log as JSONL (for SIEM ingestion).
/// Restricted to owners/admins like the audit feed.
pub async fn export_audit(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    if !is_instance_admin(&st, &uid).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "audit requires an admin role",
        ));
    }
    let rows = sqlx::query_as::<_, (String, String, String, String, String, String)>(
        "SELECT ts, actor, action, resource, detail, ip FROM audit ORDER BY id DESC LIMIT 5000",
    )
    .fetch_all(&st.db)
    .await
    .map_err(internal)?;
    let mut out = String::new();
    for (ts, actor, action, resource, detail, ip) in rows {
        out.push_str(&format!(
            "{{\"ts\":{ts:?},\"actor\":{actor:?},\"action\":{action:?},\"resource\":{resource:?},\"detail\":{detail:?},\"ip\":{ip:?}}}\n"
        ));
    }
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/x-ndjson")],
        out,
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Admin invites (enterprise provisioning)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateInviteReq {
    pub email: String,
    pub role: String,
}

#[derive(Serialize)]
pub struct InviteResp {
    pub token: String,
    pub email: String,
    pub org_id: String,
    pub role: String,
    pub expires_at: i64,
    /// Full accept URL the admin can copy to the invitee.
    pub url: String,
}

/// POST /api/orgs/:org_id/invites, owner/admin creates an invite. The
/// invitee opens the returned URL, sets up their keypair, and is added.
pub async fn create_invite(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(org_id): Path<String>,
    Json(req): Json<CreateInviteReq>,
) -> impl IntoResponse {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let role =
        Role::parse(&req.role).ok_or(ApiError::new(StatusCode::BAD_REQUEST, "invalid role"))?;
    let my_role = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    if !my_role.can_manage_members() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "insufficient role"));
    }
    let email = req.email.trim().to_lowercase();
    if !email.contains('@') {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid email"));
    }
    // Block inviting an already-provisioned user (use add-member instead).
    let exists = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE email = ?1")
        .bind(&email)
        .fetch_one(&st.db)
        .await
        .map_err(internal)?;
    if exists > 0 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "user already exists, use Add member with their public key instead",
        ));
    }
    // URL-safe token (hex) so it works as a path segment in the invite link.
    let token = auth::new_id();
    let now = auth::now_secs();
    let expires = now + 7 * 86400; // 7 days
    sqlx::query("INSERT INTO invites (token, email, org_id, role, created_by, created_at, expires_at) VALUES (?1,?2,?3,?4,?5,?6,?7)")
        .bind(&token)
        .bind(&email)
        .bind(&org_id)
        .bind(role.to_string())
        .bind(&uid)
        .bind(now)
        .bind(expires)
        .execute(&st.db)
        .await
        .map_err(internal)?;
    let base = std::env::var("VAULT_BASE_URL").unwrap_or_else(|_| "http://localhost:8787".into());
    st.audit(
        &uid,
        "invite.create",
        "org",
        &org_id,
        &format!("{email} as {role}"),
    )
    .await;
    let url = format!("{base}/invite?token={token}");
    Ok(Json(InviteResp {
        token,
        email,
        org_id,
        role: role.to_string(),
        expires_at: expires,
        url,
    }))
}

/// GET /api/invites/:token, validate an invite and return its details so the
/// invitee's client can show the "set up your vault" screen.
pub async fn get_invite(
    State(st): State<AppState>,
    Path(token): Path<String>,
) -> impl IntoResponse {
    let row = sqlx::query_as::<_, (String, String, String, i64, i64)>(
        "SELECT email, org_id, role, expires_at, used FROM invites WHERE token = ?1",
    )
    .bind(&token)
    .fetch_optional(&st.db)
    .await
    .map_err(internal)?;
    let Some((email, org_id, role, expires_at, used)) = row else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "invite not found"));
    };
    if used != 0 {
        return Err(ApiError::new(StatusCode::GONE, "invite already used"));
    }
    if expires_at < auth::now_secs() {
        return Err(ApiError::new(StatusCode::GONE, "invite expired"));
    }
    let org_name = sqlx::query_scalar::<_, String>("SELECT name FROM orgs WHERE id = ?1")
        .bind(&org_id)
        .fetch_one(&st.db)
        .await
        .map_err(internal)?;
    Ok::<_, ApiError>(Json(json!({
        "email": email, "org_id": org_id, "org_name": org_name,
        "role": role, "expires_at": expires_at,
    })))
}

/// POST /api/invites/:token/accept, the invitee creates their account +
/// keypair and joins the org. Same zero-knowledge contract as register.
pub async fn accept_invite(
    State(st): State<AppState>,
    Path(token): Path<String>,
    Json(req): Json<RegisterReq>,
) -> impl IntoResponse {
    let row = sqlx::query_as::<_, (String, String, String, i64, i64)>(
        "SELECT email, org_id, role, expires_at, used FROM invites WHERE token = ?1",
    )
    .bind(&token)
    .fetch_optional(&st.db)
    .await
    .map_err(internal)?;
    let Some((invite_email, org_id, role, expires_at, used)) = row else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "invite not found"));
    };
    if used != 0 {
        return Err(ApiError::new(StatusCode::GONE, "invite already used"));
    }
    if expires_at < auth::now_secs() {
        return Err(ApiError::new(StatusCode::GONE, "invite expired"));
    }
    let email = req.email.trim().to_lowercase();
    if email != invite_email {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "email does not match this invite",
        ));
    }
    if req.auth_verifier.len() < 16 || req.pubkey.is_empty() || req.enc_privkey.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "key material required",
        ));
    }

    let id = auth::new_id();
    let now = auth::now_secs();
    let mut tx = st.db.begin().await.map_err(internal)?;
    sqlx::query("INSERT INTO users (id, email, display_name, auth_salt, auth_verifier, pubkey, enc_privkey, enc_privkey_nonce, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)")
        .bind(&id).bind(&email).bind("").bind(&req.auth_salt).bind(&req.auth_verifier)
        .bind(&req.pubkey).bind(&req.enc_privkey).bind(&req.enc_privkey_nonce).bind(now)
        .execute(&mut *tx).await.map_err(internal)?;
    sqlx::query("INSERT INTO org_members (org_id, user_id, role, created_at) VALUES (?1,?2,?3,?4)")
        .bind(&org_id)
        .bind(&id)
        .bind(&role)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("UPDATE invites SET used = 1 WHERE token = ?1")
        .bind(&token)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;

    let (session, jwt) = create_session(&st, &id, "", "").await?;
    st.audit(&id, "invite.accept", "org", &org_id, &email).await;
    Ok(Json(RegisterResp {
        id,
        email,
        session,
        jwt,
    }))
}

/// POST /api/orgs/:org_id/members/:user_id/grant, an owner/admin wraps the
/// org key for a member who already has keys but no wrapped key yet.
#[derive(Deserialize)]
pub struct GrantReq {
    pub wrapped_org_key: String,
}

pub async fn grant_access(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path((org_id, user_id)): Path<(String, String)>,
    Json(req): Json<GrantReq>,
) -> impl IntoResponse {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let my_role = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    if !my_role.can_manage_members() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "insufficient role"));
    }
    if req.wrapped_org_key.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "wrapped_org_key required",
        ));
    }
    sqlx::query("INSERT OR REPLACE INTO org_keys (org_id, user_id, wrapped, created_at) VALUES (?1,?2,?3,?4)")
        .bind(&org_id).bind(&user_id).bind(&req.wrapped_org_key).bind(auth::now_secs())
        .execute(&st.db).await.map_err(internal)?;
    st.audit(&uid, "org.grant_access", "org", &org_id, &user_id)
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Lookup another user's public key by email (to wrap the org key for them).
#[derive(Serialize)]
pub struct PubkeyResp {
    pub user_id: String,
    pub pubkey: String,
}

pub async fn lookup_pubkey(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(q): Query<LookupQ>,
) -> impl IntoResponse {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let _ = uid;
    let email = q.email.trim().to_lowercase();
    let row =
        sqlx::query_as::<_, (String, String)>("SELECT id, pubkey FROM users WHERE email = ?1")
            .bind(&email)
            .fetch_optional(&st.db)
            .await
            .map_err(internal)?;
    match row {
        Some((user_id, pubkey)) => Ok(Json(PubkeyResp { user_id, pubkey })),
        None => Err(ApiError::new(StatusCode::NOT_FOUND, "user not found")),
    }
}

#[derive(Deserialize)]
pub struct LookupQ {
    pub email: String,
}

// ---------------------------------------------------------------------------
// Items
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ItemCreateReq {
    pub title_enc: String,
    pub title_nonce: String,
    pub payload_enc: String,
    pub payload_nonce: String,
}

#[derive(Serialize)]
pub struct ItemDto {
    pub id: String,
    pub org_id: String,
    pub title_enc: String,
    pub title_nonce: String,
    pub payload_enc: String,
    pub payload_nonce: String,
    pub created_at: i64,
    pub updated_at: i64,
}

pub async fn create_item(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(org_id): Path<String>,
    Json(req): Json<ItemCreateReq>,
) -> impl IntoResponse {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let role = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    if !role.can_write_items() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "viewer cannot write"));
    }
    let id = auth::new_id();
    let now = auth::now_secs();
    sqlx::query("INSERT INTO items (id, org_id, title_enc, title_nonce, payload_enc, payload_nonce, cipher, created_by, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,'AES-256-GCM',?7,?8,?9)")
        .bind(&id).bind(&org_id).bind(&req.title_enc).bind(&req.title_nonce).bind(&req.payload_enc).bind(&req.payload_nonce).bind(&uid).bind(now).bind(now)
        .execute(&st.db).await.map_err(internal)?;
    st.audit(&uid, "item.create", "item", &id, &org_id).await;
    Ok(Json(ItemDto {
        id,
        org_id,
        title_enc: req.title_enc,
        title_nonce: req.title_nonce,
        payload_enc: req.payload_enc,
        payload_nonce: req.payload_nonce,
        created_at: now,
        updated_at: now,
    }))
}

pub async fn update_item(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Path((org_id, item_id)): Path<(String, String)>,
    Json(req): Json<ItemCreateReq>,
) -> impl IntoResponse {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let role = user_role(&st, &uid, &org_id)
        .await
        .ok_or(ApiError::new(StatusCode::FORBIDDEN, "not in org"))?;
    if !role.can_write_items() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "viewer cannot write"));
    }
    let n = sqlx::query("UPDATE items SET title_enc=?1, title_nonce=?2, payload_enc=?3, payload_nonce=?4, updated_at=?5 WHERE id=?6 AND org_id=?7")
        .bind(&req.title_enc).bind(&req.title_nonce).bind(&req.payload_enc).bind(&req.payload_nonce).bind(auth::now_secs()).bind(&item_id).bind(&org_id)
        .execute(&st.db).await.map_err(internal)?.rows_affected();
    if n == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "item not found"));
    }
    st.audit(&uid, "item.update", "item", &item_id, &org_id)
        .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Audit API (admin)
// ---------------------------------------------------------------------------

pub async fn get_audit(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    let uid = bearer_user(&st, &headers)
        .await
        .ok_or(ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    // Audit visibility is restricted to owners/admins (any org). Regular
    // members must not read cross-org audit events, IPs, or emails.
    if !is_instance_admin(&st, &uid).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "audit requires an admin role",
        ));
    }
    let events = audit::recent(&st.db, 200).await.map_err(internal)?;
    Ok(Json(events))
}

/// True if the user holds an owner/admin role in at least one org.
async fn is_instance_admin(st: &AppState, uid: &str) -> bool {
    let row = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM org_members WHERE user_id = ?1 AND role IN ('owner','admin')",
    )
    .bind(uid)
    .fetch_one(&st.db)
    .await
    .unwrap_or(0);
    row > 0
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// `internal()` is defined near the top of this module (ApiError builder).
