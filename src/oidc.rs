//! OIDC SSO (authorization-code flow).
//!
//! Enterprise IdPs (Entra ID, Okta, Keycloak) are configured via environment
//! variables. SSO requires a real IdP; there is no fallback.

use crate::api::AppState;
use anyhow::{anyhow, Result};
use axum::{extract::Query, extract::State, http::StatusCode, response::IntoResponse};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub authorize_url: String,
    pub token_url: String,
    pub userinfo_url: String,
    /// Map userinfo claim names to email / display name.
    pub email_claim: String,
    pub name_claim: String,
}

impl OidcConfig {
    pub fn from_env() -> Option<OidcConfig> {
        let issuer = std::env::var("VAULT_OIDC_ISSUER").ok()?;
        Some(OidcConfig {
            issuer,
            client_id: std::env::var("VAULT_OIDC_CLIENT_ID").ok()?,
            client_secret: std::env::var("VAULT_OIDC_CLIENT_SECRET").unwrap_or_default(),
            authorize_url: std::env::var("VAULT_OIDC_AUTH_URL").unwrap_or_default(),
            token_url: std::env::var("VAULT_OIDC_TOKEN_URL").unwrap_or_default(),
            userinfo_url: std::env::var("VAULT_OIDC_USERINFO_URL").unwrap_or_default(),
            email_claim: std::env::var("VAULT_OIDC_EMAIL_CLAIM").unwrap_or_else(|_| "email".into()),
            name_claim: std::env::var("VAULT_OIDC_NAME_CLAIM").unwrap_or_else(|_| "name".into()),
        })
    }
}

#[derive(Clone)]
pub struct IdpState {
    pub oidc: Option<OidcConfig>,
    pub base_url: Arc<String>,
}

#[derive(Deserialize)]
pub struct AuthorizeParams {
    pub state: String,
    #[allow(dead_code)]
    pub nonce: Option<String>,
}

/// GET /oauth/authorize?email=..., initiates the SSO flow.
pub async fn authorize(
    State(idp): State<IdpState>,
    Query(q): Query<AuthorizeParams>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let cfg = idp
        .oidc
        .as_ref()
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "SSO is not configured".into()))?;
    let redirect = format!("{}/oauth/callback", idp.base_url);
    let mut u = cfg.authorize_url.clone();
    if u.is_empty() {
        u = format!("{}/authorize", cfg.issuer.trim_end_matches('/'));
    }
    let url = format!(
        "{u}?response_type=code&client_id={}&redirect_uri={}&scope=openid%20email%20profile&state={}",
        urlencode(&cfg.client_id), urlencode(&redirect), urlencode(&q.state)
    );
    Ok((StatusCode::FOUND, [("Location", url)]))
}

#[derive(Deserialize)]
pub struct CallbackParams {
    pub code: String,
}

/// GET /oauth/callback?code=...&state=..., exchanges the code, resolves the
/// user (provisioning if new), and redirects back to the web app with the
/// session token in the URL fragment (never logged).
pub async fn callback(
    State(st): State<AppState>,
    State(idp): State<IdpState>,
    Query(q): Query<CallbackParams>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let cfg = idp
        .oidc
        .as_ref()
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "SSO is not configured".into()))?;
    let info = fetch_userinfo(cfg, &q.code).await;
    let info = match info {
        Ok(i) => i,
        Err(e) => return Err((StatusCode::UNAUTHORIZED, format!("SSO failed: {e}"))),
    };

    let email = info.email.to_lowercase();
    let uid = provision_sso_user(&st, &email, &info.display_name).await?;
    let (session, _jwt) = crate::api::create_session_helper(&st, &uid)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.message))?;
    st.audit(
        &uid,
        "sso.login",
        "user",
        &email,
        &format!("issuer={}", info.issuer),
    )
    .await;

    // Redirect back to the web app with the session token (fragment, not
    // query, so it never lands in server logs). The client stores identity
    // and either enters key setup (new user) or resumes.
    let base = idp.base_url.clone();
    let location = format!("{base}/#session={}", urlencode(&session));
    Ok((StatusCode::FOUND, [("Location", location)]))
}

struct UserInfo {
    email: String,
    display_name: String,
    issuer: String,
}

async fn fetch_userinfo(cfg: &OidcConfig, code: &str) -> Result<UserInfo> {
    let client = reqwest::Client::new();
    let token_url = if cfg.token_url.is_empty() {
        format!("{}/token", cfg.issuer.trim_end_matches('/'))
    } else {
        cfg.token_url.clone()
    };
    let params = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", &cfg.client_id),
        ("client_id", &cfg.client_id),
        ("client_secret", &cfg.client_secret),
    ];
    let tok = client
        .post(&token_url)
        .form(&params)
        .send()
        .await?
        .error_for_status()?
        .json::<serde_json::Value>()
        .await?;
    let access = tok["access_token"]
        .as_str()
        .ok_or_else(|| anyhow!("no access_token"))?;

    let userinfo_url = if cfg.userinfo_url.is_empty() {
        format!("{}/userinfo", cfg.issuer.trim_end_matches('/'))
    } else {
        cfg.userinfo_url.clone()
    };
    let user = client
        .get(&userinfo_url)
        .bearer_auth(access)
        .send()
        .await?
        .error_for_status()?
        .json::<serde_json::Value>()
        .await?;

    Ok(UserInfo {
        email: user[&cfg.email_claim].as_str().unwrap_or("").to_string(),
        display_name: user[&cfg.name_claim].as_str().unwrap_or("").to_string(),
        issuer: cfg.issuer.clone(),
    })
}

fn internal<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("{e}"))
}

/// Provision a user from SSO if they don't exist. They start with no keypair
/// (vault access requires joining an org and receiving a wrapped org key, or
/// creating their own org which generates a keypair client-side).
async fn provision_sso_user(
    st: &AppState,
    email: &str,
    display_name: &str,
) -> Result<String, (StatusCode, String)> {
    let existing = sqlx::query_scalar::<_, String>("SELECT id FROM users WHERE email = ?1")
        .bind(email)
        .fetch_optional(&st.db)
        .await
        .map_err(internal)?;
    if let Some(id) = existing {
        return Ok(id);
    }
    let id = crate::auth::new_id();
    let now = crate::auth::now_secs();
    // Provisioned via SSO: no keys yet, so mark needs_setup=1 (the client
    // runs key setup on first login).
    sqlx::query("INSERT INTO users (id, email, display_name, auth_salt, auth_verifier, pubkey, enc_privkey, enc_privkey_nonce, created_at, is_scim, needs_setup) VALUES (?1,?2,?3,'','','','','',?4,0,1)")
        .bind(&id).bind(email).bind(display_name).bind(now)
        .execute(&st.db).await.map_err(internal)?;
    Ok(id)
}

fn urlencode(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(s)
}
