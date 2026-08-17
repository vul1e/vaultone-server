//! VaultOne server, zero-knowledge, self-hostable enterprise vault API.
//!
//! Run:  cargo run -- --db vault.db --port 8787
//! Env:  VAULT_JWT_SECRET, VAULT_SCIM_TOKEN, VAULT_SCIM_WEBHOOK,
//!       VAULT_OIDC_* (optional SSO), VAULT_SIEM_WEBHOOK (audit streaming).
//!
//! The server never sees plaintext passwords, master keys, or vault items.

mod api;
mod audit;
mod auth;
mod db;
mod middleware;
mod oidc;
mod rbac;
mod scim;
mod settings;

use anyhow::Result;
use axum::routing::get;
use std::sync::{Arc, RwLock};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("vault_server=info".parse()?))
        .init();

    let args: Vec<String> = std::env::args().collect();
    let mut db_path = std::env::var("VAULT_DB").unwrap_or_else(|_| "vault.db".into());
    let mut port = std::env::var("VAULT_PORT").unwrap_or_else(|_| "8787".into());
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => {
                i += 1;
                if i < args.len() {
                    db_path = args[i].clone();
                }
            }
            "--port" => {
                i += 1;
                if i < args.len() {
                    port = args[i].clone();
                }
            }
            _ => {}
        }
        i += 1;
    }

    let db = db::connect(&format!("sqlite:{db_path}?mode=rwc")).await?;

    // Refuse to run without a strong JWT secret. A default or missing secret
    // lets anyone forge sessions.
    let jwt_secret = match std::env::var("VAULT_JWT_SECRET") {
        Ok(v) if v.len() >= 32 => v.into_bytes(),
        Ok(_) => {
            eprintln!("vault-server: VAULT_JWT_SECRET is set but shorter than 32 characters; refusing to start.");
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("vault-server: VAULT_JWT_SECRET is not set; refusing to start.");
            eprintln!("             Set a strong random secret, e.g. `openssl rand -hex 32`.");
            std::process::exit(1);
        }
    };

    let base_url =
        std::env::var("VAULT_BASE_URL").unwrap_or_else(|_| format!("http://localhost:{port}"));

    let state = api::AppState {
        db,
        jwt_secret: Arc::new(jwt_secret),
        audit_cfg: Arc::new(RwLock::new(audit::AuditConfig {
            siem_webhook: std::env::var("VAULT_SIEM_WEBHOOK").ok(),
        })),
        session_ttl_secs: std::env::var("VAULT_SESSION_TTL")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(7 * 86400),
        rate_limiter: Default::default(),
        registration_open: std::env::var("VAULT_REGISTRATION_OPEN")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false),
    };

    let idp_state = oidc::IdpState {
        oidc: oidc::OidcConfig::from_env(),
        base_url: Arc::new(base_url),
    };

    // API router (shared with tests), plus static web client.
    let mut app = api::router(state, idp_state).route("/health", get(|| async { "ok" }));

    // Serve the built web client at / (fallback for unknown routes).
    let web_dir = std::env::var("VAULT_WEB_DIR").unwrap_or_else(|_| "web/dist".into());
    if std::path::Path::new(&web_dir).exists() {
        app = app.fallback_service(
            tower_http::services::ServeDir::new(web_dir).append_index_html_on_directories(true),
        );
    }

    // Apply security headers to EVERY response (API + static UI).
    app = app.layer(axum::middleware::from_fn(
        crate::middleware::security_headers,
    ));

    let addr = format!("0.0.0.0:{port}");
    tracing::info!("VaultOne server listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
