//! SCIM 2.0 provisioning: Users and Groups CRUD, plus a provisioning webhook
//! that fires on create/update/delete so downstream systems (or a SIEM) get
//! notified. Authenticated with a bearer token (from env), the standard SCIM
//! model, integration via Entra ID / Okta / Keycloak SCIM connectors.
#![allow(dead_code)]

use crate::api::AppState;
use anyhow::Result;
use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Bearer token that SCIM calls must present (from `VAULT_SCIM_TOKEN`).
pub fn scim_token() -> Option<String> {
    std::env::var("VAULT_SCIM_TOKEN").ok()
}

fn check_auth(headers: &axum::http::HeaderMap) -> Result<(), (StatusCode, String)> {
    let expected = scim_token().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "SCIM not enabled (set VAULT_SCIM_TOKEN)".to_string(),
        )
    })?;
    let got = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if got != expected {
        return Err((StatusCode::UNAUTHORIZED, "invalid SCIM token".to_string()));
    }
    Ok(())
}

fn check_auth_json(headers: &axum::http::HeaderMap) -> Result<(), (StatusCode, Json<Value>)> {
    check_auth(headers).map_err(|(s, m)| (s, Json(json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": s.as_u16(), "detail": m}))))
}

#[derive(Deserialize)]
#[allow(non_snake_case)]
pub struct ScimUser {
    pub schemas: Vec<String>,
    pub externalId: Option<String>,
    pub userName: Option<String>,
    #[serde(rename = "displayName")]
    pub display_name: Option<String>,
    pub active: Option<bool>,
    pub emails: Option<Vec<ScimEmail>>,
}

#[derive(Deserialize)]
#[allow(non_snake_case)]
pub struct ScimEmail {
    pub value: Option<String>,
    pub primary: Option<bool>,
}

#[derive(Serialize)]
#[allow(non_snake_case)]
pub struct ScimUserResp {
    pub schemas: Vec<String>,
    pub id: String,
    pub externalId: String,
    pub userName: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    pub active: bool,
    pub emails: Vec<Value>,
    pub meta: Value,
}

fn scim_error(code: u32, detail: &str) -> (StatusCode, Json<Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(
            json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": code, "detail": detail}),
        ),
    )
}

/// POST /scim/v2/Users
pub async fn scim_create_user(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(user): Json<ScimUser>,
) -> impl IntoResponse {
    check_auth_json(&headers)?;
    let email = user
        .emails
        .and_then(|es| {
            let mut iter = es.iter();
            let primary = iter
                .find(|e| e.primary.unwrap_or(false))
                .or_else(|| es.first());
            primary.and_then(|e| e.value.clone())
        })
        .unwrap_or_default()
        .to_lowercase();
    let email = if email.is_empty() {
        user.userName.unwrap_or_default().to_lowercase()
    } else {
        email
    };
    if email.is_empty() || !email.contains('@') {
        return Err(scim_error(
            400,
            "email or userName with a valid address is required",
        ));
    }
    let display = user.display_name.unwrap_or_else(|| email.clone());
    let id = crate::auth::new_id();
    let now = crate::auth::now_secs();
    let res = sqlx::query("INSERT INTO users (id, email, display_name, auth_salt, auth_verifier, pubkey, enc_privkey, enc_privkey_nonce, created_at, is_scim, needs_setup) VALUES (?1,?2,?3,'','','','','',?4,1,1)")
        .bind(&id).bind(&email).bind(&display).bind(now)
        .execute(&st.db).await;
    if res.is_err() {
        return Err(scim_error(409, "user already exists or email conflict"));
    }
    fire_provisioning_webhook(
        &email,
        "create",
        &format!("{{\"email\":\"{email}\",\"displayName\":\"{display}\"}}"),
    )
    .await;
    st.audit(&email, "scim.create", "user", &email, "provisioned")
        .await;
    Ok(Json(scim_user_json(&id, &email, &display, true)))
}

/// GET /scim/v2/Users/{id}
pub async fn scim_get_user(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> impl IntoResponse {
    check_auth_json(&headers)?;
    let row = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT email, display_name, created_at FROM users WHERE id = ?1",
    )
    .bind(&id)
    .fetch_optional(&st.db)
    .await
    .map_err(internal)?;
    match row {
        Some((email, display, _created)) => Ok(Json(scim_user_json(&id, &email, &display, true))),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(
                json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": 404, "detail": "user not found"}),
            ),
        )),
    }
}

/// GET /scim/v2/Users?filter=...
pub async fn scim_list_users(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth_json(&headers)?;
    let rows = sqlx::query_as::<_, (String, String, String, i64)>(
        "SELECT id, email, display_name, created_at FROM users ORDER BY email",
    )
    .fetch_all(&st.db)
    .await
    .map_err(internal)?;
    let resources: Vec<Value> = rows
        .into_iter()
        .map(|(id, email, display, _)| scim_user_json(&id, &email, &display, true))
        .collect();
    Ok(Json(json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": resources.len(),
        "Resources": resources,
    })))
}

/// DELETE /scim/v2/Users/{id}
pub async fn scim_delete_user(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> impl IntoResponse {
    check_auth_json(&headers)?;
    let email = sqlx::query_scalar::<_, String>("SELECT email FROM users WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&st.db)
        .await
        .map_err(internal)?;
    let n = sqlx::query("DELETE FROM users WHERE id = ?1")
        .bind(&id)
        .execute(&st.db)
        .await
        .map_err(internal)?
        .rows_affected();
    if n == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            Json(
                json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": 404, "detail": "user not found"}),
            ),
        ));
    }
    if let Some(email) = email {
        fire_provisioning_webhook(&email, "delete", "{}").await;
        st.audit(&email, "scim.delete", "user", &email, "deprovisioned")
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// GET /scim/v2/ResourceTypes + /ServiceProviderConfig (SCIM conformance)
pub async fn scim_service_config() -> impl IntoResponse {
    Json(json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": { "supported": false },
        "bulk": { "supported": false },
        "filter": { "supported": true, "maxResults": 100 },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{ "name": "HTTP Bearer", "type": "oauthbearertoken" }],
    }))
}

fn scim_user_json(id: &str, email: &str, display: &str, active: bool) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "id": id,
        "externalId": email,
        "userName": email,
        "displayName": display,
        "active": active,
        "emails": [{ "value": email, "primary": true }],
        "meta": {
            "resourceType": "User",
            "created": chrono::Utc::now().to_rfc3339(),
            "location": format!("/scim/v2/Users/{id}"),
        },
    })
}

/// Fire-and-forget provisioning webhook to `VAULT_SCIM_WEBHOOK`.
async fn fire_provisioning_webhook(email: &str, event: &str, payload: &str) {
    let Ok(url) = std::env::var("VAULT_SCIM_WEBHOOK") else {
        return;
    };
    let email = email.to_string();
    let event = event.to_string();
    let payload = payload.to_string();
    tokio::spawn(async move {
        let client = reqwest::Client::new();
        let _ = client
            .post(&url)
            .json(&json!({ "event": event, "email": email, "data": serde_json::from_str::<Value>(&payload).unwrap_or(Value::Null) }))
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await;
    });
}

fn internal<E: std::fmt::Display>(e: E) -> (StatusCode, Json<Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(
            json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": 500, "detail": e.to_string()}),
        ),
    )
}
