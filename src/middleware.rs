//! Security middleware: strict CSP, security headers, and simple in-memory
//! rate limiting for authentication endpoints.

use axum::{
    extract::State,
    http::{header, HeaderValue, Request, StatusCode},
    middleware::Next,
    response::IntoResponse,
    Json,
};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Security headers + strict CSP
// ---------------------------------------------------------------------------

/// Apply a strict CSP and hardening headers to every response.
///
/// The web UI is self-hosted with no external resources, so the CSP is tight:
/// no remote scripts, styles, fonts, images, or frames. `'unsafe-inline'`
/// style is required by React's inline `style=` attributes; no inline scripts
/// are used, so `script-src 'self'` stays strict.
pub async fn security_headers(req: Request<axum::body::Body>, next: Next) -> impl IntoResponse {
    let csp = concat!(
        "default-src 'none'; ",
        "script-src 'self'; ",
        "style-src 'self' 'unsafe-inline'; ",
        "img-src 'self' data:; ",
        "font-src 'self'; ",
        "connect-src 'self'; ",
        "object-src 'none'; ",
        "frame-ancestors 'none'; ",
        "base-uri 'none'; ",
        "form-action 'self'",
    );
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    headers.insert(
        http::header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    resp
}

// ---------------------------------------------------------------------------
// In-memory rate limiting (per IP, fixed window)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RateState {
    windows: Mutex<HashMap<String, (Instant, u32)>>,
}

#[derive(Clone)]
pub struct RateLimiter {
    inner: std::sync::Arc<RateState>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self {
            inner: std::sync::Arc::new(RateState::default()),
        }
    }
}

impl RateLimiter {
    /// Returns `true` if allowed, `false` if the client is over the limit.
    pub fn check(&self, ip: &str, max: u32, window: Duration) -> bool {
        let now = Instant::now();
        let mut map = self.inner.windows.lock().unwrap();
        let entry = map.entry(ip.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) > window {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= max
    }
}

/// Route-level rate limit for the auth endpoints.
pub async fn rate_limit_auth(
    State(st): State<crate::api::AppState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> impl IntoResponse {
    let ip = client_ip(&req);
    // 10 attempts per 60s per IP for auth.
    if st.rate_limiter.check(&ip, 10, Duration::from_secs(60)) {
        next.run(req).await
    } else {
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error": "too many attempts, slow down"})),
        )
            .into_response()
    }
}

fn client_ip(req: &Request<axum::body::Body>) -> String {
    // Best-effort: X-Forwarded-For (set by reverse proxies) then peer socket.
    if let Some(xff) = req.headers().get("x-forwarded-for") {
        if let Ok(s) = xff.to_str() {
            if let Some(first) = s.split(',').next() {
                return first.trim().to_string();
            }
        }
    }
    req.extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "unknown".into())
}
