use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower_http::cors::{Any, CorsLayer};
use uuid::Uuid;

use crate::mcp::{JsonRpcRequest, JsonRpcResponse, McpServer};
use crate::oauth::{
    OAuthConfig, constant_time_eq, extract_request_token, oauth_routes, www_authenticate_header,
};

const SESSION_HEADER: &str = "mcp-session-id";
const MAX_SESSIONS: usize = 1024;
const SESSION_TTL: Duration = Duration::from_secs(3600);
const MAX_BATCH_SIZE: usize = 64;

#[derive(Debug, Clone, Default)]
pub struct HttpConfig {
    pub token: Option<String>,
    pub public_url: Option<String>,
}

struct HttpState {
    server: Arc<McpServer>,
    sessions: RwLock<HashMap<String, Instant>>,
    token: Option<String>,
    public_url: Option<String>,
    oauth_enabled: bool,
    started_at: Instant,
}

fn is_oauth_active(cfg: &HttpConfig) -> bool {
    matches!(
        (&cfg.token, &cfg.public_url),
        (Some(token), Some(public_url))
            if !token.trim().is_empty() && !public_url.trim().is_empty()
    )
}

pub fn build_router(server: Arc<McpServer>, cfg: HttpConfig) -> Router {
    let oauth_active = is_oauth_active(&cfg);
    let oauth_router = if oauth_active {
        match (&cfg.token, &cfg.public_url) {
            (Some(token), Some(public_url)) => Some(oauth_routes(OAuthConfig {
                token: token.clone(),
                public_url: public_url.clone(),
            })),
            _ => None,
        }
    } else {
        None
    };

    let state = Arc::new(HttpState {
        server,
        sessions: RwLock::new(HashMap::new()),
        token: cfg.token,
        public_url: cfg.public_url,
        oauth_enabled: oauth_active,
        started_at: Instant::now(),
    });

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers(Any)
        .expose_headers([HeaderName::from_static(SESSION_HEADER)]);

    let mut app = Router::new()
        .route("/health", get(health_handler))
        .route(
            "/mcp",
            post(mcp_post_handler)
                .delete(mcp_delete_handler)
                .get(mcp_get_handler),
        )
        .with_state(state);

    if let Some(oauth) = oauth_router {
        app = app.merge(oauth);
    }

    app.layer(cors)
}

pub async fn run_http(
    server: Arc<McpServer>,
    bind: SocketAddr,
    cfg: HttpConfig,
) -> Result<(), String> {
    if cfg.token.as_deref().is_some_and(|t| t.trim().is_empty()) {
        return Err("invalid http config: token must not be empty or whitespace".to_string());
    }

    let oauth_active = is_oauth_active(&cfg);
    let app = build_router(server, cfg);
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;

    eprintln!("baremcp listening on http://{bind}/mcp (health: /health, oauth: {oauth_active})");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("http server error: {e}"))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn check_auth(state: &HttpState, headers: &HeaderMap, uri: &Uri) -> bool {
    let Some(expected) = state.token.as_deref() else {
        return true;
    };
    if expected.trim().is_empty() {
        return false;
    }
    let Some(provided) = extract_request_token(headers, uri.query()) else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected.as_bytes())
}

fn extract_origin(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase()
    ))
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn is_loopback_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    let Some(authority) = lower.strip_prefix("http://") else {
        return false;
    };
    if authority.contains(['/', '?', '#', '@']) {
        return false;
    }
    if authority == "localhost" || authority == "127.0.0.1" || authority == "[::1]" {
        return true;
    }
    if let Some(port) = authority.strip_prefix("localhost:") {
        return is_valid_port(port);
    }
    if let Some(port) = authority.strip_prefix("127.0.0.1:") {
        return is_valid_port(port);
    }
    if let Some(port) = authority.strip_prefix("[::1]:") {
        return is_valid_port(port);
    }
    false
}

fn check_origin(state: &HttpState, headers: &HeaderMap) -> bool {
    // If auth mode is active and check_auth already succeeded, the request carries a valid token.
    if state.token.is_some() {
        return true;
    }
    let Some(raw_origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin) = raw_origin.to_str() else {
        return false;
    };
    let trimmed = origin.trim();
    if is_loopback_origin(trimmed) {
        return true;
    }
    if let Some(public_url) = state.public_url.as_deref()
        && let Some(expected_origin) = extract_origin(public_url)
        && trimmed.eq_ignore_ascii_case(&expected_origin)
    {
        return true;
    }
    false
}

fn forbidden_origin_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "forbidden_origin",
            "message": "Origin not allowed"
        })),
    )
        .into_response()
}

fn unauthorized_response(state: &HttpState) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "unauthorized",
            "message": "Missing or invalid API key"
        })),
    )
        .into_response();
    let www_auth = www_authenticate_header(state.public_url.as_deref());
    if let Ok(val) = HeaderValue::from_str(&www_auth) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    resp
}

fn session_not_found_response() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "error": "session_not_found"
        })),
    )
        .into_response()
}

fn is_initialize_value(v: &Value) -> bool {
    v.get("method").and_then(Value::as_str) == Some("initialize")
}

async fn validate_and_touch_session(state: &HttpState, sid: &str) -> bool {
    let now = Instant::now();
    let mut sessions = state.sessions.write().await;
    if let Some(ts) = sessions.get_mut(sid) {
        if now.saturating_duration_since(*ts) < SESSION_TTL {
            *ts = now;
            return true;
        }
        sessions.remove(sid);
    }
    false
}

async fn insert_new_session(state: &HttpState) -> String {
    let sid = Uuid::new_v4().to_string();
    let now = Instant::now();
    let mut sessions = state.sessions.write().await;
    sessions.retain(|_, ts| now.saturating_duration_since(*ts) < SESSION_TTL);
    if sessions.len() >= MAX_SESSIONS
        && let Some(oldest_key) = sessions
            .iter()
            .min_by_key(|(_, ts)| **ts)
            .map(|(k, _)| k.clone())
    {
        sessions.remove(&oldest_key);
    }
    sessions.insert(sid.clone(), now);
    sid
}

async fn health_handler(State(state): State<Arc<HttpState>>) -> impl IntoResponse {
    let now = Instant::now();
    let sessions = state
        .sessions
        .read()
        .await
        .values()
        .filter(|ts| now.saturating_duration_since(**ts) < SESSION_TTL)
        .count();
    Json(json!({
        "status": "ok",
        "name": "baremcp",
        "version": env!("CARGO_PKG_VERSION"),
        "runtime": "rust",
        "oauth": state.oauth_enabled,
        "streamableSessions": sessions,
        "uptimeSec": state.started_at.elapsed().as_secs()
    }))
}

async fn mcp_get_handler(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if !check_auth(&state, &headers, &uri) {
        return unauthorized_response(&state);
    }
    if !check_origin(&state, &headers) {
        return forbidden_origin_response();
    }
    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

async fn mcp_delete_handler(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if !check_auth(&state, &headers, &uri) {
        return unauthorized_response(&state);
    }
    if !check_origin(&state, &headers) {
        return forbidden_origin_response();
    }
    if let Some(sid) = headers.get(SESSION_HEADER).and_then(|v| v.to_str().ok()) {
        state.sessions.write().await.remove(sid);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn mcp_post_handler(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    uri: Uri,
    body: String,
) -> Response {
    if !check_auth(&state, &headers, &uri) {
        return unauthorized_response(&state);
    }
    if !check_origin(&state, &headers) {
        return forbidden_origin_response();
    }

    let payload: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(JsonRpcResponse::err(
                    Value::Null,
                    -32700,
                    format!("parse error: {e}"),
                )),
            )
                .into_response();
        }
    };

    if let Value::Array(ref items) = payload {
        if items.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(JsonRpcResponse::err(
                    Value::Null,
                    -32600,
                    "invalid request: empty batch",
                )),
            )
                .into_response();
        }
        if items.len() > MAX_BATCH_SIZE {
            return (
                StatusCode::BAD_REQUEST,
                Json(JsonRpcResponse::err(
                    Value::Null,
                    -32600,
                    format!("invalid request: batch size exceeds limit of {MAX_BATCH_SIZE}"),
                )),
            )
                .into_response();
        }
    }

    let incoming_sid = headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let is_pure_initialize = match &payload {
        Value::Array(items) => items.iter().all(is_initialize_value),
        single => is_initialize_value(single),
    };

    let mut validated_sid = false;
    if !is_pure_initialize && let Some(ref sid) = incoming_sid {
        if !validate_and_touch_session(&state, sid).await {
            return session_not_found_response();
        }
        validated_sid = true;
    }

    let (responses, is_batch, init_succeeded) = match payload {
        Value::Array(items) => {
            let mut out = Vec::new();
            let mut init_ok = false;
            for item in items {
                match serde_json::from_value::<JsonRpcRequest>(item) {
                    Ok(req) => {
                        let is_init = req.method == "initialize";
                        if let Some(r) = state.server.handle_request(req).await {
                            if is_init && r.result.is_some() && r.error.is_none() {
                                init_ok = true;
                            }
                            out.push(r);
                        }
                    }
                    Err(e) => out.push(JsonRpcResponse::err(
                        Value::Null,
                        -32600,
                        format!("invalid request: {e}"),
                    )),
                }
            }
            (out, true, init_ok)
        }
        single => match serde_json::from_value::<JsonRpcRequest>(single) {
            Ok(req) => {
                let is_init = req.method == "initialize";
                let r = state.server.handle_request(req).await;
                let init_ok = is_init
                    && r.as_ref()
                        .is_some_and(|resp| resp.result.is_some() && resp.error.is_none());
                (r.into_iter().collect(), false, init_ok)
            }
            Err(e) => (
                vec![JsonRpcResponse::err(
                    Value::Null,
                    -32600,
                    format!("invalid request: {e}"),
                )],
                false,
                false,
            ),
        },
    };

    let session_id = if init_succeeded {
        Some(insert_new_session(&state).await)
    } else if validated_sid {
        incoming_sid
    } else {
        None
    };

    let mut resp = if responses.is_empty() {
        StatusCode::ACCEPTED.into_response()
    } else if is_batch {
        (StatusCode::OK, Json(responses)).into_response()
    } else if let Some(first) = responses.into_iter().next() {
        (StatusCode::OK, Json(first)).into_response()
    } else {
        StatusCode::ACCEPTED.into_response()
    };

    if let Some(sid) = session_id
        && let Ok(val) = HeaderValue::from_str(&sid)
    {
        resp.headers_mut()
            .insert(HeaderName::from_static(SESSION_HEADER), val);
    }

    resp
}
