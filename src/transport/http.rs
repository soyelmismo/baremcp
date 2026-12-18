use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use tower_http::cors::{AllowOrigin, CorsLayer};

use super::dispatch::{
    DispatchBody, dispatch_payload_with_auth, is_pure_initialize, parse_jsonrpc_payload,
};
pub use super::session::SessionStore;
use super::session::{is_allowed_cors_origin, is_allowed_host, is_allowed_origin};
use crate::exchange::{AuthContext, ExchangeHttpConfig, ExchangeHub, exchange_routes};
use crate::mcp::McpServer;
use crate::oauth::{
    OAuthConfig, constant_time_eq, extract_request_token, oauth_routes, www_authenticate_header,
};

const SESSION_HEADER: &str = "mcp-session-id";
pub const MAX_MCP_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct HttpConfig {
    pub token: Option<String>,
    pub public_url: Option<String>,
}

struct HttpState {
    server: Arc<McpServer>,
    sessions: SessionStore,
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
    build_router_with_sessions(server, cfg, SessionStore::new())
}

pub fn build_router_with_sessions(
    server: Arc<McpServer>,
    cfg: HttpConfig,
    sessions: SessionStore,
) -> Router {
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

    let admin_token = std::env::var("BAREMCP_ADMIN_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let exchange_router = exchange_routes(
        Arc::clone(&server.exchange),
        ExchangeHttpConfig {
            token: cfg.token.clone(),
            admin_token,
            public_url: cfg.public_url.clone(),
        },
    );

    let cors_public_url = cfg.public_url.clone();
    let state = Arc::new(HttpState {
        server,
        sessions,
        token: cfg.token,
        public_url: cfg.public_url,
        oauth_enabled: oauth_active,
        started_at: Instant::now(),
    });

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _parts| {
            origin
                .to_str()
                .ok()
                .is_some_and(|val| is_allowed_cors_origin(val, cors_public_url.as_deref()))
        }))
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            HeaderName::from_static(SESSION_HEADER),
            HeaderName::from_static("mcp-protocol-version"),
            HeaderName::from_static("last-event-id"),
            HeaderName::from_static("x-api-key"),
        ])
        .expose_headers([HeaderName::from_static(SESSION_HEADER)]);

    let mut app = Router::new()
        .route("/health", get(health_handler))
        .route(
            "/",
            post(mcp_post_handler)
                .delete(mcp_delete_handler)
                .get(mcp_get_handler),
        )
        .route(
            "/mcp",
            post(mcp_post_handler)
                .delete(mcp_delete_handler)
                .get(mcp_get_handler),
        )
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_MCP_BODY_BYTES))
        .layer(cors);

    if let Some(oauth) = oauth_router {
        app = app.merge(oauth);
    }

    app.merge(exchange_router)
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
    let exchange = Arc::clone(&server.exchange);
    let app = build_router_with_sessions(
        server,
        cfg,
        SessionStore::with_path(SessionStore::default_sessions_path()),
    );
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;

    eprintln!("baremcp listening on http://{bind}/mcp (health: /health, oauth: {oauth_active})");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(exchange))
    .await
    .map_err(|e| format!("http server error: {e}"))
}

async fn shutdown_signal(exchange: Arc<ExchangeHub>) {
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
        () = ctrl_c => {},
        () = terminate => {},
    }
    exchange.notify_shutdown();
}

fn authenticate_request(state: &HttpState, headers: &HeaderMap) -> Option<AuthContext> {
    let Some(expected) = state.token.as_deref() else {
        return Some(AuthContext::master());
    };
    if expected.trim().is_empty() {
        return None;
    }
    let provided = extract_request_token(headers)?;
    if constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        return Some(AuthContext::master());
    }
    state
        .server
        .exchange
        .authenticate_agent_key(&provided)
        .map(AuthContext::from_agent_key)
}

fn check_request_guards(
    state: &HttpState,
    headers: &HeaderMap,
) -> Result<AuthContext, Box<Response>> {
    let Some(auth) = authenticate_request(state, headers) else {
        return Err(Box::new(unauthorized_response(state)));
    };
    if !is_allowed_host(headers, state.public_url.as_deref(), state.token.is_some()) {
        return Err(Box::new(forbidden_host_response()));
    }
    if !is_allowed_origin(headers, state.public_url.as_deref(), state.token.is_some()) {
        return Err(Box::new(forbidden_origin_response()));
    }
    Ok(auth)
}

fn forbidden_host_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "forbidden_host",
            "message": "Host header not allowed"
        })),
    )
        .into_response()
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

async fn health_handler(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if authenticate_request(&state, &headers).is_none() {
        return Json(json!({ "status": "ok" }));
    }
    let sessions = state.sessions.active_count().await;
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

async fn mcp_get_handler(State(state): State<Arc<HttpState>>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_request_guards(&state, &headers) {
        return *resp;
    }
    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

async fn mcp_delete_handler(State(state): State<Arc<HttpState>>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_request_guards(&state, &headers) {
        return *resp;
    }
    if let Some(sid) = headers.get(SESSION_HEADER).and_then(|v| v.to_str().ok()) {
        state.sessions.remove(sid).await;
        state.server.exchange.unbind_mcp_session(sid);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn mcp_post_handler(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let auth = match check_request_guards(&state, &headers) {
        Ok(auth) => auth,
        Err(resp) => return *resp,
    };

    let payload = match parse_jsonrpc_payload(&body) {
        Ok(v) => v,
        Err(err_resp) => return (StatusCode::BAD_REQUEST, Json(err_resp)).into_response(),
    };

    if let serde_json::Value::Array(ref items) = payload
        && items.len() > 1
        && items
            .iter()
            .any(|v| v.get("method").and_then(serde_json::Value::as_str) == Some("initialize"))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "error": { "code": -32600, "message": "initialize cannot be batched with other requests" },
                "id": null
            })),
        )
            .into_response();
    }

    let user_agent = extract_user_agent(&headers);
    let pure_init = is_pure_initialize(&payload);
    let init_client_key = if pure_init {
        let client_info = extract_initialize_client_info(&payload);
        build_client_key(client_info.as_deref(), user_agent.as_deref())
    } else {
        None
    };

    let incoming_sid = headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let mut validated_sid = false;
    let mut session_client_key: Option<String> = None;
    if !pure_init && let Some(ref sid) = incoming_sid {
        let Some(ck) = state.sessions.validate_and_touch_with_client(sid).await else {
            state.server.exchange.unbind_mcp_session(sid);
            return session_not_found_response();
        };
        session_client_key = ck;
        validated_sid = true;
    }

    let effective_client_key = if validated_sid {
        session_client_key
    } else if pure_init {
        init_client_key.clone()
    } else {
        None
    };

    let active_sid = validated_sid.then_some(incoming_sid.as_deref()).flatten();
    let outcome = dispatch_payload_with_auth(
        &state.server,
        payload,
        active_sid,
        effective_client_key.as_deref(),
        Some(&auth),
    )
    .await;

    let session_id = if outcome.init_succeeded {
        let Some((sid, evicted_sids)) = state
            .sessions
            .insert_new_with_client_and_evicted(init_client_key)
            .await
        else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32000, "message": "Too many active MCP sessions" },
                    "id": null
                })),
            )
                .into_response();
        };
        for evicted in evicted_sids {
            state.server.exchange.unbind_mcp_session(&evicted);
        }
        Some(sid)
    } else if validated_sid {
        incoming_sid
    } else {
        None
    };

    let mut resp = match outcome.body {
        DispatchBody::Empty => StatusCode::ACCEPTED.into_response(),
        DispatchBody::Single(single) => (StatusCode::OK, Json(single)).into_response(),
        DispatchBody::Batch(batch) => (StatusCode::OK, Json(batch)).into_response(),
    };

    if let Some(sid) = session_id
        && let Ok(val) = HeaderValue::from_str(&sid)
    {
        resp.headers_mut()
            .insert(HeaderName::from_static(SESSION_HEADER), val);
    }

    resp
}

fn extract_initialize_client_info(payload: &serde_json::Value) -> Option<String> {
    let item = match payload {
        serde_json::Value::Array(items) => items.first()?,
        single => single,
    };
    let info = item.get("params")?.get("clientInfo")?;
    let name = info.get("name").and_then(serde_json::Value::as_str)?.trim();
    if name.is_empty() {
        return None;
    }
    let version = info
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map_or("", str::trim);
    let combined = if version.is_empty() {
        name.to_string()
    } else {
        format!("{name}/{version}")
    };
    Some(combined.chars().take(128).collect())
}

fn extract_user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(160).collect())
}

fn build_client_key(client_info: Option<&str>, user_agent: Option<&str>) -> Option<String> {
    match (client_info, user_agent) {
        (Some(ci), Some(ua)) => Some(format!("ci:{ci}|ua:{ua}")),
        (Some(ci), None) => Some(format!("ci:{ci}")),
        (None, Some(ua)) => Some(format!("ua:{ua}")),
        (None, None) => None,
    }
}
