use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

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

#[derive(Debug, Clone, Default)]
pub struct HttpConfig {
    pub token: Option<String>,
    pub public_url: Option<String>,
}

struct HttpState {
    server: Arc<McpServer>,
    sessions: RwLock<HashSet<String>>,
    token: Option<String>,
    public_url: Option<String>,
    oauth_enabled: bool,
    started_at: Instant,
}

pub fn build_router(server: Arc<McpServer>, cfg: HttpConfig) -> Router {
    let oauth_router = match (&cfg.token, &cfg.public_url) {
        (Some(token), Some(public_url)) if !token.is_empty() && !public_url.trim().is_empty() => {
            Some(oauth_routes(OAuthConfig {
                token: token.clone(),
                public_url: public_url.clone(),
            }))
        }
        _ => None,
    };

    let state = Arc::new(HttpState {
        server,
        sessions: RwLock::new(HashSet::new()),
        token: cfg.token,
        public_url: cfg.public_url,
        oauth_enabled: oauth_router.is_some(),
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
    let oauth_active = cfg.token.is_some() && cfg.public_url.is_some();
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
    let Some(provided) = extract_request_token(headers, uri.query()) else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected.as_bytes())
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

async fn health_handler(State(state): State<Arc<HttpState>>) -> impl IntoResponse {
    let sessions = state.sessions.read().await.len();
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

async fn mcp_get_handler() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}

async fn mcp_delete_handler(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if !check_auth(&state, &headers, &uri) {
        return unauthorized_response(&state);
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

    let incoming_sid = headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let (responses, is_batch, initialized) = match payload {
        Value::Array(items) => {
            let mut out = Vec::new();
            let mut init_seen = false;
            for item in items {
                match serde_json::from_value::<JsonRpcRequest>(item) {
                    Ok(req) => {
                        if req.method == "initialize" {
                            init_seen = true;
                        }
                        if let Some(r) = state.server.handle_request(req).await {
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
            (out, true, init_seen)
        }
        single => match serde_json::from_value::<JsonRpcRequest>(single) {
            Ok(req) => {
                let init_seen = req.method == "initialize";
                let r = state.server.handle_request(req).await;
                (r.into_iter().collect(), false, init_seen)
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

    let session_id = if initialized {
        let sid = incoming_sid.unwrap_or_else(|| Uuid::new_v4().to_string());
        state.sessions.write().await.insert(sid.clone());
        Some(sid)
    } else {
        incoming_sid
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
