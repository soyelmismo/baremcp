use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use uuid::Uuid;

const CODE_TTL: Duration = Duration::from_secs(600);
const CSRF_TTL: Duration = Duration::from_secs(600);
const CLIENT_TTL: Duration = Duration::from_secs(86_400);
const REFRESH_TOKEN_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const TOKEN_TTL_SECS: u64 = 315_360_000;

const MAX_PENDING_CODES: usize = 1024;
const MAX_CSRF_TOKENS: usize = 1024;
const MAX_REFRESH_TOKENS: usize = 1024;
const MAX_CLIENTS: usize = 1024;
const MAX_REDIRECT_URIS_PER_CLIENT: usize = 16;
const MAX_REDIRECT_URI_LEN: usize = 2048;
const MAX_CLIENT_ID_LEN: usize = 256;
const MAX_STATE_LEN: usize = 512;

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub token: String,
    pub public_url: String,
}

impl OAuthConfig {
    pub fn normalized_issuer(&self) -> String {
        self.public_url.trim_end_matches('/').to_string()
    }
}

#[derive(Debug, Clone)]
struct AuthCode {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct CsrfEntry {
    client_id: String,
    redirect_uri: String,
    state: Option<String>,
    code_challenge: String,
    code_challenge_method: String,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct RefreshTokenEntry {
    client_id: String,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct ClientEntry {
    redirect_uris: Vec<String>,
    expires_at: Instant,
}

struct OAuthState {
    issuer: String,
    token: String,
    codes: RwLock<HashMap<String, AuthCode>>,
    csrf_tokens: RwLock<HashMap<String, CsrfEntry>>,
    refresh_tokens: RwLock<HashMap<String, RefreshTokenEntry>>,
    clients: RwLock<HashMap<String, ClientEntry>>,
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

fn is_valid_pkce_token(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

pub fn verify_pkce(verifier: &str, challenge: &str, method: &str) -> bool {
    if !method.eq_ignore_ascii_case("S256")
        || !is_valid_pkce_token(verifier)
        || !is_valid_pkce_token(challenge)
    {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    let computed = base64url_encode(&digest);
    constant_time_eq(computed.as_bytes(), challenge.as_bytes())
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn is_safe_redirect_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_REDIRECT_URI_LEN
        || trimmed.chars().any(char::is_control)
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains('\\')
    {
        return false;
    }

    let Ok(parsed) = trimmed.parse::<Uri>() else {
        return false;
    };
    let Some(scheme) = parsed.scheme_str() else {
        return false;
    };
    let Some(authority) = parsed.authority() else {
        return false;
    };
    if authority.as_str().contains('@') {
        return false;
    }

    let host = authority.host();
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return false;
    }

    if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        matches!(host, "localhost" | "127.0.0.1" | "[::1]")
    } else {
        false
    }
}

pub fn extract_request_token(headers: &HeaderMap, query: Option<&str>) -> Option<String> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth.trim();
        if let Some(bearer) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            return Some(bearer.trim().to_string());
        }
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    if let Some(key) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let trimmed = key.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && (k == "token" || k == "api_key")
                && !v.is_empty()
            {
                return Some(percent_decode(v));
            }
        }
    }

    None
}

pub fn www_authenticate_header(public_url: Option<&str>) -> String {
    match public_url.map(|u| u.trim_end_matches('/')) {
        Some(issuer) if !issuer.is_empty() => {
            let realm = issuer
                .strip_prefix("https://")
                .or_else(|| issuer.strip_prefix("http://"))
                .and_then(|rest| rest.split('/').next())
                .unwrap_or("baremcp");
            format!(
                "Bearer realm=\"{realm}\", resource_metadata=\"{issuer}/.well-known/oauth-protected-resource\""
            )
        }
        _ => "Bearer realm=\"baremcp\"".to_string(),
    }
}

pub fn oauth_routes(cfg: OAuthConfig) -> Router {
    let state = Arc::new(OAuthState {
        issuer: cfg.normalized_issuer(),
        token: cfg.token,
        codes: RwLock::new(HashMap::new()),
        csrf_tokens: RwLock::new(HashMap::new()),
        refresh_tokens: RwLock::new(HashMap::new()),
        clients: RwLock::new(HashMap::new()),
    });

    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_handler),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(discovery_handler),
        )
        .route("/.well-known/openid-configuration", get(discovery_handler))
        .route("/oauth/register", post(register_handler))
        .route(
            "/oauth/authorize",
            get(authorize_get_handler).post(authorize_post_handler),
        )
        .route("/oauth/token", post(token_handler))
        .with_state(state)
}

fn no_store_json(status: StatusCode, body: Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn protected_resource_handler(State(state): State<Arc<OAuthState>>) -> Response {
    no_store_json(
        StatusCode::OK,
        json!({
            "resource": state.issuer,
            "authorization_servers": [state.issuer]
        }),
    )
}

async fn discovery_handler(State(state): State<Arc<OAuthState>>) -> Response {
    let issuer = &state.issuer;
    no_store_json(
        StatusCode::OK,
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/oauth/authorize"),
            "token_endpoint": format!("{issuer}/oauth/token"),
            "registration_endpoint": format!("{issuer}/oauth/register"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"]
        }),
    )
}

#[derive(Debug, Default, Deserialize)]
struct RegisterPayload {
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
}

async fn register_handler(State(state): State<Arc<OAuthState>>, body: String) -> Response {
    let Ok(payload) = serde_json::from_str::<RegisterPayload>(&body) else {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_client_metadata",
                "error_description": "Invalid JSON payload"
            }),
        );
    };
    if payload.redirect_uris.is_empty()
        || payload.redirect_uris.len() > MAX_REDIRECT_URIS_PER_CLIENT
    {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_client_metadata",
                "error_description": "redirect_uris must contain between 1 and 16 entries"
            }),
        );
    }

    let mut validated_uris = Vec::with_capacity(payload.redirect_uris.len());
    for uri in &payload.redirect_uris {
        let trimmed = uri.trim();
        if !is_safe_redirect_uri(trimmed) {
            return no_store_json(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "invalid_redirect_uri",
                    "error_description": "One or more redirect_uris are invalid"
                }),
            );
        }
        validated_uris.push(trimmed.to_string());
    }

    let name = payload
        .client_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "MCP Client".to_string());
    let client_id = format!("mcp_{}", random_hex());
    let now = Instant::now();

    {
        let mut clients = state.clients.write().await;
        clients.retain(|_, v| v.expires_at > now);
        while clients.len() >= MAX_CLIENTS {
            let oldest_key = clients
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(k, _)| k.clone());
            if let Some(key) = oldest_key {
                clients.remove(&key);
            } else {
                break;
            }
        }
        clients.insert(
            client_id.clone(),
            ClientEntry {
                redirect_uris: validated_uris.clone(),
                expires_at: now + CLIENT_TTL,
            },
        );
    }

    no_store_json(
        StatusCode::CREATED,
        json!({
            "client_id": client_id,
            "client_secret": format!("{}{}", random_hex(), random_hex()),
            "client_name": name,
            "redirect_uris": validated_uris
        }),
    )
}

#[derive(Debug, Default, Deserialize)]
struct AuthorizeParams {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
}

async fn authorize_get_handler(
    State(state): State<Arc<OAuthState>>,
    Query(params): Query<AuthorizeParams>,
) -> Response {
    let Some(redirect_uri) = params.redirect_uri.as_deref().map(str::trim) else {
        return (StatusCode::BAD_REQUEST, "Missing redirect_uri").into_response();
    };
    if !is_safe_redirect_uri(redirect_uri) {
        return (StatusCode::BAD_REQUEST, "Invalid redirect_uri").into_response();
    }

    let client_id = params
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("mcp-client");
    if client_id.len() > MAX_CLIENT_ID_LEN {
        return (StatusCode::BAD_REQUEST, "Invalid client_id").into_response();
    }

    if let Some(st) = params.state.as_deref()
        && st.len() > MAX_STATE_LEN
    {
        return (StatusCode::BAD_REQUEST, "Invalid state").into_response();
    }

    let Some(code_challenge) = params.code_challenge.as_deref().map(str::trim) else {
        return (StatusCode::BAD_REQUEST, "Missing code_challenge").into_response();
    };
    if !is_valid_pkce_token(code_challenge) {
        return (StatusCode::BAD_REQUEST, "Invalid code_challenge").into_response();
    }
    if params.code_challenge_method.as_deref() != Some("S256") {
        return (
            StatusCode::BAD_REQUEST,
            "code_challenge_method must be S256",
        )
            .into_response();
    }

    let now = Instant::now();
    let mut expired_client = false;
    {
        let clients = state.clients.read().await;
        if let Some(entry) = clients.get(client_id) {
            if entry.expires_at <= now {
                expired_client = true;
            } else if entry.redirect_uris.is_empty()
                || !entry.redirect_uris.iter().any(|u| u == redirect_uri)
            {
                return (
                    StatusCode::BAD_REQUEST,
                    "redirect_uri does not match registered client",
                )
                    .into_response();
            }
        }
    }
    if expired_client {
        let mut clients = state.clients.write().await;
        clients.retain(|_, v| v.expires_at > now);
    }

    let csrf_token = format!("csrf_{}", random_hex());
    {
        let mut csrf_tokens = state.csrf_tokens.write().await;
        csrf_tokens.retain(|_, v| v.expires_at > now);
        if csrf_tokens.len() >= MAX_CSRF_TOKENS {
            return (StatusCode::SERVICE_UNAVAILABLE, "Too many pending requests").into_response();
        }
        csrf_tokens.insert(
            csrf_token.clone(),
            CsrfEntry {
                client_id: client_id.to_string(),
                redirect_uri: redirect_uri.to_string(),
                state: params.state.filter(|s| !s.is_empty()),
                code_challenge: code_challenge.to_string(),
                code_challenge_method: "S256".to_string(),
                expires_at: now + CSRF_TTL,
            },
        );
    }

    let escaped_client = html_escape(client_id);
    let escaped_issuer = html_escape(&state.issuer);
    let escaped_redirect = html_escape(redirect_uri);
    let escaped_csrf = html_escape(&csrf_token);

    let html = format!(
        r#"<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Authorize baremcp</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 32px; max-width: 440px; width: 100%; }}
    h1 {{ font-size: 20px; margin: 0 0 12px 0; color: #38bdf8; }}
    p {{ font-size: 14px; color: #94a3b8; line-height: 1.5; margin: 0 0 20px 0; }}
    .badge {{ display: inline-block; background: #334155; color: #e2e8f0; font-size: 12px; padding: 4px 8px; border-radius: 4px; margin-bottom: 16px; font-family: monospace; }}
    label {{ display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 8px; }}
    input[type="password"] {{ width: 100%; box-sizing: border-box; background: #0f172a; color: #f8fafc; border: 1px solid #475569; border-radius: 8px; padding: 10px 12px; font-size: 14px; margin-bottom: 16px; }}
    .btn {{ display: block; width: 100%; box-sizing: border-box; text-align: center; background: #0284c7; color: #fff; padding: 12px; border: 0; border-radius: 8px; font-size: 15px; font-weight: 600; cursor: pointer; }}
    .btn:hover {{ background: #0369a1; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">Client: {escaped_client}</div>
    <h1>Authorize Connection</h1>
    <p>Grant MCP access to <strong>{escaped_issuer}</strong> and redirect to <code>{escaped_redirect}</code>?</p>
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="csrf_token" value="{escaped_csrf}">
      <label for="owner_token">Owner Access Token</label>
      <input id="owner_token" type="password" name="owner_token" required autocomplete="current-password">
      <button type="submit" class="btn">Approve and Connect</button>
    </form>
  </div>
</body>
</html>"#
    );

    let mut resp = Html(html).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[derive(Debug, Default, Deserialize)]
struct AuthorizeApprovalParams {
    #[serde(default)]
    csrf_token: String,
    #[serde(default)]
    owner_token: String,
}

fn parse_authorize_approval_params(body: &str) -> AuthorizeApprovalParams {
    if let Ok(json_params) = serde_json::from_str::<AuthorizeApprovalParams>(body)
        && (!json_params.csrf_token.is_empty() || !json_params.owner_token.is_empty())
    {
        return json_params;
    }

    let mut params = AuthorizeApprovalParams::default();
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let decoded = percent_decode(v);
            match k {
                "csrf_token" => params.csrf_token = decoded,
                "owner_token" => params.owner_token = decoded,
                _ => {}
            }
        }
    }
    params
}

async fn authorize_post_handler(State(state): State<Arc<OAuthState>>, body: String) -> Response {
    let params = parse_authorize_approval_params(&body);
    if params.csrf_token.is_empty() {
        return (StatusCode::BAD_REQUEST, "Missing csrf_token").into_response();
    }

    let now = Instant::now();
    let entry = {
        let mut csrf_tokens = state.csrf_tokens.write().await;
        csrf_tokens.retain(|_, v| v.expires_at > now);
        csrf_tokens.remove(&params.csrf_token)
    };

    let Some(entry) = entry else {
        return (StatusCode::FORBIDDEN, "Invalid or expired CSRF token").into_response();
    };

    if !constant_time_eq(params.owner_token.as_bytes(), state.token.as_bytes()) {
        return (StatusCode::FORBIDDEN, "Invalid owner token").into_response();
    }

    issue_auth_code(&state, entry).await
}

async fn issue_auth_code(state: &OAuthState, entry: CsrfEntry) -> Response {
    let code = format!("code_{}", random_hex());
    let now = Instant::now();
    {
        let mut codes = state.codes.write().await;
        codes.retain(|_, v| v.expires_at > now);
        if codes.len() >= MAX_PENDING_CODES {
            return (StatusCode::SERVICE_UNAVAILABLE, "Too many pending codes").into_response();
        }
        codes.insert(
            code.clone(),
            AuthCode {
                client_id: entry.client_id,
                redirect_uri: entry.redirect_uri.clone(),
                code_challenge: entry.code_challenge,
                code_challenge_method: entry.code_challenge_method,
                expires_at: now + CODE_TTL,
            },
        );
    }

    let sep = if entry.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut target = format!("{}{sep}code={code}", entry.redirect_uri);
    if let Some(st) = entry.state.as_deref().filter(|s| !s.is_empty()) {
        target.push_str("&state=");
        target.push_str(&percent_encode(st));
    }

    let mut resp = Redirect::to(&target).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[derive(Debug, Default, Deserialize)]
struct TokenParams {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    code_verifier: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    refresh_token: String,
}

async fn token_handler(State(state): State<Arc<OAuthState>>, body: String) -> Response {
    let params = parse_token_params(&body);

    if params.grant_type == "authorization_code" {
        let now = Instant::now();
        let stored = {
            let mut codes = state.codes.write().await;
            codes.retain(|_, v| v.expires_at > now);
            codes.remove(&params.code)
        };

        let Some(stored) = stored else {
            return no_store_json(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "invalid_grant",
                    "error_description": "Code invalid or expired"
                }),
            );
        };

        if params.redirect_uri != stored.redirect_uri || params.client_id != stored.client_id {
            return no_store_json(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "invalid_grant",
                    "error_description": "Client or redirect_uri mismatch"
                }),
            );
        }

        if !verify_pkce(
            &params.code_verifier,
            &stored.code_challenge,
            &stored.code_challenge_method,
        ) {
            return no_store_json(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "invalid_grant",
                    "error_description": "PKCE verification failed"
                }),
            );
        }

        let refresh_token = format!("ref_{}", random_hex());
        {
            let mut refresh_tokens = state.refresh_tokens.write().await;
            refresh_tokens.retain(|_, v| v.expires_at > now);
            if refresh_tokens.len() >= MAX_REFRESH_TOKENS {
                return no_store_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({
                        "error": "temporarily_unavailable",
                        "error_description": "Refresh token store is full"
                    }),
                );
            }
            refresh_tokens.insert(
                refresh_token.clone(),
                RefreshTokenEntry {
                    client_id: stored.client_id,
                    expires_at: now + REFRESH_TOKEN_TTL,
                },
            );
        }

        return no_store_json(
            StatusCode::OK,
            json!({
                "access_token": state.token,
                "token_type": "Bearer",
                "expires_in": TOKEN_TTL_SECS,
                "refresh_token": refresh_token
            }),
        );
    }

    if params.grant_type == "refresh_token" {
        if params.refresh_token.is_empty() {
            return no_store_json(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "invalid_grant",
                    "error_description": "Missing refresh_token"
                }),
            );
        }

        let now = Instant::now();
        let rotated = {
            let mut refresh_tokens = state.refresh_tokens.write().await;
            refresh_tokens.retain(|_, v| v.expires_at > now);
            let Some(entry) = refresh_tokens.remove(&params.refresh_token) else {
                return no_store_json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_grant",
                        "error_description": "Refresh token invalid or expired"
                    }),
                );
            };
            if params.client_id != entry.client_id {
                return no_store_json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_grant",
                        "error_description": "Client mismatch for refresh_token"
                    }),
                );
            }
            if refresh_tokens.len() >= MAX_REFRESH_TOKENS {
                return no_store_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({
                        "error": "temporarily_unavailable",
                        "error_description": "Refresh token store is full"
                    }),
                );
            }
            let next_refresh = format!("ref_{}", random_hex());
            refresh_tokens.insert(
                next_refresh.clone(),
                RefreshTokenEntry {
                    client_id: entry.client_id,
                    expires_at: now + REFRESH_TOKEN_TTL,
                },
            );
            next_refresh
        };

        return no_store_json(
            StatusCode::OK,
            json!({
                "access_token": state.token,
                "token_type": "Bearer",
                "expires_in": TOKEN_TTL_SECS,
                "refresh_token": rotated
            }),
        );
    }

    no_store_json(
        StatusCode::BAD_REQUEST,
        json!({ "error": "unsupported_grant_type" }),
    )
}

fn parse_token_params(body: &str) -> TokenParams {
    if let Ok(json_params) = serde_json::from_str::<TokenParams>(body)
        && !json_params.grant_type.is_empty()
    {
        return json_params;
    }

    let mut params = TokenParams::default();
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let decoded = percent_decode(v);
            match k {
                "grant_type" => params.grant_type = decoded,
                "code" => params.code = decoded,
                "code_verifier" => params.code_verifier = decoded,
                "redirect_uri" => params.redirect_uri = decoded,
                "client_id" => params.client_id = decoded,
                "refresh_token" => params.refresh_token = decoded,
                _ => {}
            }
        }
    }
    params
}

fn random_hex() -> String {
    Uuid::new_v4().simple().to_string()
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
