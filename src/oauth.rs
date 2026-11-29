use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use uuid::Uuid;

const CODE_TTL: Duration = Duration::from_secs(600);
const TOKEN_TTL_SECS: u64 = 315_360_000;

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
    code_challenge: String,
    code_challenge_method: String,
    expires_at: Instant,
}

struct OAuthState {
    issuer: String,
    token: String,
    codes: RwLock<HashMap<String, AuthCode>>,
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

pub fn verify_pkce(verifier: &str, challenge: &str, method: &str) -> bool {
    if challenge.is_empty() {
        return true;
    }
    if method.eq_ignore_ascii_case("S256") {
        let digest = Sha256::digest(verifier.as_bytes());
        let computed = base64url_encode(&digest);
        constant_time_eq(computed.as_bytes(), challenge.as_bytes())
    } else {
        constant_time_eq(verifier.as_bytes(), challenge.as_bytes())
    }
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
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    trimmed.starts_with("https://")
        || trimmed.starts_with("http://localhost")
        || trimmed.starts_with("http://127.0.0.1")
        || trimmed.starts_with("http://[::1]")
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
            "code_challenge_methods_supported": ["S256", "plain"],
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

async fn register_handler(body: String) -> Response {
    let payload: RegisterPayload = serde_json::from_str(&body).unwrap_or_default();
    let name = payload
        .client_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "MCP Client".to_string());

    no_store_json(
        StatusCode::CREATED,
        json!({
            "client_id": format!("mcp_{}", random_hex()),
            "client_secret": format!("{}{}", random_hex(), random_hex()),
            "client_name": name,
            "redirect_uris": payload.redirect_uris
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
    #[serde(default)]
    approve: Option<String>,
}

async fn authorize_get_handler(
    State(state): State<Arc<OAuthState>>,
    Query(params): Query<AuthorizeParams>,
    uri: axum::http::Uri,
) -> Response {
    let Some(redirect_uri) = params.redirect_uri.as_deref() else {
        return (StatusCode::BAD_REQUEST, "Missing redirect_uri").into_response();
    };
    if !is_safe_redirect_uri(redirect_uri) {
        return (StatusCode::BAD_REQUEST, "Invalid redirect_uri").into_response();
    }

    if params.approve.as_deref() == Some("1") {
        return issue_auth_code(&state, &params, redirect_uri).await;
    }

    let client_id = params
        .client_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("mcp-client");
    let raw_query = uri.query().unwrap_or("");
    let approve_url = if raw_query.is_empty() {
        "/oauth/authorize?approve=1".to_string()
    } else {
        format!("/oauth/authorize?{raw_query}&approve=1")
    };

    let escaped_client = html_escape(client_id);
    let escaped_issuer = html_escape(&state.issuer);
    let escaped_approve = html_escape(&approve_url);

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
    p {{ font-size: 14px; color: #94a3b8; line-height: 1.5; margin: 0 0 24px 0; }}
    .badge {{ display: inline-block; background: #334155; color: #e2e8f0; font-size: 12px; padding: 4px 8px; border-radius: 4px; margin-bottom: 16px; font-family: monospace; }}
    .btn {{ display: block; width: 100%; box-sizing: border-box; text-align: center; background: #0284c7; color: #fff; padding: 12px; border-radius: 8px; font-size: 15px; font-weight: 600; text-decoration: none; }}
    .btn:hover {{ background: #0369a1; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">Client: {escaped_client}</div>
    <h1>Authorize Connection</h1>
    <p>Grant MCP access to <strong>{escaped_issuer}</strong>?</p>
    <a href="{escaped_approve}" class="btn">Approve and Connect</a>
  </div>
</body>
</html>"#
    );

    Html(html).into_response()
}

async fn authorize_post_handler(
    State(state): State<Arc<OAuthState>>,
    Query(params): Query<AuthorizeParams>,
) -> Response {
    let Some(redirect_uri) = params.redirect_uri.as_deref() else {
        return (StatusCode::BAD_REQUEST, "Missing redirect_uri").into_response();
    };
    if !is_safe_redirect_uri(redirect_uri) {
        return (StatusCode::BAD_REQUEST, "Invalid redirect_uri").into_response();
    }
    issue_auth_code(&state, &params, redirect_uri).await
}

async fn issue_auth_code(
    state: &OAuthState,
    params: &AuthorizeParams,
    redirect_uri: &str,
) -> Response {
    let code = format!("code_{}", random_hex());
    let method = params
        .code_challenge_method
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("plain")
        .to_string();
    let challenge = params.code_challenge.clone().unwrap_or_default();

    let now = Instant::now();
    {
        let mut codes = state.codes.write().await;
        codes.retain(|_, v| v.expires_at > now);
        codes.insert(
            code.clone(),
            AuthCode {
                code_challenge: challenge,
                code_challenge_method: method,
                expires_at: now + CODE_TTL,
            },
        );
    }

    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut target = format!("{redirect_uri}{sep}code={code}");
    if let Some(st) = params.state.as_deref().filter(|s| !s.is_empty()) {
        target.push_str("&state=");
        target.push_str(&percent_encode(st));
    }

    Redirect::to(&target).into_response()
}

#[derive(Debug, Default, Deserialize)]
struct TokenParams {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    code_verifier: String,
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

        return no_store_json(
            StatusCode::OK,
            json!({
                "access_token": state.token,
                "token_type": "Bearer",
                "expires_in": TOKEN_TTL_SECS,
                "refresh_token": format!("ref_{}", random_hex())
            }),
        );
    }

    if params.grant_type == "refresh_token" {
        return no_store_json(
            StatusCode::OK,
            json!({
                "access_token": state.token,
                "token_type": "Bearer",
                "expires_in": TOKEN_TTL_SECS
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
