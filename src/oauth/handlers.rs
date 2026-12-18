use std::sync::Arc;

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, State};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use super::crypto::{
    constant_time_eq, html_escape, is_safe_redirect_uri, is_valid_pkce_token, percent_decode,
    percent_encode, rate_limit_bucket_key_for_peer, verify_pkce,
};
use crate::transport::session::{extract_origin, is_loopback_origin};

use super::state::{
    CsrfEntry, MAX_CLIENT_ID_LEN, MAX_REDIRECT_URIS_PER_CLIENT, MAX_STATE_LEN, OAuthConfig,
    OAuthState, RefreshRotateError, TOKEN_TTL_SECS,
};

pub fn oauth_routes(cfg: OAuthConfig) -> Router {
    let state = Arc::new(OAuthState::new(cfg));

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
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
}

fn no_store_json(status: StatusCode, body: Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn protected_resource_handler(State(state): State<Arc<OAuthState>>) -> Response {
    let issuer = state.issuer();
    no_store_json(
        StatusCode::OK,
        json!({
            "resource": issuer,
            "authorization_servers": [issuer]
        }),
    )
}

async fn discovery_handler(State(state): State<Arc<OAuthState>>) -> Response {
    let issuer = state.issuer();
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
            "token_endpoint_auth_methods_supported": ["none"]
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

async fn register_handler(
    State(state): State<Arc<OAuthState>>,
    extensions: Extensions,
    headers: HeaderMap,
    body: String,
) -> Response {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    let bucket = rate_limit_bucket_key_for_peer(&headers, peer);
    if !state.allow_register(&bucket) {
        return no_store_json(
            StatusCode::TOO_MANY_REQUESTS,
            json!({
                "error": "temporarily_unavailable",
                "error_description": "Too many client registration requests"
            }),
        );
    }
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
    let Some(client_id) = state.register_client(validated_uris.clone()).await else {
        return no_store_json(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": "temporarily_unavailable",
                "error_description": "Client registry is full"
            }),
        );
    };

    no_store_json(
        StatusCode::CREATED,
        json!({
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": validated_uris,
            "token_endpoint_auth_method": "none"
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
    extensions: Extensions,
    headers: HeaderMap,
    Query(params): Query<AuthorizeParams>,
) -> Response {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    let bucket = rate_limit_bucket_key_for_peer(&headers, peer);
    if !state.allow_authorize(&bucket) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many authorization requests",
        )
            .into_response();
    }
    let Some(redirect_uri) = params.redirect_uri.as_deref().map(str::trim) else {
        return (StatusCode::BAD_REQUEST, "Missing redirect_uri").into_response();
    };
    if !is_safe_redirect_uri(redirect_uri) {
        return (StatusCode::BAD_REQUEST, "Invalid redirect_uri").into_response();
    }

    let Some(client_id) = params
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (StatusCode::BAD_REQUEST, "Missing client_id").into_response();
    };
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

    if !state
        .check_client_redirect_uri(client_id, redirect_uri)
        .await
    {
        return (
            StatusCode::BAD_REQUEST,
            "redirect_uri does not match registered client",
        )
            .into_response();
    }

    let Some(csrf_token) = state
        .create_csrf(
            client_id.to_string(),
            redirect_uri.to_string(),
            params.state.filter(|s| !s.is_empty()),
            code_challenge.to_string(),
        )
        .await
    else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Too many pending requests").into_response();
    };

    let escaped_client = html_escape(client_id);
    let escaped_issuer = html_escape(state.issuer());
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

fn is_allowed_oauth_post_origin(issuer: &str, headers: &HeaderMap) -> bool {
    if headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"))
    {
        return false;
    }
    let Some(raw_origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin) = raw_origin.to_str() else {
        return false;
    };
    let trimmed = origin.trim();
    let issuer_is_https = issuer.trim().starts_with("https://");
    if !issuer_is_https && is_loopback_origin(issuer.trim()) && is_loopback_origin(trimmed) {
        return true;
    }
    if let Some(expected_origin) = extract_origin(issuer)
        && trimmed.eq_ignore_ascii_case(&expected_origin)
    {
        return true;
    }
    false
}

async fn authorize_post_handler(
    State(state): State<Arc<OAuthState>>,
    extensions: Extensions,
    headers: HeaderMap,
    body: String,
) -> Response {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    let bucket = rate_limit_bucket_key_for_peer(&headers, peer);
    if !state.allow_authorize(&bucket) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many authorization requests",
        )
            .into_response();
    }
    if !is_allowed_oauth_post_origin(state.issuer(), &headers) {
        return (StatusCode::FORBIDDEN, "Cross-origin authorization rejected").into_response();
    }
    let params = parse_authorize_approval_params(&body);
    if params.csrf_token.is_empty() {
        return (StatusCode::BAD_REQUEST, "Missing csrf_token").into_response();
    }

    let Some(entry) = state.consume_csrf(&params.csrf_token).await else {
        return (StatusCode::FORBIDDEN, "Invalid or expired CSRF token").into_response();
    };

    if !constant_time_eq(params.owner_token.as_bytes(), state.token().as_bytes()) {
        return (StatusCode::FORBIDDEN, "Invalid owner token").into_response();
    }

    issue_auth_code(&state, entry).await
}

async fn issue_auth_code(state: &OAuthState, entry: CsrfEntry) -> Response {
    let Some(code) = state.create_auth_code(&entry).await else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Too many pending codes").into_response();
    };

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

async fn token_handler(
    State(state): State<Arc<OAuthState>>,
    extensions: Extensions,
    headers: HeaderMap,
    body: String,
) -> Response {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    let bucket = rate_limit_bucket_key_for_peer(&headers, peer);
    if !state.allow_token(&bucket) {
        return no_store_json(
            StatusCode::TOO_MANY_REQUESTS,
            json!({
                "error": "temporarily_unavailable",
                "error_description": "Too many token requests"
            }),
        );
    }
    let params = parse_token_params(&body);

    if params.grant_type == "authorization_code" {
        let Some(stored) = state.consume_auth_code(&params.code).await else {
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

        let Some(refresh_token) = state.create_refresh_token(stored.client_id).await else {
            return no_store_json(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({
                    "error": "temporarily_unavailable",
                    "error_description": "Refresh token store is full"
                }),
            );
        };

        return no_store_json(
            StatusCode::OK,
            json!({
                "access_token": state.token(),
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

        match state
            .rotate_refresh_token(&params.refresh_token, &params.client_id)
            .await
        {
            Ok(rotated) => {
                return no_store_json(
                    StatusCode::OK,
                    json!({
                        "access_token": state.token(),
                        "token_type": "Bearer",
                        "expires_in": TOKEN_TTL_SECS,
                        "refresh_token": rotated
                    }),
                );
            }
            Err(RefreshRotateError::InvalidOrExpired) => {
                return no_store_json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_grant",
                        "error_description": "Refresh token invalid or expired"
                    }),
                );
            }
            Err(RefreshRotateError::ClientMismatch) => {
                return no_store_json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_grant",
                        "error_description": "Client mismatch for refresh_token"
                    }),
                );
            }
            Err(RefreshRotateError::StoreFull) => {
                return no_store_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({
                        "error": "temporarily_unavailable",
                        "error_description": "Refresh token store is full"
                    }),
                );
            }
        }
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
