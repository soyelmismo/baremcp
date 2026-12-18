use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::OnceLock;

use axum::Json;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::super::keys::KeyScope;
use super::super::model::{ExchangeError, now_ms};
use super::super::store;
use super::{
    ExchangeHttpState, MAX_COOKIE_SESSIONS, MEMBER_TOKEN_HEADER, SESSION_COOKIE_NAME,
    SESSION_COOKIE_TTL_SECS,
};
use crate::oauth::{constant_time_eq, extract_request_token};
use crate::transport::session::{extract_origin, is_loopback_origin};

pub(super) const UI_HTML: &str = include_str!("../ui.html");
pub(super) const GATE_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in</title>
<style>
  *{box-sizing:border-box}
  html,body{margin:0;height:100%;background:#0d1117;color:#e6edf3;font:14px/1.4 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;display:flex;align-items:center;justify-content:center}
  form{width:100%;max-width:320px;padding:20px;background:#161b22;border:1px solid #2b323c;border-radius:10px;display:flex;flex-direction:column;gap:10px}
  input{width:100%;background:#0d1117;color:#e6edf3;border:1px solid #2b323c;border-radius:7px;padding:9px 11px;outline:none}
  input:focus{border-color:#58a6ff}
  button{background:#58a6ff;color:#09111a;border:0;border-radius:7px;padding:9px;font-weight:600;cursor:pointer}
  #e{color:#f85149;font-size:12px;min-height:16px}
</style>
</head>
<body>
<form id="f">
  <input id="t" type="password" autocomplete="current-password" required autofocus placeholder="Access key">
  <button type="submit">Continue</button>
  <div id="e"></div>
</form>
<script>
document.getElementById("f").onsubmit=async(ev)=>{
  ev.preventDefault();
  const e=document.getElementById("e");e.textContent="";
  const r=await fetch("/exchange/api/auth",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify({token:document.getElementById("t").value})});
  if(r.ok){location.reload();}else if(r.status===429){e.textContent="Too many attempts. Wait a minute and try again.";}else{e.textContent="Unauthorized";}
};
</script>
</body>
</html>"#;

fn base64_std_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn build_script_hash_csp(html: &str) -> String {
    let mut hashes = Vec::new();
    let mut rest = html;
    while let Some(start_idx) = rest.find("<script>") {
        let after_open = &rest[start_idx + "<script>".len()..];
        let Some(end_idx) = after_open.find("</script>") else {
            break;
        };
        let body = &after_open[..end_idx];
        let digest = Sha256::digest(body.as_bytes());
        hashes.push(format!("'sha256-{}'", base64_std_encode(&digest)));
        rest = &after_open[end_idx + "</script>".len()..];
    }
    let script_src = if hashes.is_empty() {
        "'none'".to_string()
    } else {
        hashes.join(" ")
    };
    format!(
        "default-src 'none'; script-src {script_src}; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
}

pub(super) fn ui_csp() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| build_script_hash_csp(UI_HTML)).as_str()
}

pub(super) fn gate_csp() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| build_script_hash_csp(GATE_HTML))
        .as_str()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AuthKind {
    Cookie,
    Token,
    AgentKey { key_id: String },
    Open,
}

impl AuthKind {
    pub(super) fn agent_key_id(&self) -> Option<&str> {
        match self {
            Self::AgentKey { key_id } => Some(key_id.as_str()),
            Self::Cookie | Self::Token | Self::Open => None,
        }
    }

    pub(super) fn is_bearer(&self) -> bool {
        matches!(self, Self::Token | Self::AgentKey { .. })
    }
}

fn origin_matches_host(origin: &str, headers: &HeaderMap, require_https: bool) -> bool {
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| !h.is_empty() && !h.contains(['/', '?', '#', '@']))
    else {
        return false;
    };
    let Some(norm_origin) = extract_origin(origin) else {
        return false;
    };
    let lower_host = host.to_ascii_lowercase();
    if require_https {
        norm_origin == format!("https://{lower_host}")
    } else {
        norm_origin == format!("https://{lower_host}")
            || norm_origin == format!("http://{lower_host}")
    }
}

pub(super) fn is_https_request(
    state: &ExchangeHttpState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> bool {
    if state.secure_cookie {
        return true;
    }
    if peer.is_some_and(|addr| !addr.ip().is_loopback()) {
        return false;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .next()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
        })
}

pub(super) fn is_allowed_exchange_origin(
    state: &ExchangeHttpState,
    headers: &HeaderMap,
    auth: Option<&AuthKind>,
) -> bool {
    if !auth.is_some_and(AuthKind::is_bearer)
        && headers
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
    if let Some(ref public_origin) = state.public_origin {
        if trimmed.eq_ignore_ascii_case(public_origin) {
            return true;
        }
        return !state.secure_cookie
            && is_loopback_origin(public_origin)
            && is_loopback_origin(trimmed);
    }
    if !state.secure_cookie && is_loopback_origin(trimmed) {
        return true;
    }
    origin_matches_host(trimmed, headers, state.secure_cookie)
}

fn hash_session_cookie(raw_cookie: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"baremcp-exchange-session-v2:");
    hasher.update(raw_cookie.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn persist_cookie_sessions(state: &ExchangeHttpState, snapshot: &HashMap<String, u64>) {
    if let Some(dir) = state.hub.store_dir() {
        let _ = store::save_cookie_sessions(dir, snapshot);
    }
}

pub(super) fn issue_session_cookie(state: &ExchangeHttpState) -> String {
    let raw = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let key = hash_session_cookie(&raw);
    let now = now_ms();
    let exp = now.saturating_add(SESSION_COOKIE_TTL_SECS.saturating_mul(1000));
    let snapshot = if let Ok(mut map) = state.cookie_sessions.lock() {
        map.retain(|_, &mut v| v > now);
        while map.len() >= MAX_COOKIE_SESSIONS {
            if let Some(oldest_key) = map.iter().min_by_key(|(_, v)| *v).map(|(k, _)| k.clone()) {
                map.remove(&oldest_key);
            } else {
                break;
            }
        }
        map.insert(key, exp);
        Some(map.clone())
    } else {
        None
    };
    if let Some(snap) = snapshot {
        persist_cookie_sessions(state, &snap);
    }
    raw
}

fn verify_session_cookie(state: &ExchangeHttpState, raw_cookie: &str) -> bool {
    let key = hash_session_cookie(raw_cookie);
    let now = now_ms();
    let (valid, snapshot) = {
        let Ok(mut map) = state.cookie_sessions.lock() else {
            return false;
        };
        match map.get(&key).copied() {
            Some(exp) if exp > now => (true, None),
            Some(_) => {
                map.remove(&key);
                (false, Some(map.clone()))
            }
            None => (false, None),
        }
    };
    if let Some(snap) = snapshot {
        persist_cookie_sessions(state, &snap);
    }
    valid
}

pub(super) fn revoke_session_cookie(state: &ExchangeHttpState, raw_cookie: &str) {
    let key = hash_session_cookie(raw_cookie);
    let snapshot = if let Ok(mut map) = state.cookie_sessions.lock() {
        if map.remove(&key).is_some() {
            Some(map.clone())
        } else {
            None
        }
    } else {
        None
    };
    if let Some(snap) = snapshot {
        persist_cookie_sessions(state, &snap);
    }
}

pub(super) async fn with_api_security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert_with(|| HeaderValue::from_static("no-store"));
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    resp
}

pub(super) fn extract_cookie(headers: &HeaderMap, name: &str) -> Vec<String> {
    let mut values = Vec::new();
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
                && !v.trim().is_empty()
            {
                values.push(v.trim().to_string());
            }
        }
    }
    values
}

pub(super) fn extract_member_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(MEMBER_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(super) fn resolve_member_token(
    body_token: Option<String>,
    headers: &HeaderMap,
) -> Option<String> {
    body_token
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .or_else(|| extract_member_token(headers))
}

pub(super) fn authenticate(
    state: &ExchangeHttpState,
    headers: &HeaderMap,
    _uri: &Uri,
) -> Option<AuthKind> {
    let Some(expected) = state.token.as_deref() else {
        return Some(AuthKind::Open);
    };
    if expected.trim().is_empty() {
        return None;
    }
    if let Some(provided) = extract_request_token(headers) {
        if constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            return Some(AuthKind::Token);
        }
        if let Some(agent_key) = state.hub.authenticate_agent_key(&provided)
            && agent_key.has_scope(KeyScope::Exchange)
        {
            return Some(AuthKind::AgentKey {
                key_id: agent_key.id,
            });
        }
    }
    if extract_cookie(headers, SESSION_COOKIE_NAME)
        .into_iter()
        .any(|cookie| verify_session_cookie(state, &cookie))
    {
        return Some(AuthKind::Cookie);
    }
    None
}

#[derive(Debug, Clone, Copy)]
pub(super) enum AccessRejection {
    Unauthorized,
    ForbiddenOrigin,
}

impl AccessRejection {
    pub(super) fn into_response(self) -> Response {
        match self {
            Self::Unauthorized => unauthorized(),
            Self::ForbiddenOrigin => forbidden_origin(),
        }
    }
}

pub(super) fn check_api_access(
    state: &ExchangeHttpState,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<AuthKind, AccessRejection> {
    let Some(auth) = authenticate(state, headers, uri) else {
        return Err(AccessRejection::Unauthorized);
    };
    if !is_allowed_exchange_origin(state, headers, Some(&auth)) {
        return Err(AccessRejection::ForbiddenOrigin);
    }
    Ok(auth)
}

pub(super) fn is_admin_caller(auth: &AuthKind) -> bool {
    matches!(auth, AuthKind::Cookie | AuthKind::Open)
}

pub(super) fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "unauthorized"
        })),
    )
        .into_response()
}

pub(super) fn forbidden_origin() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "forbidden_origin",
            "message": "Cross-origin request rejected"
        })),
    )
        .into_response()
}

pub(super) fn err_response(err: ExchangeError) -> Response {
    let status = match &err {
        ExchangeError::InvalidParams(_) => StatusCode::BAD_REQUEST,
        ExchangeError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
        ExchangeError::Conflict(_) => StatusCode::CONFLICT,
        ExchangeError::Forbidden(_) => StatusCode::FORBIDDEN,
        ExchangeError::NotFound(_) => StatusCode::NOT_FOUND,
        ExchangeError::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
        ExchangeError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}
