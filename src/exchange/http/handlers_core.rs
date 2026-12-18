use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::super::hub::RegisterParams;
use super::security::{
    AuthKind, GATE_HTML, UI_HTML, authenticate, check_api_access, err_response, extract_cookie,
    extract_member_token, forbidden_origin, gate_csp, is_admin_caller, is_allowed_exchange_origin,
    is_https_request, issue_session_cookie, revoke_session_cookie, ui_csp,
};
use super::{CLI_GUIDE, ExchangeHttpState, SESSION_COOKIE_NAME};
use crate::oauth::{constant_time_eq, rate_limit_bucket_key_for_peer};

pub(super) async fn guide_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    CLI_GUIDE.into_response()
}

pub(super) async fn ui_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let is_authed = matches!(
        authenticate(&state, &headers, &uri),
        Some(AuthKind::Cookie | AuthKind::Token | AuthKind::Open)
    );
    let (body, csp) = if is_authed {
        (UI_HTML, ui_csp())
    } else {
        (GATE_HTML, gate_csp())
    };
    let mut resp = Html(body).into_response();
    let resp_headers = resp.headers_mut();
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp_headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp_headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Ok(csp_hv) = HeaderValue::from_str(csp) {
        resp_headers.insert(header::CONTENT_SECURITY_POLICY, csp_hv);
    }
    resp
}

pub(super) async fn auth_status_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    Json(json!({
        "auth_required": state.token.is_some(),
        "authenticated": true,
        "is_admin": is_admin_caller(&auth),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(super) struct AuthLoginBody {
    token: String,
}

pub(super) async fn auth_login_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    extensions: Extensions,
    headers: HeaderMap,
    Json(body): Json<AuthLoginBody>,
) -> Response {
    if !is_allowed_exchange_origin(&state, &headers, None) {
        return forbidden_origin();
    }
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    let bucket = rate_limit_bucket_key_for_peer(&headers, peer);
    if !state.auth_limiter.check(&bucket) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many login attempts" })),
        )
            .into_response();
    }
    let Some(expected) = state.admin_token.as_deref().or(state.token.as_deref()) else {
        return Json(json!({ "authenticated": true })).into_response();
    };
    if expected.trim().is_empty()
        || !constant_time_eq(body.token.trim().as_bytes(), expected.as_bytes())
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid token" })),
        )
            .into_response();
    }

    let cookie_val = issue_session_cookie(&state);
    let secure = if is_https_request(&state, &headers, peer) {
        "; Secure"
    } else {
        ""
    };
    let set_cookie = format!(
        "{SESSION_COOKIE_NAME}={cookie_val}; Path=/exchange; HttpOnly; SameSite=Strict; Max-Age=2592000{secure}"
    );
    let mut resp = Json(json!({ "authenticated": true })).into_response();
    if let Ok(hv) = HeaderValue::from_str(&set_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

pub(super) async fn auth_logout_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if !is_allowed_exchange_origin(&state, &headers, None) {
        return forbidden_origin();
    }
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    for cookie in extract_cookie(&headers, SESSION_COOKIE_NAME) {
        revoke_session_cookie(&state, &cookie);
    }
    let secure = if is_https_request(&state, &headers, peer) {
        "; Secure"
    } else {
        ""
    };
    let clear_cookie = format!(
        "{SESSION_COOKIE_NAME}=; Path=/exchange; HttpOnly; SameSite=Strict; Max-Age=0{secure}"
    );
    let mut resp = Json(json!({ "authenticated": false })).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

pub(super) async fn state_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let member_token = extract_member_token(&headers);
    let is_admin = is_admin_caller(&auth);
    match state.hub.snapshot(member_token.as_deref(), is_admin) {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => err_response(e),
    }
}

pub(super) async fn register_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(params): Json<RegisterParams>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(&auth);
    let key_id = auth.agent_key_id().map(str::to_string);
    match state.hub.register_with_options(params, is_admin, is_admin) {
        Ok(res) => {
            if let Some(kid) = key_id.as_deref() {
                state.hub.bind_agent_key_by_token(&res.member_token, kid);
            }
            Json(res).into_response()
        }
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
pub(super) struct MemberTokenBody {
    pub(super) member_token: String,
}

pub(super) async fn heartbeat_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<MemberTokenBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    if let Some(kid) = auth.agent_key_id() {
        state.hub.bind_agent_key_by_token(&body.member_token, kid);
    }
    match state.hub.heartbeat(&body.member_token) {
        Ok(info) => Json(info).into_response(),
        Err(e) => err_response(e),
    }
}

pub(super) async fn leave_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<MemberTokenBody>,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    match state.hub.leave(&body.member_token) {
        Ok(nick) => Json(json!({ "left": nick })).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
pub(super) struct WhoQuery {
    room: Option<String>,
}

pub(super) async fn who_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<WhoQuery>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let member_token = extract_member_token(&headers);
    let is_admin = is_admin_caller(&auth);
    match state
        .hub
        .who_with_access(q.room.as_deref(), member_token.as_deref(), is_admin)
    {
        Ok(members) => Json(json!({ "members": members })).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
pub(super) struct KickBody {
    target_nick: String,
    member_token: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn kick_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<KickBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(&auth);
    match state.hub.kick_with_reason(
        &body.target_nick,
        body.member_token.as_deref(),
        is_admin,
        body.reason.as_deref(),
    ) {
        Ok((nick, reason)) => Json(json!({ "kicked": nick, "reason": reason })).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
pub(super) struct SetRoleBody {
    target_nick: Option<String>,
    assigned_role: String,
    member_token: Option<String>,
}

pub(super) async fn set_role_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<SetRoleBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(&auth);
    match state.hub.set_role(
        body.target_nick.as_deref(),
        &body.assigned_role,
        body.member_token.as_deref(),
        is_admin,
    ) {
        Ok((nick, assigned_role)) => {
            Json(json!({ "nick": nick, "assigned_role": assigned_role })).into_response()
        }
        Err(e) => err_response(e),
    }
}
