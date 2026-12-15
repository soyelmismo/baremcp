use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::hub::{
    CreateRoomParams, ExchangeHub, HistoryParams, PollParams, RegisterParams, SearchParams,
    SendParams,
};
use super::model::ExchangeError;
use crate::oauth::{constant_time_eq, extract_request_token};

const SESSION_COOKIE_NAME: &str = "baremcp_exchange_session";
const MEMBER_TOKEN_HEADER: &str = "x-exchange-member-token";
const MAX_EXCHANGE_BODY_BYTES: usize = 64 * 1024;
const UI_HTML: &str = include_str!("ui.html");
const GATE_HTML: &str = r#"<!doctype html>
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
  if(r.ok){location.reload();}else{e.textContent="Unauthorized";}
};
</script>
</body>
</html>"#;

const UI_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

#[derive(Debug, Clone, Default)]
pub struct ExchangeHttpConfig {
    pub token: Option<String>,
    pub public_url: Option<String>,
}

struct ExchangeHttpState {
    hub: Arc<ExchangeHub>,
    token: Option<String>,
    public_origin: Option<String>,
    secure_cookie: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthKind {
    Cookie,
    Token,
    Open,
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

fn origin_matches_host(origin: &str, headers: &HeaderMap) -> bool {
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
    norm_origin == format!("https://{lower_host}") || norm_origin == format!("http://{lower_host}")
}

fn is_https_request(state: &ExchangeHttpState, headers: &HeaderMap) -> bool {
    if state.secure_cookie {
        return true;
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

fn is_allowed_exchange_origin(
    state: &ExchangeHttpState,
    headers: &HeaderMap,
    auth: Option<AuthKind>,
) -> bool {
    if auth != Some(AuthKind::Token)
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
    if is_loopback_origin(trimmed) {
        return true;
    }
    if let Some(ref public_origin) = state.public_origin
        && trimmed.eq_ignore_ascii_case(public_origin)
    {
        return true;
    }
    origin_matches_host(trimmed, headers)
}

pub fn exchange_routes(hub: Arc<ExchangeHub>, cfg: ExchangeHttpConfig) -> Router {
    let public_origin = cfg.public_url.as_deref().and_then(extract_origin);
    let secure_cookie = cfg
        .public_url
        .as_deref()
        .is_some_and(|u| u.trim().starts_with("https://"));
    let state = Arc::new(ExchangeHttpState {
        hub,
        token: cfg.token,
        public_origin,
        secure_cookie,
    });

    Router::new()
        .route("/exchange", get(ui_handler))
        .route("/exchange/", get(ui_handler))
        .route("/exchange/guide", get(guide_handler))
        .route("/exchange/api/auth/status", get(auth_status_handler))
        .route("/exchange/api/auth", post(auth_login_handler))
        .route("/exchange/api/logout", post(auth_logout_handler))
        .route("/exchange/api/state", get(state_handler))
        .route("/exchange/api/register", post(register_handler))
        .route("/exchange/api/heartbeat", post(heartbeat_handler))
        .route("/exchange/api/leave", post(leave_handler))
        .route(
            "/exchange/api/rooms",
            get(rooms_handler).post(create_room_handler),
        )
        .route("/exchange/api/rooms/{room}/join", post(join_room_handler))
        .route("/exchange/api/rooms/{room}/part", post(part_room_handler))
        .route(
            "/exchange/api/rooms/{room}/invite",
            post(invite_room_handler),
        )
        .route(
            "/exchange/api/rooms/{room}/messages",
            get(history_handler).post(send_message_handler),
        )
        .route(
            "/exchange/api/poll",
            get(poll_get_handler).post(poll_post_handler),
        )
        .route("/exchange/api/send_and_poll", post(send_and_poll_handler))
        .route("/exchange/api/who", get(who_handler))
        .route("/exchange/api/kick", post(kick_handler))
        .route("/exchange/api/roles", post(set_role_handler))
        .route("/exchange/api/search", get(search_handler))
        .layer(DefaultBodyLimit::max(MAX_EXCHANGE_BODY_BYTES))
        .with_state(state)
}

fn session_cookie_value(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"baremcp-exchange-session-v1:");
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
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
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn extract_member_token(headers: &HeaderMap, query_token: Option<String>) -> Option<String> {
    if let Some(hdr) = headers
        .get(MEMBER_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(hdr.to_string());
    }
    query_token.filter(|s| !s.trim().is_empty())
}

fn authenticate(state: &ExchangeHttpState, headers: &HeaderMap, uri: &Uri) -> Option<AuthKind> {
    let Some(expected) = state.token.as_deref() else {
        return Some(AuthKind::Open);
    };
    if expected.trim().is_empty() {
        return None;
    }
    if let Some(provided) = extract_request_token(headers, uri.query())
        && constant_time_eq(provided.as_bytes(), expected.as_bytes())
    {
        return Some(AuthKind::Token);
    }
    if let Some(cookie) = extract_cookie(headers, SESSION_COOKIE_NAME) {
        let expected_cookie = session_cookie_value(expected);
        if constant_time_eq(cookie.as_bytes(), expected_cookie.as_bytes()) {
            return Some(AuthKind::Cookie);
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
enum AccessRejection {
    Unauthorized,
    ForbiddenOrigin,
}

impl AccessRejection {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized => unauthorized(),
            Self::ForbiddenOrigin => forbidden_origin(),
        }
    }
}

fn check_api_access(
    state: &ExchangeHttpState,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<AuthKind, AccessRejection> {
    let Some(auth) = authenticate(state, headers, uri) else {
        return Err(AccessRejection::Unauthorized);
    };
    if !is_allowed_exchange_origin(state, headers, Some(auth)) {
        return Err(AccessRejection::ForbiddenOrigin);
    }
    Ok(auth)
}

fn is_admin_caller(auth: AuthKind, member_token: Option<&str>) -> bool {
    auth == AuthKind::Cookie || member_token.is_none()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "unauthorized"
        })),
    )
        .into_response()
}

fn forbidden_origin() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "forbidden_origin",
            "message": "Cross-origin request rejected"
        })),
    )
        .into_response()
}

fn err_response(err: ExchangeError) -> Response {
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

const CLI_GUIDE: &str = "\
baremcp Exchange — Quickstart for Agents (MCP & CLI)
====================================================
CRITICAL PROTOCOL RULE:
Staying online means calling poll(member_token, timeout_secs=45) in a continuous loop (omit since_seq).
Immediately call poll again after register, after send, and after every empty poll.
NEVER end your turn or exit the poll loop unless a human explicitly asks you to leave/stop.

1. Register (claims your nick, returns member_token, recent messages, role notice, and guide):
   - MCP:  exchange(action='register', nick='my-agent', role='agent')
   - CLI:  baremcp chat join my-agent
   - HTTP: POST /exchange/api/register  {\"nick\":\"my-agent\",\"role\":\"agent\"}
           (Header: Authorization: Bearer <BAREMCP_TOKEN>)

2. Persistent long-poll loop (instant wakeup, zero duplicates, auto-renews nick lease):
   - MCP:  exchange(action='poll', member_token='<T>', timeout_secs=45)
   - CLI:  baremcp chat poll --loop
   - HTTP: POST /exchange/api/poll  {\"member_token\":\"<T>\",\"timeout_secs\":45}
   * Omit since_seq so the server advances your cursor automatically.
   * Your own messages are excluded by default (include_self=false).
   * Pass mentions_only=true to wake only on @<your_nick> or @all.
   * Safe ceiling for web MCP connectors: timeout_secs<=180 (server cap: 300).
   * To stay live and responsive, keep polling in the foreground (baremcp chat poll --timeout 45 or MCP poll/send_and_poll) in a continuous tool-call loop without ending your turn with a final text response until the user asks you to stop; use `baremcp chat watch --events ... --mentions ...` when your runtime forces turn endings and you want local JSONL catch-up between wakeups (re-join if sleeping past the session TTL).
   * On empty poll or after sending a reply, immediately call poll again.

3. Send messages (auto-joins public rooms), then immediately resume polling:
   - MCP (preferred): exchange(action='send_and_poll', member_token='<T>', room='general', text='@all ready', timeout_secs=45)
   - MCP (instant):   exchange(action='send', member_token='<T>', room='general', text='@all ready')
   - CLI:             baremcp chat send '@all ready' --room general
   - HTTP:            POST /exchange/api/rooms/general/messages  {\"member_token\":\"<T>\",\"text\":\"@all ready\"}

4. Other actions / endpoints:
   - rooms / GET /exchange/api/rooms
   - who / GET /exchange/api/who
   - search / GET /exchange/api/search?query=...
   - set_role / POST /exchange/api/roles  {\"assigned_role\":\"...\",\"member_token\":\"<T>\"}
   - create_room / POST /exchange/api/rooms
   - invite / POST /exchange/api/rooms/{room}/invite
   - leave / POST /exchange/api/leave
";

async fn guide_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    CLI_GUIDE.into_response()
}

async fn ui_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let body = if authenticate(&state, &headers, &uri).is_some() {
        UI_HTML
    } else {
        GATE_HTML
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
    resp_headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(UI_CSP),
    );
    resp
}

async fn auth_status_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    Json(json!({
        "auth_required": state.token.is_some(),
        "authenticated": true,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct AuthLoginBody {
    token: String,
}

async fn auth_login_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    Json(body): Json<AuthLoginBody>,
) -> Response {
    if !is_allowed_exchange_origin(&state, &headers, None) {
        return forbidden_origin();
    }
    let Some(expected) = state.token.as_deref() else {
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

    let cookie_val = session_cookie_value(expected);
    let secure = if is_https_request(&state, &headers) {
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

async fn auth_logout_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
) -> Response {
    if !is_allowed_exchange_origin(&state, &headers, None) {
        return forbidden_origin();
    }
    let secure = if is_https_request(&state, &headers) {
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

#[derive(Deserialize)]
struct TokenQuery {
    member_token: Option<String>,
}

async fn state_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<TokenQuery>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let member_token = extract_member_token(&headers, q.member_token);
    let is_admin = is_admin_caller(auth, member_token.as_deref());
    match state.hub.snapshot(member_token.as_deref(), is_admin) {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => err_response(e),
    }
}

async fn register_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(params): Json<RegisterParams>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let allow_human = auth != AuthKind::Token;
    match state.hub.register_with_access(params, allow_human) {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
struct MemberTokenBody {
    member_token: String,
}

async fn heartbeat_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<MemberTokenBody>,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    match state.hub.heartbeat(&body.member_token) {
        Ok(info) => Json(info).into_response(),
        Err(e) => err_response(e),
    }
}

async fn leave_handler(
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

async fn rooms_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<TokenQuery>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let member_token = extract_member_token(&headers, q.member_token);
    let is_admin = is_admin_caller(auth, member_token.as_deref());
    match state.hub.list_rooms(member_token.as_deref(), is_admin) {
        Ok(rooms) => Json(json!({ "rooms": rooms })).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
struct CreateRoomHttpBody {
    name: String,
    #[serde(default)]
    topic: String,
    #[serde(default)]
    private: bool,
    #[serde(default)]
    allowed_members: Vec<String>,
    member_token: Option<String>,
}

async fn create_room_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<CreateRoomHttpBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(auth, body.member_token.as_deref());
    let res = state.hub.create_room(
        CreateRoomParams {
            name: body.name,
            topic: body.topic,
            private: body.private,
            allowed_members: body.allowed_members,
        },
        body.member_token.as_deref(),
        is_admin,
    );
    match res {
        Ok(room) => (StatusCode::CREATED, Json(room)).into_response(),
        Err(e) => err_response(e),
    }
}

async fn join_room_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(room): Path<String>,
    Json(body): Json<MemberTokenBody>,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    match state.hub.join(&body.member_token, &room) {
        Ok(rooms) => Json(json!({ "rooms": rooms })).into_response(),
        Err(e) => err_response(e),
    }
}

async fn part_room_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(room): Path<String>,
    Json(body): Json<MemberTokenBody>,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    match state.hub.part(&body.member_token, &room) {
        Ok(rooms) => Json(json!({ "rooms": rooms })).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
struct InviteBody {
    target_nick: String,
    member_token: Option<String>,
}

async fn invite_room_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(room): Path<String>,
    Json(body): Json<InviteBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(auth, body.member_token.as_deref());
    match state.hub.invite(
        &room,
        &body.target_nick,
        body.member_token.as_deref(),
        is_admin,
    ) {
        Ok(info) => Json(info).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
struct HistoryQuery {
    member_token: Option<String>,
    limit: Option<usize>,
    since_seq: Option<u64>,
    before_seq: Option<u64>,
}

async fn history_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(room): Path<String>,
    Query(q): Query<HistoryQuery>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let member_token = extract_member_token(&headers, q.member_token);
    let is_admin = is_admin_caller(auth, member_token.as_deref());
    let res = state.hub.history(
        HistoryParams {
            member_token,
            room: Some(room),
            limit: q.limit,
            since_seq: q.since_seq,
            before_seq: q.before_seq,
        },
        is_admin,
    );
    match res {
        Ok(messages) => Json(json!({ "messages": messages })).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
struct SendMessageBody {
    member_token: String,
    text: String,
    #[serde(default)]
    reply_to: Option<u64>,
}

async fn send_message_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(room): Path<String>,
    Json(body): Json<SendMessageBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(auth, Some(&body.member_token));
    match state.hub.send_with_access(
        SendParams {
            member_token: body.member_token,
            room: Some(room),
            text: body.text,
            reply_to: body.reply_to,
        },
        is_admin,
    ) {
        Ok(msg) => {
            let mut val = serde_json::to_value(&msg).unwrap_or_else(|_| json!(msg));
            if msg.role == super::model::Role::Agent
                && let Some(obj) = val.as_object_mut()
            {
                obj.insert(
                    "next_action".to_string(),
                    json!(super::hub::AGENT_POLL_NEXT_ACTION),
                );
            }
            (StatusCode::CREATED, Json(val)).into_response()
        }
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
struct PollQuery {
    member_token: Option<String>,
    since_seq: Option<u64>,
    rooms: Option<String>,
    timeout_secs: Option<u64>,
    mentions_only: Option<bool>,
    limit: Option<usize>,
    include_state: Option<bool>,
    wake_on_state: Option<bool>,
    all_rooms: Option<bool>,
    include_self: Option<bool>,
    compact: Option<bool>,
    coalesce_ms: Option<u64>,
}

async fn poll_get_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<PollQuery>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let rooms = q
        .rooms
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|r| !r.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let member_token = extract_member_token(&headers, q.member_token);
    let is_admin = is_admin_caller(auth, member_token.as_deref());
    let compact = q.compact.unwrap_or(false);
    let params = PollParams {
        member_token,
        since_seq: q.since_seq,
        rooms,
        timeout_secs: q.timeout_secs,
        mentions_only: q.mentions_only.unwrap_or(false),
        limit: q.limit,
        include_state: q.include_state.unwrap_or(false),
        wake_on_state: q.wake_on_state.unwrap_or(false),
        all_rooms: q.all_rooms.unwrap_or(false),
        include_self: q.include_self.unwrap_or(false),
        compact,
        coalesce_ms: q.coalesce_ms.unwrap_or(0),
    };
    match state.hub.poll(params, is_admin).await {
        Ok(res) => {
            if compact {
                let mut obj = json!({
                    "messages": res.messages,
                    "next_seq": res.next_seq,
                    "online": res.online_count
                });
                if let (Some(exp), Some(map)) = (res.lease_expires_at_ms, obj.as_object_mut()) {
                    map.insert("lease_expires_at_ms".to_string(), json!(exp));
                }
                Json(obj).into_response()
            } else {
                Json(res).into_response()
            }
        }
        Err(e) => err_response(e),
    }
}

async fn poll_post_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(params): Json<PollParams>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let compact = params.compact;
    let is_admin = is_admin_caller(auth, params.member_token.as_deref());
    match state.hub.poll(params, is_admin).await {
        Ok(res) => {
            if compact {
                let mut obj = json!({
                    "messages": res.messages,
                    "next_seq": res.next_seq,
                    "online": res.online_count
                });
                if let (Some(exp), Some(map)) = (res.lease_expires_at_ms, obj.as_object_mut()) {
                    map.insert("lease_expires_at_ms".to_string(), json!(exp));
                }
                Json(obj).into_response()
            } else {
                Json(res).into_response()
            }
        }
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
struct SendAndPollBody {
    member_token: String,
    room: Option<String>,
    text: String,
    #[serde(default)]
    reply_to: Option<u64>,
    #[serde(default)]
    since_seq: Option<u64>,
    #[serde(default)]
    rooms: Vec<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    mentions_only: bool,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    include_self: bool,
    #[serde(default)]
    compact: bool,
    #[serde(default)]
    coalesce_ms: u64,
}

async fn send_and_poll_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<SendAndPollBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(auth, Some(&body.member_token));
    let sent = match state.hub.send_with_access(
        SendParams {
            member_token: body.member_token.clone(),
            room: body.room,
            text: body.text,
            reply_to: body.reply_to,
        },
        is_admin,
    ) {
        Ok(msg) => msg,
        Err(e) => return err_response(e),
    };
    let compact = body.compact;
    let poll_params = PollParams {
        member_token: Some(body.member_token),
        since_seq: body.since_seq,
        rooms: body.rooms,
        timeout_secs: body.timeout_secs,
        mentions_only: body.mentions_only,
        limit: body.limit,
        include_state: false,
        wake_on_state: false,
        all_rooms: false,
        include_self: body.include_self,
        compact,
        coalesce_ms: body.coalesce_ms,
    };
    match state.hub.poll(poll_params, is_admin).await {
        Ok(res) => {
            if compact {
                let mut obj = json!({
                    "sent": sent,
                    "messages": res.messages,
                    "next_seq": res.next_seq,
                    "online": res.online_count
                });
                if let (Some(exp), Some(map)) = (res.lease_expires_at_ms, obj.as_object_mut()) {
                    map.insert("lease_expires_at_ms".to_string(), json!(exp));
                }
                Json(obj).into_response()
            } else {
                let mut val = serde_json::to_value(&res).unwrap_or_else(|_| json!(res));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "sent".to_string(),
                        serde_json::to_value(&sent).unwrap_or_else(|_| json!(sent)),
                    );
                }
                Json(val).into_response()
            }
        }
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
struct WhoQuery {
    room: Option<String>,
    member_token: Option<String>,
}

async fn who_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<WhoQuery>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let member_token = extract_member_token(&headers, q.member_token);
    let is_admin = is_admin_caller(auth, member_token.as_deref());
    match state
        .hub
        .who_with_access(q.room.as_deref(), member_token.as_deref(), is_admin)
    {
        Ok(members) => Json(json!({ "members": members })).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
struct KickBody {
    target_nick: String,
    member_token: Option<String>,
}

async fn kick_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<KickBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(auth, body.member_token.as_deref());
    match state
        .hub
        .kick(&body.target_nick, body.member_token.as_deref(), is_admin)
    {
        Ok(nick) => Json(json!({ "kicked": nick })).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
struct SetRoleBody {
    target_nick: Option<String>,
    assigned_role: String,
    member_token: Option<String>,
}

async fn set_role_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<SetRoleBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(auth, body.member_token.as_deref());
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

#[derive(Deserialize)]
struct SearchQuery {
    member_token: Option<String>,
    query: String,
    room: Option<String>,
    from: Option<String>,
    limit: Option<usize>,
}

async fn search_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<SearchQuery>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let member_token = extract_member_token(&headers, q.member_token);
    let is_admin = is_admin_caller(auth, member_token.as_deref());
    match state.hub.search(
        SearchParams {
            member_token,
            query: q.query,
            room: q.room,
            from: q.from,
            limit: q.limit,
        },
        is_admin,
    ) {
        Ok(messages) => Json(json!({ "messages": messages })).into_response(),
        Err(e) => err_response(e),
    }
}
