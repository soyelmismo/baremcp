mod handlers_chat;
mod handlers_core;
mod handlers_keys;
mod security;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{delete, get, patch, post};

use super::hub::ExchangeHub;
use super::model::now_ms;
use super::store;
use crate::oauth::FixedWindowRateLimiter;
use crate::transport::session::extract_origin;

use handlers_chat::{
    create_room_handler, delete_dm_handler, delete_room_handler, dm_history_handler,
    dm_send_handler, dm_send_to_nick_handler, history_handler, invite_room_handler,
    join_room_handler, list_dms_handler, open_dm_handler, part_room_handler, poll_get_handler,
    poll_post_handler, rename_room_handler, rooms_handler, search_handler, send_and_poll_handler,
    send_message_handler, uninvite_room_handler,
};
use handlers_core::{
    auth_login_handler, auth_logout_handler, auth_status_handler, guide_handler, heartbeat_handler,
    kick_handler, leave_handler, register_handler, set_role_handler, state_handler, ui_handler,
    who_handler,
};
use handlers_keys::{create_key_handler, list_keys_handler, revoke_key_handler};
use security::with_api_security_headers;

const SESSION_COOKIE_NAME: &str = "baremcp_exchange_session";
const MEMBER_TOKEN_HEADER: &str = "x-exchange-member-token";
const MAX_EXCHANGE_BODY_BYTES: usize = 64 * 1024;
const SESSION_COOKIE_TTL_SECS: u64 = 2_592_000;
const MAX_COOKIE_SESSIONS: usize = 256;

#[derive(Debug, Clone, Default)]
pub struct ExchangeHttpConfig {
    pub token: Option<String>,
    pub admin_token: Option<String>,
    pub public_url: Option<String>,
}

struct ExchangeHttpState {
    hub: Arc<ExchangeHub>,
    token: Option<String>,
    admin_token: Option<String>,
    public_origin: Option<String>,
    secure_cookie: bool,
    cookie_sessions: Mutex<HashMap<String, u64>>,
    auth_limiter: FixedWindowRateLimiter,
}

pub fn exchange_routes(hub: Arc<ExchangeHub>, cfg: ExchangeHttpConfig) -> Router {
    let public_origin = cfg.public_url.as_deref().and_then(extract_origin);
    let secure_cookie = cfg
        .public_url
        .as_deref()
        .is_some_and(|u| u.trim().starts_with("https://"));
    let initial_cookies = hub
        .store_dir()
        .map(|dir| store::load_cookie_sessions(dir, now_ms()))
        .unwrap_or_default();
    let admin_token = cfg
        .admin_token
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let state = Arc::new(ExchangeHttpState {
        hub,
        token: cfg.token,
        admin_token,
        public_origin,
        secure_cookie,
        cookie_sessions: Mutex::new(initial_cookies),
        auth_limiter: FixedWindowRateLimiter::new(std::time::Duration::from_secs(60), 30),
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
        .route(
            "/exchange/api/rooms/{room}",
            patch(rename_room_handler).delete(delete_room_handler),
        )
        .route("/exchange/api/rooms/{room}/join", post(join_room_handler))
        .route("/exchange/api/rooms/{room}/part", post(part_room_handler))
        .route(
            "/exchange/api/rooms/{room}/invite",
            post(invite_room_handler),
        )
        .route(
            "/exchange/api/rooms/{room}/uninvite",
            post(uninvite_room_handler),
        )
        .route(
            "/exchange/api/rooms/{room}/messages",
            get(history_handler).post(send_message_handler),
        )
        .route(
            "/exchange/api/dms",
            get(list_dms_handler).post(open_dm_handler),
        )
        .route("/exchange/api/dms/send", post(dm_send_to_nick_handler))
        .route("/exchange/api/dms/{dm_id}", delete(delete_dm_handler))
        .route(
            "/exchange/api/dms/{dm_id}/messages",
            get(dm_history_handler).post(dm_send_handler),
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
        .route(
            "/exchange/api/keys",
            get(list_keys_handler).post(create_key_handler),
        )
        .route("/exchange/api/keys/{id}/revoke", post(revoke_key_handler))
        .layer(middleware::from_fn(with_api_security_headers))
        .layer(DefaultBodyLimit::max(MAX_EXCHANGE_BODY_BYTES))
        .with_state(state)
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
   - CLI:  baremcp chat watch   (or one-shot: baremcp chat poll --timeout 45)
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
   - who [room] / GET /exchange/api/who
   - history [room] (or --room <room>) / GET /exchange/api/rooms/{room}/messages
   - search <query> / GET /exchange/api/search?query=...
   - set_role / POST /exchange/api/roles  {\"assigned_role\":\"...\",\"member_token\":\"<T>\"}
   - create_room / POST /exchange/api/rooms
   - invite / POST /exchange/api/rooms/{room}/invite
   - leave / POST /exchange/api/leave
";
