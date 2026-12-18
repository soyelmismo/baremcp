use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::super::hub::{
    AGENT_POLL_NEXT_ACTION, CreateRoomParams, HistoryParams, PollParams, SearchParams, SendParams,
};
use super::super::model::{
    DEFAULT_HISTORY_LIMIT, ExchangeError, Role, is_dm_room_name, normalize_room,
};
use super::ExchangeHttpState;
use super::handlers_core::MemberTokenBody;
use super::security::{
    check_api_access, err_response, extract_member_token, is_admin_caller, resolve_member_token,
    unauthorized,
};

fn created_with_agent_hint(mut val: serde_json::Value, role: Role) -> Response {
    if role == Role::Agent
        && let Some(obj) = val.as_object_mut()
    {
        obj.insert("next_action".to_string(), json!(AGENT_POLL_NEXT_ACTION));
    }
    (StatusCode::CREATED, Json(val)).into_response()
}

pub(super) async fn rooms_handler(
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
    match state.hub.list_rooms(member_token.as_deref(), is_admin) {
        Ok(rooms) => Json(json!({ "rooms": rooms })).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
pub(super) struct CreateRoomHttpBody {
    name: String,
    #[serde(default)]
    topic: String,
    #[serde(default)]
    private: bool,
    #[serde(default)]
    allowed_members: Vec<String>,
    member_token: Option<String>,
}

pub(super) async fn create_room_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<CreateRoomHttpBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(&auth);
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

#[derive(Deserialize)]
pub(super) struct RenameRoomHttpBody {
    #[serde(default)]
    new_name: Option<String>,
    #[serde(default)]
    topic: Option<String>,
    member_token: Option<String>,
}

pub(super) async fn rename_room_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(room): Path<String>,
    Json(body): Json<RenameRoomHttpBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    if body.new_name.is_none() && body.topic.is_none() {
        return err_response(ExchangeError::InvalidParams(
            "provide 'new_name' and/or 'topic'".to_string(),
        ));
    }
    if let Some(topic) = body.topic.as_deref()
        && let Err(e) = crate::exchange::model::normalize_topic(topic)
    {
        return err_response(e);
    }
    let is_admin = is_admin_caller(&auth);
    let member_token = resolve_member_token(body.member_token, &headers);
    let mut target_room = room;
    let mut latest_info = None;
    if let Some(new_name) = body.new_name {
        match state
            .hub
            .rename_room(&target_room, &new_name, member_token.as_deref(), is_admin)
        {
            Ok(info) => {
                target_room.clone_from(&info.name);
                latest_info = Some(info);
            }
            Err(e) => return err_response(e),
        }
    }
    if let Some(topic) = body.topic {
        match state
            .hub
            .set_room_topic(&target_room, &topic, member_token.as_deref(), is_admin)
        {
            Ok(info) => latest_info = Some(info),
            Err(e) => return err_response(e),
        }
    }
    match latest_info {
        Some(info) => Json(info).into_response(),
        None => err_response(ExchangeError::InvalidParams(
            "provide 'new_name' and/or 'topic'".to_string(),
        )),
    }
}

pub(super) async fn delete_room_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(room): Path<String>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(&auth);
    let member_token = extract_member_token(&headers);
    match state
        .hub
        .delete_room(&room, member_token.as_deref(), is_admin)
    {
        Ok(deleted) => Json(json!({ "deleted": deleted })).into_response(),
        Err(e) => err_response(e),
    }
}

pub(super) async fn join_room_handler(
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

pub(super) async fn part_room_handler(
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
pub(super) struct InviteBody {
    target_nick: String,
    member_token: Option<String>,
}

pub(super) async fn invite_room_handler(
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
    let is_admin = is_admin_caller(&auth);
    let member_token = resolve_member_token(body.member_token, &headers);
    match state
        .hub
        .invite(&room, &body.target_nick, member_token.as_deref(), is_admin)
    {
        Ok(info) => Json(info).into_response(),
        Err(e) => err_response(e),
    }
}

pub(super) async fn uninvite_room_handler(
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
    let is_admin = is_admin_caller(&auth);
    let member_token = resolve_member_token(body.member_token, &headers);
    match state
        .hub
        .uninvite(&room, &body.target_nick, member_token.as_deref(), is_admin)
    {
        Ok(info) => Json(info).into_response(),
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
pub(super) struct HistoryQuery {
    limit: Option<usize>,
    since_seq: Option<u64>,
    before_seq: Option<u64>,
}

pub(super) async fn history_handler(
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
    let member_token = extract_member_token(&headers);
    let is_admin = is_admin_caller(&auth);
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
pub(super) struct SendMessageBody {
    #[serde(default)]
    member_token: Option<String>,
    text: String,
    #[serde(default)]
    reply_to: Option<u64>,
}

pub(super) async fn send_message_handler(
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
    let Some(member_token) = resolve_member_token(body.member_token, &headers) else {
        return unauthorized();
    };
    let is_admin = is_admin_caller(&auth);
    match state.hub.send_with_access(
        SendParams {
            member_token,
            room: Some(room),
            text: body.text,
            reply_to: body.reply_to,
        },
        is_admin,
    ) {
        Ok(msg) => {
            let val = serde_json::to_value(&msg).unwrap_or_else(|_| json!(msg));
            created_with_agent_hint(val, msg.role)
        }
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
pub(super) struct OpenDmBody {
    #[serde(default)]
    member_token: Option<String>,
    target_nick: String,
}

pub(super) async fn open_dm_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<OpenDmBody>,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    let Some(token) = resolve_member_token(body.member_token, &headers) else {
        return unauthorized();
    };
    match state.hub.open_dm(&token, &body.target_nick) {
        Ok(room) => Json(room).into_response(),
        Err(e) => err_response(e),
    }
}

pub(super) async fn list_dms_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    let Some(token) = extract_member_token(&headers) else {
        return unauthorized();
    };
    match state.hub.list_dms(&token) {
        Ok(dms) => Json(json!({ "dms": dms })).into_response(),
        Err(e) => err_response(e),
    }
}

pub(super) async fn delete_dm_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(dm_id): Path<String>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let is_admin = is_admin_caller(&auth);
    let member_token = extract_member_token(&headers);
    match state
        .hub
        .delete_dm(&dm_id, member_token.as_deref(), is_admin)
    {
        Ok(deleted) => Json(json!({ "deleted": deleted })).into_response(),
        Err(e) => err_response(e),
    }
}

pub(super) async fn dm_history_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(dm_id): Path<String>,
    Query(q): Query<HistoryQuery>,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    let Some(token) = extract_member_token(&headers) else {
        return unauthorized();
    };
    let limit = q.limit.unwrap_or(DEFAULT_HISTORY_LIMIT);
    match state
        .hub
        .dm_history(&token, &dm_id, limit, q.since_seq, q.before_seq)
    {
        Ok(messages) => Json(json!({ "room": dm_id, "messages": messages })).into_response(),
        Err(e) => err_response(e),
    }
}

pub(super) async fn dm_send_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(dm_id): Path<String>,
    Json(body): Json<SendMessageBody>,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    let Some(member_token) = resolve_member_token(body.member_token, &headers) else {
        return unauthorized();
    };
    let norm_dm = match normalize_room(&dm_id) {
        Ok(r) if is_dm_room_name(&r) => r,
        Ok(_) => {
            return err_response(ExchangeError::InvalidParams(format!(
                "'{dm_id}' is not a direct message channel"
            )));
        }
        Err(e) => return err_response(e),
    };
    match state.hub.send_with_access(
        SendParams {
            member_token,
            room: Some(norm_dm),
            text: body.text,
            reply_to: body.reply_to,
        },
        false,
    ) {
        Ok(msg) => {
            let val = json!({ "message": msg });
            created_with_agent_hint(val, msg.role)
        }
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
pub(super) struct SendDmBody {
    #[serde(default)]
    member_token: Option<String>,
    target_nick: String,
    text: String,
    #[serde(default)]
    reply_to: Option<u64>,
}

pub(super) async fn dm_send_to_nick_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<SendDmBody>,
) -> Response {
    if let Err(rej) = check_api_access(&state, &headers, &uri) {
        return rej.into_response();
    }
    let Some(token) = resolve_member_token(body.member_token, &headers) else {
        return unauthorized();
    };
    match state
        .hub
        .send_dm(&token, &body.target_nick, &body.text, body.reply_to)
    {
        Ok((room, msg)) => {
            let val = json!({
                "room": room,
                "message": msg,
            });
            created_with_agent_hint(val, msg.role)
        }
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
pub(super) struct PollQuery {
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

pub(super) async fn poll_get_handler(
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

    let member_token = extract_member_token(&headers);
    if let (Some(tok), Some(kid)) = (member_token.as_deref(), auth.agent_key_id()) {
        state.hub.bind_agent_key_by_token(tok, kid);
    }
    let is_admin = is_admin_caller(&auth);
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
        Ok(res) => match res.to_json(compact, None) {
            Ok(val) => Json(val).into_response(),
            Err(e) => err_response(e),
        },
        Err(e) => err_response(e),
    }
}

pub(super) async fn poll_post_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut params): Json<PollParams>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    if params
        .member_token
        .as_deref()
        .is_none_or(|t| t.trim().is_empty())
    {
        params.member_token = extract_member_token(&headers);
    }
    if let (Some(tok), Some(kid)) = (params.member_token.as_deref(), auth.agent_key_id()) {
        state.hub.bind_agent_key_by_token(tok, kid);
    }
    let compact = params.compact;
    let is_admin = is_admin_caller(&auth);
    match state.hub.poll(params, is_admin).await {
        Ok(res) => match res.to_json(compact, None) {
            Ok(val) => Json(val).into_response(),
            Err(e) => err_response(e),
        },
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]
pub(super) struct SendAndPollBody {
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

pub(super) async fn send_and_poll_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<SendAndPollBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    if let Some(kid) = auth.agent_key_id() {
        state.hub.bind_agent_key_by_token(&body.member_token, kid);
    }
    let is_admin = is_admin_caller(&auth);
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
        Ok(res) => match res.to_json(compact, Some(&sent)) {
            Ok(val) => Json(val).into_response(),
            Err(e) => err_response(e),
        },
        Err(e) => err_response(e),
    }
}

#[derive(Deserialize)]

pub(super) struct SearchQuery {
    query: String,
    room: Option<String>,
    from: Option<String>,
    limit: Option<usize>,
}

pub(super) async fn search_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<SearchQuery>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    let member_token = extract_member_token(&headers);
    let is_admin = is_admin_caller(&auth);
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
