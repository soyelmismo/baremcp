use serde_json::{Value, json};

use super::super::model::{ExchangeError, Role};
use super::types::{
    CreateRoomParams, ExchangeActionRequest, HistoryParams, PollParams, RegisterParams,
    SearchParams, SendParams,
};
use super::{AGENT_POLL_NEXT_ACTION, ExchangeHub, require_token, to_json_value};

impl ExchangeHub {
    pub async fn handle_action(&self, req: ExchangeActionRequest) -> Result<Value, ExchangeError> {
        match req.action.as_str() {
            "register" => {
                let nick = req.nick.ok_or_else(|| {
                    ExchangeError::InvalidParams("register requires 'nick'".to_string())
                })?;
                let res = self.register_with_access(
                    RegisterParams {
                        nick,
                        role: req.role.unwrap_or(Role::Agent),
                        assigned_role: req.assigned_role,
                        tags: req.tags.unwrap_or_default(),
                        ttl_secs: req.ttl_secs,
                        rooms: req.rooms.unwrap_or_default(),
                        member_token: req.member_token,
                        recent_limit: req.recent_limit,
                    },
                    false,
                )?;
                to_json_value(&res)
            }
            "set_role" => {
                let role_text = req.assigned_role.ok_or_else(|| {
                    ExchangeError::InvalidParams("set_role requires 'assigned_role'".to_string())
                })?;
                let (nick, assigned_role) = self.set_role(
                    req.target_nick.as_deref(),
                    &role_text,
                    req.member_token.as_deref(),
                    false,
                )?;
                Ok(json!({ "nick": nick, "assigned_role": assigned_role }))
            }
            "heartbeat" => {
                let token = require_token(req.member_token, "heartbeat")?;
                let info = self.heartbeat(&token)?;
                to_json_value(&info)
            }
            "leave" => {
                let token = require_token(req.member_token, "leave")?;
                let nick = self.leave(&token)?;
                Ok(json!({ "left": nick }))
            }
            "rooms" => {
                let rooms = self.list_rooms(req.member_token.as_deref(), false)?;
                Ok(json!({ "rooms": rooms }))
            }
            "rename_room" => {
                let token = require_token(req.member_token, "rename_room")?;
                let room = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("rename_room requires 'room'".to_string())
                })?;
                let new_name = req.new_name.ok_or_else(|| {
                    ExchangeError::InvalidParams("rename_room requires 'new_name'".to_string())
                })?;
                let info = self.rename_room(&room, &new_name, Some(&token), false)?;
                to_json_value(&info)
            }
            "delete_room" => {
                let token = require_token(req.member_token, "delete_room")?;
                let room = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("delete_room requires 'room'".to_string())
                })?;
                let deleted = self.delete_room(&room, Some(&token), false)?;
                Ok(json!({ "deleted": deleted }))
            }
            "create_room" => {
                let name = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("create_room requires 'room'".to_string())
                })?;
                let room = self.create_room(
                    CreateRoomParams {
                        name,
                        topic: req.topic.unwrap_or_default(),
                        private: req.private.unwrap_or(false),
                        allowed_members: req.allowed_members.unwrap_or_default(),
                    },
                    req.member_token.as_deref(),
                    false,
                )?;
                to_json_value(&room)
            }
            "invite" => {
                let room = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("invite requires 'room'".to_string())
                })?;
                let target = req.target_nick.ok_or_else(|| {
                    ExchangeError::InvalidParams("invite requires 'target_nick'".to_string())
                })?;
                let info = self.invite(&room, &target, req.member_token.as_deref(), false)?;
                to_json_value(&info)
            }
            "join" => {
                let token = require_token(req.member_token, "join")?;
                let room = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("join requires 'room'".to_string())
                })?;
                let rooms = self.join(&token, &room)?;
                Ok(json!({ "rooms": rooms }))
            }
            "part" => {
                let token = require_token(req.member_token, "part")?;
                let room = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("part requires 'room'".to_string())
                })?;
                let rooms = self.part(&token, &room)?;
                Ok(json!({ "rooms": rooms }))
            }
            "dm" => {
                let token = require_token(req.member_token, "dm")?;
                let target = req
                    .target_nick
                    .filter(|t| !t.trim().is_empty())
                    .ok_or_else(|| {
                        ExchangeError::InvalidParams("dm requires 'target_nick'".to_string())
                    })?;
                if let Some(text) = req.text.filter(|t| !t.trim().is_empty()) {
                    let (room, message) = self.send_dm(&token, &target, &text, req.reply_to)?;
                    let mut val = json!({
                        "room": room,
                        "message": message,
                    });
                    if message.role == Role::Agent
                        && let Some(obj) = val.as_object_mut()
                    {
                        obj.insert("next_action".to_string(), json!(AGENT_POLL_NEXT_ACTION));
                    }
                    Ok(val)
                } else {
                    let room = self.open_dm(&token, &target)?;
                    Ok(json!({ "room": room }))
                }
            }
            "send" => {
                let token = require_token(req.member_token, "send")?;
                let text = req.text.ok_or_else(|| {
                    ExchangeError::InvalidParams("send requires 'text'".to_string())
                })?;
                if let Some(ref raw) = req.target_nick
                    && raw.trim().is_empty()
                {
                    return Err(ExchangeError::InvalidParams(
                        "target_nick must not be empty".to_string(),
                    ));
                }
                let room_is_empty = req.room.as_deref().is_none_or(|r| r.trim().is_empty());
                let msg = if room_is_empty && let Some(target) = req.target_nick.as_deref() {
                    self.send_dm(&token, target, &text, req.reply_to)?.1
                } else {
                    self.send(SendParams {
                        member_token: token,
                        room: req.room,
                        text,
                        reply_to: req.reply_to,
                    })?
                };
                let mut val = to_json_value(&msg)?;
                if msg.role == Role::Agent
                    && let Some(obj) = val.as_object_mut()
                {
                    obj.insert("next_action".to_string(), json!(AGENT_POLL_NEXT_ACTION));
                }
                Ok(val)
            }
            "send_and_poll" => {
                let token = require_token(req.member_token, "send_and_poll")?;
                let text = req.text.ok_or_else(|| {
                    ExchangeError::InvalidParams("send_and_poll requires 'text'".to_string())
                })?;
                if let Some(ref raw) = req.target_nick
                    && raw.trim().is_empty()
                {
                    return Err(ExchangeError::InvalidParams(
                        "target_nick must not be empty".to_string(),
                    ));
                }
                let compact = req.compact.unwrap_or(false);
                let room_is_empty = req.room.as_deref().is_none_or(|r| r.trim().is_empty());
                let msg = if room_is_empty && let Some(target) = req.target_nick.as_deref() {
                    self.send_dm(&token, target, &text, req.reply_to)?.1
                } else {
                    self.send(SendParams {
                        member_token: token.clone(),
                        room: req.room.clone(),
                        text,
                        reply_to: req.reply_to,
                    })?
                };
                let rooms = req.rooms.unwrap_or_default();
                let res = self
                    .poll(
                        PollParams {
                            member_token: Some(token),
                            since_seq: req.since_seq,
                            rooms,
                            timeout_secs: req.timeout_secs,
                            mentions_only: req.mentions_only.unwrap_or(false),
                            limit: req.limit,
                            include_state: false,
                            wake_on_state: false,
                            all_rooms: false,
                            include_self: req.include_self.unwrap_or(false),
                            compact,
                            coalesce_ms: req.coalesce_ms.unwrap_or(0),
                        },
                        false,
                    )
                    .await?;
                res.to_json(compact, Some(&msg))
            }
            "poll" => {
                let rooms = match (req.rooms, req.room) {
                    (Some(list), _) => list,
                    (None, Some(single)) => vec![single],
                    (None, None) => Vec::new(),
                };
                let compact = req.compact.unwrap_or(false);
                let res = self
                    .poll(
                        PollParams {
                            member_token: req.member_token,
                            since_seq: req.since_seq,
                            rooms,
                            timeout_secs: req.timeout_secs,
                            mentions_only: req.mentions_only.unwrap_or(false),
                            limit: req.limit,
                            include_state: false,
                            wake_on_state: false,
                            all_rooms: false,
                            include_self: req.include_self.unwrap_or(false),
                            compact,
                            coalesce_ms: req.coalesce_ms.unwrap_or(0),
                        },
                        false,
                    )
                    .await?;
                res.to_json(compact, None)
            }
            "history" => {
                let msgs = self.history(
                    HistoryParams {
                        member_token: req.member_token,
                        room: req.room,
                        limit: req.limit,
                        since_seq: req.since_seq,
                        before_seq: req.before_seq,
                    },
                    false,
                )?;
                Ok(json!({ "messages": msgs }))
            }
            "search" => {
                let query = req.query.ok_or_else(|| {
                    ExchangeError::InvalidParams("search requires 'query'".to_string())
                })?;
                let msgs = self.search(
                    SearchParams {
                        member_token: req.member_token,
                        query,
                        room: req.room,
                        from: req.from,
                        limit: req.limit,
                    },
                    false,
                )?;
                Ok(json!({ "messages": msgs }))
            }
            "who" => {
                let members =
                    self.who_with_access(req.room.as_deref(), req.member_token.as_deref(), false)?;
                Ok(json!({ "members": members }))
            }
            "kick" => {
                let target = req.target_nick.ok_or_else(|| {
                    ExchangeError::InvalidParams("kick requires 'target_nick'".to_string())
                })?;
                let (removed, reason) = self.kick_with_reason(
                    &target,
                    req.member_token.as_deref(),
                    false,
                    req.reason.as_deref(),
                )?;
                Ok(json!({ "kicked": removed, "reason": reason }))
            }
            other => Err(ExchangeError::InvalidParams(format!(
                "unknown exchange action: {other}"
            ))),
        }
    }
}
