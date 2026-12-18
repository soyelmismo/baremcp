use super::super::model::{
    DEFAULT_HISTORY_LIMIT, DEFAULT_ROOM, DEFAULT_SEARCH_LIMIT, ExchangeError, HubEvent,
    MAX_HISTORY_LIMIT, MAX_ROOM_HISTORY_IN_MEM, MAX_SEARCH_LIMIT, MAX_SEARCH_QUERY_LEN, Message,
    extract_mentions, is_dm_room_name, normalize_nick, normalize_room, now_ms,
};
use super::types::{HistoryParams, SearchParams, SendParams};
use super::{ExchangeHub, validate_message_text, visible_rooms_suffix};

impl ExchangeHub {
    pub fn send(&self, params: SendParams) -> Result<Message, ExchangeError> {
        self.send_inner(params, false)
    }

    pub fn send_with_access(
        &self,
        params: SendParams,
        is_admin: bool,
    ) -> Result<Message, ExchangeError> {
        self.send_inner(params, is_admin)
    }

    pub(super) fn send_inner(
        &self,
        params: SendParams,
        is_admin: bool,
    ) -> Result<Message, ExchangeError> {
        let room_name = match params.room.as_deref() {
            Some(r) if !r.trim().is_empty() => normalize_room(r)?,
            _ => DEFAULT_ROOM.to_string(),
        };
        let text = validate_message_text(&params.text)?;
        let mentions = extract_mentions(&text);
        let now = now_ms();

        let (msg, joined_changed) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let (nick, role) = {
                let s = guard.resolve_token(&params.member_token)?;
                (s.nick.clone(), s.role)
            };

            let Some(room_ref) = guard.rooms.get(&room_name) else {
                return Err(ExchangeError::NotFound(format!(
                    "room '{room_name}' does not exist; create it first"
                )));
            };
            let is_dm = room_ref.is_dm;
            if is_dm {
                if !room_ref.can_access(Some(&nick), false) {
                    return Err(ExchangeError::NotFound(format!(
                        "room '{room_name}' does not exist; create it first"
                    )));
                }
            } else if !room_ref.can_access(Some(&nick), is_admin) {
                return Err(ExchangeError::Forbidden(format!(
                    "room '{room_name}' is private and '{nick}' is not invited"
                )));
            }

            let joined_changed = {
                let s = guard.resolve_token_mut(&params.member_token)?;
                s.last_seen_ms = now;
                if is_dm {
                    false
                } else {
                    s.rooms.insert(room_name.clone())
                }
            };

            guard.global_seq = guard.global_seq.saturating_add(1);
            let seq = guard.global_seq;
            let msg = Message {
                seq,
                room: room_name.clone(),
                from: nick,
                role,
                text,
                mentions,
                ts_ms: now,
                reply_to: params.reply_to,
                is_dm,
            };

            if let Some(room) = guard.rooms.get_mut(&room_name) {
                if room.messages.len() >= MAX_ROOM_HISTORY_IN_MEM {
                    room.messages.pop_front();
                }
                room.messages.push_back(msg.clone());
                room.last_seq = seq;
            }

            (msg, joined_changed)
        };

        self.persist_message(&msg);
        if joined_changed {
            self.persist_sessions_latest();
        }
        let _ = self.events.send(HubEvent::Message(msg.clone()));
        if joined_changed {
            let _ = self.events.send(HubEvent::PresenceChanged);
        }
        Ok(msg)
    }

    pub fn history(
        &self,
        params: HistoryParams,
        is_admin: bool,
    ) -> Result<Vec<Message>, ExchangeError> {
        let room_name = match params.room.as_deref() {
            Some(r) if !r.trim().is_empty() => normalize_room(r)?,
            _ => DEFAULT_ROOM.to_string(),
        };
        let limit = params
            .limit
            .unwrap_or(DEFAULT_HISTORY_LIMIT)
            .clamp(1, MAX_HISTORY_LIMIT);

        let now = now_ms();
        let mut guard = self.lock_write()?;
        guard.prune_expired(now);
        let viewer = if let Some(tok) = params.member_token.as_deref() {
            let s = guard.resolve_token_mut(tok)?;
            s.last_seen_ms = now;
            Some(s.nick.clone())
        } else {
            None
        };

        let Some(room) = guard.rooms.get(&room_name) else {
            let hint = if is_dm_room_name(&room_name) {
                String::new()
            } else {
                visible_rooms_suffix(&guard, viewer.as_deref(), is_admin)
            };
            return Err(ExchangeError::NotFound(format!(
                "room '{room_name}' not found{hint}"
            )));
        };
        if room.is_dm {
            if !room.can_access(viewer.as_deref(), false) {
                return Err(ExchangeError::NotFound(format!(
                    "room '{room_name}' not found"
                )));
            }
        } else if !room.can_access(viewer.as_deref(), is_admin) {
            return Err(ExchangeError::Forbidden(format!(
                "room '{room_name}' is private"
            )));
        }

        let filtered: Vec<Message> = room
            .messages
            .iter()
            .filter(|m| params.since_seq.is_none_or(|s| m.seq > s))
            .filter(|m| params.before_seq.is_none_or(|b| m.seq < b))
            .cloned()
            .collect();

        let start = filtered.len().saturating_sub(limit);
        Ok(filtered[start..].to_vec())
    }

    pub fn search(
        &self,
        params: SearchParams,
        is_admin: bool,
    ) -> Result<Vec<Message>, ExchangeError> {
        let needle = params.query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return Err(ExchangeError::InvalidParams(
                "search 'query' cannot be empty".to_string(),
            ));
        }
        if needle.len() > MAX_SEARCH_QUERY_LEN {
            return Err(ExchangeError::InvalidParams(format!(
                "search 'query' exceeds {MAX_SEARCH_QUERY_LEN} bytes"
            )));
        }
        let room_filter = match params.room.as_deref() {
            Some(r) if !r.trim().is_empty() => Some(normalize_room(r)?),
            _ => None,
        };
        let from_filter = match params.from.as_deref() {
            Some(f) if !f.trim().is_empty() => Some(normalize_nick(f)?),
            _ => None,
        };
        let limit = params
            .limit
            .unwrap_or(DEFAULT_SEARCH_LIMIT)
            .clamp(1, MAX_SEARCH_LIMIT);

        let now = now_ms();
        let mut guard = self.lock_write()?;
        guard.prune_expired(now);
        let viewer = if let Some(tok) = params.member_token.as_deref() {
            let s = guard.resolve_token_mut(tok)?;
            s.last_seen_ms = now;
            Some(s.nick.clone())
        } else {
            None
        };

        let mut matches = Vec::new();
        for room in guard.rooms.values() {
            if let Some(ref rf) = room_filter
                && &room.name != rf
            {
                continue;
            }
            if !room.can_access(viewer.as_deref(), is_admin) {
                continue;
            }
            for msg in &room.messages {
                if let Some(ref ff) = from_filter
                    && &msg.from != ff
                {
                    continue;
                }
                if msg.text.to_ascii_lowercase().contains(&needle) {
                    matches.push(msg.clone());
                }
            }
        }
        matches.sort_by_key(|m| m.seq);
        let start = matches.len().saturating_sub(limit);
        Ok(matches[start..].to_vec())
    }

    pub(super) fn can_viewer_access_room(
        &self,
        room_name: &str,
        viewer: Option<&str>,
        is_admin: bool,
    ) -> bool {
        self.state.read().is_ok_and(|guard| {
            guard
                .rooms
                .get(room_name)
                .is_some_and(|r| r.can_access(viewer, is_admin))
        })
    }
}
