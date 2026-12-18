use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::super::model::{
    DEFAULT_ROOM, ExchangeError, MS_PER_DAY, MemberActivity, MemberInfo, Message,
    PersistedRoomMeta, PersistedSession, Role, RoomInfo,
};
use super::hash_member_token;
use crate::oauth::constant_time_eq;

#[derive(Debug)]
pub(super) struct MemberSession {
    pub(super) session_uid: u64,
    pub(super) nick: String,
    pub(super) role: Role,
    pub(super) tags: Vec<String>,
    pub(super) token_hash: String,
    pub(super) extra_token_hashes: Vec<String>,
    pub(super) rooms: BTreeSet<String>,
    pub(super) last_seen_ms: u64,
    pub(super) lease_until_ms: u64,
    pub(super) ttl_secs: u64,
    pub(super) last_poll_seq: u64,
    pub(super) active_polls: usize,
    pub(super) active_tool_calls: usize,
    pub(super) active_tools: Vec<String>,
    pub(super) client_key: Option<String>,
    pub(super) agent_key_id: Option<String>,
    pub(super) pending_notices: VecDeque<Message>,
}

impl MemberSession {
    pub(super) fn matches_token_hash(&self, candidate_hash: &str) -> bool {
        let mut matched = constant_time_eq(candidate_hash.as_bytes(), self.token_hash.as_bytes());
        for extra in &self.extra_token_hashes {
            matched |= constant_time_eq(candidate_hash.as_bytes(), extra.as_bytes());
        }
        matched
    }

    pub(super) fn revoke_token_hash(&mut self, hash: &str) -> bool {
        if constant_time_eq(hash.as_bytes(), self.token_hash.as_bytes()) {
            if let Some(next_primary) = self.extra_token_hashes.first().cloned() {
                self.extra_token_hashes.remove(0);
                self.token_hash = next_primary;
                true
            } else {
                false
            }
        } else {
            self.extra_token_hashes
                .retain(|h| !constant_time_eq(hash.as_bytes(), h.as_bytes()));
            true
        }
    }

    pub(super) fn expires_at_ms(&self) -> u64 {
        self.last_seen_ms
            .saturating_add(self.ttl_secs.saturating_mul(1000))
            .max(self.lease_until_ms)
    }

    pub(super) fn to_persisted(&self, profiles: &BTreeMap<String, String>) -> PersistedSession {
        PersistedSession {
            nick: self.nick.clone(),
            role: self.role,
            assigned_role: profiles.get(&self.nick).cloned(),
            tags: self.tags.clone(),
            token_hash: self.token_hash.clone(),
            extra_token_hashes: self.extra_token_hashes.clone(),
            rooms: self.rooms.clone(),
            last_seen_ms: self.last_seen_ms,
            ttl_secs: self.ttl_secs,
            last_poll_seq: self.last_poll_seq,
            agent_key_id: self.agent_key_id.clone(),
        }
    }

    pub(super) fn is_expired(&self, now: u64) -> bool {
        if self.active_tool_calls > 0 {
            return false;
        }
        now >= self.expires_at_ms()
    }

    pub(super) fn to_info_visible(
        &self,
        profiles: &BTreeMap<String, String>,
        rooms_map: &BTreeMap<String, RoomState>,
        viewer_nick: Option<&str>,
        is_admin: bool,
    ) -> MemberInfo {
        let visible_rooms = self
            .rooms
            .iter()
            .filter(|name| {
                rooms_map
                    .get(name.as_str())
                    .is_some_and(|room| !room.is_dm && room.can_access(viewer_nick, is_admin))
            })
            .cloned()
            .collect();
        let activity = if self.active_tool_calls > 0 {
            MemberActivity::Working
        } else if self.active_polls > 0 {
            MemberActivity::Listening
        } else {
            MemberActivity::Idle
        };
        MemberInfo {
            nick: self.nick.clone(),
            role: self.role,
            assigned_role: profiles.get(&self.nick).cloned(),
            tags: self.tags.clone(),
            rooms: visible_rooms,
            last_seen_ms: self.last_seen_ms,
            expires_at_ms: self.expires_at_ms(),
            activity,
            active_tool: if self.active_tool_calls > 0 {
                self.active_tools.last().cloned()
            } else {
                None
            },
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct RoomState {
    pub(super) name: String,
    pub(super) topic: String,
    pub(super) private: bool,
    pub(super) allowed_members: BTreeSet<String>,
    pub(super) is_dm: bool,
    pub(super) dm_participants: Option<[String; 2]>,
    pub(super) messages: VecDeque<Message>,
    pub(super) last_seq: u64,
}

impl RoomState {
    pub(super) fn new_general() -> Self {
        Self {
            name: DEFAULT_ROOM.to_string(),
            topic: "General room for agents and humans".to_string(),
            private: false,
            allowed_members: BTreeSet::new(),
            is_dm: false,
            dm_participants: None,
            messages: VecDeque::new(),
            last_seq: 0,
        }
    }

    pub(super) fn can_access(&self, nick: Option<&str>, is_admin: bool) -> bool {
        if self.is_dm {
            return matches!(
                (nick, &self.dm_participants),
                (Some(n), Some([a, b])) if n == a || n == b
            );
        }
        if !self.private || is_admin {
            return true;
        }
        nick.is_some_and(|n| self.allowed_members.contains(n))
    }

    pub(super) fn to_info_for_viewer(
        &self,
        viewer: Option<&str>,
        members: &BTreeMap<String, MemberSession>,
    ) -> RoomInfo {
        let room_members: Vec<String> = if self.is_dm {
            self.dm_participants
                .as_ref()
                .map(|[a, b]| {
                    [a, b]
                        .into_iter()
                        .filter(|n| members.contains_key(n.as_str()))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        } else {
            members
                .values()
                .filter(|m| m.rooms.contains(&self.name))
                .map(|m| m.nick.clone())
                .collect()
        };
        let dm_peer = if self.is_dm {
            match (viewer, &self.dm_participants) {
                (Some(v), Some([a, b])) if v == a => Some(b.clone()),
                (Some(v), Some([a, b])) if v == b => Some(a.clone()),
                _ => None,
            }
        } else {
            None
        };
        RoomInfo {
            name: self.name.clone(),
            topic: self.topic.clone(),
            private: self.private,
            allowed_members: self.allowed_members.iter().cloned().collect(),
            members: room_members,
            message_count: self.messages.len(),
            last_seq: self.last_seq,
            is_dm: self.is_dm,
            dm_participants: self.dm_participants.clone(),
            dm_peer,
        }
    }

    pub(super) fn to_persisted(&self) -> PersistedRoomMeta {
        PersistedRoomMeta {
            name: self.name.clone(),
            topic: self.topic.clone(),
            private: self.private,
            allowed_members: self.allowed_members.clone(),
            is_dm: self.is_dm,
            dm_participants: self.dm_participants.clone(),
        }
    }

    pub(super) fn prune_before(&mut self, cutoff_ms: u64) {
        while let Some(front) = self.messages.front() {
            if front.ts_ms < cutoff_ms {
                self.messages.pop_front();
            } else {
                break;
            }
        }
    }
}

#[derive(Debug)]
pub(super) struct HubState {
    pub(super) global_seq: u64,
    pub(super) retention_days: u64,
    pub(super) rooms: BTreeMap<String, RoomState>,
    pub(super) profiles: BTreeMap<String, String>,
    pub(super) members: BTreeMap<String, MemberSession>,
    pub(super) token_to_nick: BTreeMap<String, String>,
    pub(super) mcp_session_to_nick: BTreeMap<String, String>,
}

impl HubState {
    pub(super) fn prune_expired(&mut self, now: u64) -> bool {
        let cutoff_ms = now.saturating_sub(self.retention_days.saturating_mul(MS_PER_DAY));
        for room in self.rooms.values_mut() {
            room.prune_before(cutoff_ms);
        }

        let expired: Vec<String> = self
            .members
            .iter()
            .filter(|(_, m)| m.is_expired(now))
            .map(|(nick, _)| nick.clone())
            .collect();
        if expired.is_empty() {
            return false;
        }
        for nick in expired {
            if let Some(removed) = self.members.remove(&nick) {
                self.remove_session_tokens(&removed);
                self.mcp_session_to_nick.retain(|_, n| n != &removed.nick);
            }
        }
        true
    }

    pub(super) fn remove_session_tokens(&mut self, session: &MemberSession) {
        self.token_to_nick.remove(&session.token_hash);
        for extra in &session.extra_token_hashes {
            self.token_to_nick.remove(extra);
        }
    }

    pub(super) fn persisted_sessions(&self) -> Vec<PersistedSession> {
        self.members
            .values()
            .map(|m| m.to_persisted(&self.profiles))
            .collect()
    }

    pub(super) fn resolve_token(&self, token: &str) -> Result<&MemberSession, ExchangeError> {
        let hash = hash_member_token(token);
        let Some(nick) = self.token_to_nick.get(&hash) else {
            return Err(ExchangeError::Unauthorized(
                "invalid or expired member_token; register again".to_string(),
            ));
        };
        self.members.get(nick).ok_or_else(|| {
            ExchangeError::Unauthorized(
                "invalid or expired member_token; register again".to_string(),
            )
        })
    }

    pub(super) fn resolve_token_mut(
        &mut self,
        token: &str,
    ) -> Result<&mut MemberSession, ExchangeError> {
        let hash = hash_member_token(token);
        let Some(nick) = self.token_to_nick.get(&hash).cloned() else {
            return Err(ExchangeError::Unauthorized(
                "invalid or expired member_token; register again".to_string(),
            ));
        };
        self.members.get_mut(&nick).ok_or_else(|| {
            ExchangeError::Unauthorized(
                "invalid or expired member_token; register again".to_string(),
            )
        })
    }

    pub(super) fn room_infos(&self, viewer_nick: Option<&str>, is_admin: bool) -> Vec<RoomInfo> {
        let mut out = Vec::new();
        for room in self.rooms.values() {
            if !room.can_access(viewer_nick, is_admin) {
                continue;
            }
            out.push(room.to_info_for_viewer(viewer_nick, &self.members));
        }
        out
    }

    pub(super) fn persisted_rooms(&self) -> Vec<PersistedRoomMeta> {
        self.rooms.values().map(RoomState::to_persisted).collect()
    }

    pub(super) fn recent_for_rooms(
        &self,
        room_names: &BTreeSet<String>,
        limit: usize,
    ) -> Vec<Message> {
        if limit == 0 {
            return Vec::new();
        }
        let mut msgs = Vec::new();
        for name in room_names {
            if let Some(room) = self.rooms.get(name) {
                let start = room.messages.len().saturating_sub(limit);
                msgs.extend(room.messages.iter().skip(start).cloned());
            }
        }
        msgs.sort_by_key(|m| m.seq);
        let start = msgs.len().saturating_sub(limit);
        msgs[start..].to_vec()
    }
}
