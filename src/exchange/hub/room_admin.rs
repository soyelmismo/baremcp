use std::sync::atomic::Ordering;

use super::super::model::{
    ExchangeError, HubEvent, Role, RoomInfo, is_dm_room_name, normalize_nick, normalize_room,
    normalize_topic, now_ms,
};
use super::super::store;
use super::ExchangeHub;

impl ExchangeHub {
    pub fn set_room_topic(
        &self,
        room_raw: &str,
        topic_raw: &str,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<RoomInfo, ExchangeError> {
        let room_name = normalize_room(room_raw)?;
        let topic = normalize_topic(topic_raw)?;
        let now = now_ms();

        let info = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let caller = if let Some(tok) = member_token {
                let session = guard.resolve_token_mut(tok)?;
                session.last_seen_ms = now;
                Some((session.nick.clone(), session.role))
            } else if is_admin {
                None
            } else {
                return Err(ExchangeError::Unauthorized(
                    "updating room topic requires member_token".to_string(),
                ));
            };

            let Some(room) = guard.rooms.get_mut(&room_name) else {
                return Err(ExchangeError::NotFound(format!(
                    "room '{room_name}' not found"
                )));
            };

            if room.is_dm {
                let is_participant = caller
                    .as_ref()
                    .is_some_and(|(n, _)| room.can_access(Some(n.as_str()), false));
                if !is_participant {
                    return Err(ExchangeError::NotFound(format!(
                        "room '{room_name}' not found"
                    )));
                }
                return Err(ExchangeError::Forbidden(
                    "cannot update topic of a direct message".to_string(),
                ));
            }

            let authorized = is_admin
                || caller.as_ref().is_some_and(|(n, role)| {
                    *role == Role::Human && room.can_access(Some(n.as_str()), false)
                });
            if !authorized {
                return Err(ExchangeError::Forbidden(format!(
                    "only humans or admins can update topic of '{room_name}'"
                )));
            }

            room.topic = topic;
            let viewer = caller.as_ref().map(|(n, _)| n.as_str());
            guard
                .rooms
                .get(&room_name)
                .map(|r| r.to_info_for_viewer(viewer, &guard.members))
                .ok_or_else(|| ExchangeError::NotFound(format!("room '{room_name}' not found")))?
        };

        self.persist_rooms_latest();
        let _ = self.events.send(HubEvent::RoomChanged);
        Ok(info)
    }

    pub fn uninvite(
        &self,
        room_raw: &str,
        target_nick_raw: &str,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<RoomInfo, ExchangeError> {
        let room_name = normalize_room(room_raw)?;
        let target = normalize_nick(target_nick_raw)?;
        let now = now_ms();

        let (info, session_updated) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let caller = if let Some(tok) = member_token {
                let session = guard.resolve_token_mut(tok)?;
                session.last_seen_ms = now;
                Some((session.nick.clone(), session.role))
            } else if is_admin {
                None
            } else {
                return Err(ExchangeError::Unauthorized(
                    "uninvite requires member_token".to_string(),
                ));
            };

            let Some(room) = guard.rooms.get_mut(&room_name) else {
                return Err(ExchangeError::NotFound(format!(
                    "room '{room_name}' not found"
                )));
            };

            if room.is_dm {
                let is_participant = caller
                    .as_ref()
                    .is_some_and(|(n, _)| room.can_access(Some(n.as_str()), false));
                if !is_participant {
                    return Err(ExchangeError::NotFound(format!(
                        "room '{room_name}' not found"
                    )));
                }
                return Err(ExchangeError::Forbidden(
                    "cannot modify membership of a direct message".to_string(),
                ));
            }

            if !room.private {
                return Err(ExchangeError::InvalidParams(format!(
                    "room '{room_name}' is not private"
                )));
            }

            let authorized = is_admin
                || caller.as_ref().is_some_and(|(n, role)| {
                    *role == Role::Human && room.can_access(Some(n.as_str()), false)
                });
            if !authorized {
                return Err(ExchangeError::Forbidden(format!(
                    "only humans or admins can uninvite members from '{room_name}'"
                )));
            }

            room.allowed_members.remove(&target);
            let session_updated = guard
                .members
                .get_mut(&target)
                .is_some_and(|s| s.rooms.remove(&room_name));

            let viewer = caller.as_ref().map(|(n, _)| n.as_str());
            let info = guard
                .rooms
                .get(&room_name)
                .map(|r| r.to_info_for_viewer(viewer, &guard.members))
                .ok_or_else(|| ExchangeError::NotFound(format!("room '{room_name}' not found")))?;
            (info, session_updated)
        };

        self.persist_rooms_latest();
        if session_updated {
            self.persist_sessions_latest();
        }
        let _ = self.events.send(HubEvent::RoomChanged);
        Ok(info)
    }

    pub fn delete_dm(
        &self,
        dm_id_raw: &str,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<String, ExchangeError> {
        let dm_id = normalize_room(dm_id_raw)?;
        if !is_dm_room_name(&dm_id) {
            return Err(ExchangeError::InvalidParams(format!(
                "'{dm_id_raw}' is not a direct message channel"
            )));
        }

        let now = now_ms();
        let _io_guard = self.disk_lock.lock();
        let (rooms_meta, sessions, sessions_changed) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let caller = if let Some(tok) = member_token {
                let session = guard.resolve_token_mut(tok)?;
                session.last_seen_ms = now;
                Some((session.nick.clone(), session.role))
            } else if is_admin {
                None
            } else {
                return Err(ExchangeError::Unauthorized(
                    "delete_dm requires member_token".to_string(),
                ));
            };

            let Some(room) = guard.rooms.get(&dm_id) else {
                return Err(ExchangeError::NotFound(format!(
                    "direct message '{dm_id}' not found"
                )));
            };
            if !room.is_dm {
                return Err(ExchangeError::InvalidParams(format!(
                    "'{dm_id_raw}' is not a direct message channel"
                )));
            }

            if !is_admin {
                let Some((nick, role)) = caller.as_ref() else {
                    return Err(ExchangeError::Unauthorized(
                        "delete_dm requires member_token".to_string(),
                    ));
                };
                if !room.can_access(Some(nick.as_str()), false) {
                    return Err(ExchangeError::NotFound(format!(
                        "direct message '{dm_id}' not found"
                    )));
                }
                if *role != Role::Human {
                    return Err(ExchangeError::Forbidden(
                        "only human participants or admins can delete a direct message".to_string(),
                    ));
                }
            }

            guard.rooms.remove(&dm_id);
            let mut sessions_changed = false;
            for session in guard.members.values_mut() {
                if session.rooms.remove(&dm_id) {
                    sessions_changed = true;
                }
            }
            let rooms_meta = guard.persisted_rooms();
            let sessions = if sessions_changed {
                guard.persisted_sessions()
            } else {
                Vec::new()
            };
            (rooms_meta, sessions, sessions_changed)
        };

        if let Some(dir) = &self.store_dir {
            if let Err(e) = store::save_rooms_meta(dir, &rooms_meta) {
                eprintln!("[baremcp:exchange] failed to persist rooms meta: {e}");
            }
            if let Err(e) = store::delete_room_log(dir, &dm_id) {
                eprintln!("[baremcp:exchange] failed to delete dm log: {e}");
            }
            if sessions_changed && store::save_sessions(dir, &sessions).is_ok() {
                self.last_sessions_persist_ms
                    .store(now_ms(), Ordering::Relaxed);
            }
        }
        drop(_io_guard);
        let _ = self.events.send(HubEvent::RoomChanged);
        Ok(dm_id)
    }
}
