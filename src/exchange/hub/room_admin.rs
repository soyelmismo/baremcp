use super::super::model::{
    ExchangeError, HubEvent, Role, RoomInfo, normalize_nick, normalize_room, normalize_topic,
    now_ms,
};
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
}
