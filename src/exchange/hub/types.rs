use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::super::model::{ExchangeError, MemberInfo, Message, Role, RoomInfo};
use super::to_json_value;

#[derive(Debug, Deserialize)]
pub struct RegisterParams {
    pub nick: String,
    #[serde(default)]
    pub role: Role,
    #[serde(default)]
    pub assigned_role: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub rooms: Vec<String>,
    pub member_token: Option<String>,
    pub recent_limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegisterResult {
    pub nick: String,
    pub role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    pub tags: Vec<String>,
    pub member_token: String,
    pub rooms: Vec<String>,
    pub ttl_secs: u64,
    pub expires_at_ms: u64,
    pub lease_expires_at_ms: u64,
    pub global_seq: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recent: Vec<Message>,
    pub guide: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

impl PollResult {
    pub fn to_json(&self, compact: bool, sent: Option<&Message>) -> Result<Value, ExchangeError> {
        let mut val = if compact {
            let mut obj = json!({
                "messages": self.messages,
                "next_seq": self.next_seq,
                "online": self.online_count
            });
            if let Some(map) = obj.as_object_mut() {
                if let Some(exp) = self.lease_expires_at_ms {
                    map.insert("lease_expires_at_ms".to_string(), json!(exp));
                }
                if self.kicked {
                    map.insert("kicked".to_string(), json!(true));
                    if let Some(ref reason) = self.kick_reason {
                        map.insert("kick_reason".to_string(), json!(reason));
                    }
                    if let Some(ref next_action) = self.next_action {
                        map.insert("next_action".to_string(), json!(next_action));
                    }
                }
            }
            obj
        } else {
            to_json_value(self)?
        };
        if let (Some(msg), Some(obj)) = (sent, val.as_object_mut()) {
            obj.insert("sent".to_string(), to_json_value(msg)?);
        }
        Ok(val)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateRoomParams {
    pub name: String,
    #[serde(default)]
    pub topic: String,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub allowed_members: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SendParams {
    pub member_token: String,
    pub room: Option<String>,
    pub text: String,
    #[serde(default)]
    pub reply_to: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PollParams {
    pub member_token: Option<String>,
    pub since_seq: Option<u64>,
    #[serde(default)]
    pub rooms: Vec<String>,
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub mentions_only: bool,
    pub limit: Option<usize>,
    #[serde(default)]
    pub include_state: bool,
    #[serde(default)]
    pub wake_on_state: bool,
    #[serde(default)]
    pub all_rooms: bool,
    #[serde(default)]
    pub include_self: bool,
    #[serde(default)]
    pub compact: bool,
    #[serde(default)]
    pub coalesce_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PollResult {
    pub messages: Vec<Message>,
    pub next_seq: u64,
    pub server_ts_ms: u64,
    pub online_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rooms: Option<Vec<RoomInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<MemberInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_expires_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kicked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kick_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HistoryParams {
    pub member_token: Option<String>,
    pub room: Option<String>,
    pub limit: Option<usize>,
    pub since_seq: Option<u64>,
    pub before_seq: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SearchParams {
    pub member_token: Option<String>,
    pub query: String,
    pub room: Option<String>,
    pub from: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StateSnapshot {
    pub global_seq: u64,
    pub retention_days: u64,
    pub rooms: Vec<RoomInfo>,
    pub members: Vec<MemberInfo>,
}

#[derive(Debug, Deserialize)]
pub struct ExchangeActionRequest {
    pub action: String,
    pub nick: Option<String>,
    pub role: Option<Role>,
    pub assigned_role: Option<String>,
    pub tags: Option<Vec<String>>,
    pub ttl_secs: Option<u64>,
    pub member_token: Option<String>,
    pub room: Option<String>,
    pub new_name: Option<String>,
    pub rooms: Option<Vec<String>>,
    pub topic: Option<String>,
    pub private: Option<bool>,
    pub allowed_members: Option<Vec<String>>,
    pub text: Option<String>,
    pub reply_to: Option<u64>,
    pub since_seq: Option<u64>,
    pub before_seq: Option<u64>,
    pub timeout_secs: Option<u64>,
    pub mentions_only: Option<bool>,
    pub include_self: Option<bool>,
    pub compact: Option<bool>,
    pub coalesce_ms: Option<u64>,
    pub recent_limit: Option<usize>,
    pub limit: Option<usize>,
    pub target_nick: Option<String>,
    pub reason: Option<String>,
    pub query: Option<String>,
    pub from: Option<String>,
}
