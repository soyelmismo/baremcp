use std::collections::HashMap;
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, header};
use tokio::sync::RwLock;
use uuid::Uuid;

pub const MAX_SESSIONS: usize = 1024;
pub const SESSION_TTL: Duration = Duration::from_secs(3600);

pub struct SessionStore {
    sessions: RwLock<HashMap<String, Instant>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
        }
    }

    pub async fn insert_new(&self) -> String {
        let sid = Uuid::new_v4().to_string();
        let now = Instant::now();
        let mut sessions = self.sessions.write().await;
        sessions.retain(|_, ts| now.saturating_duration_since(*ts) < SESSION_TTL);
        if sessions.len() >= MAX_SESSIONS
            && let Some(oldest_key) = sessions
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
        {
            sessions.remove(&oldest_key);
        }
        sessions.insert(sid.clone(), now);
        sid
    }

    pub async fn validate_and_touch(&self, sid: &str) -> bool {
        let now = Instant::now();
        let mut sessions = self.sessions.write().await;
        if let Some(ts) = sessions.get_mut(sid) {
            if now.saturating_duration_since(*ts) < SESSION_TTL {
                *ts = now;
                return true;
            }
            sessions.remove(sid);
        }
        false
    }

    pub async fn remove(&self, sid: &str) {
        self.sessions.write().await.remove(sid);
    }

    pub async fn active_count(&self) -> usize {
        let now = Instant::now();
        self.sessions
            .read()
            .await
            .values()
            .filter(|ts| now.saturating_duration_since(**ts) < SESSION_TTL)
            .count()
    }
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

pub fn is_allowed_origin(headers: &HeaderMap, public_url: Option<&str>, auth_active: bool) -> bool {
    // If auth mode is active and check_auth already succeeded, the request carries a valid token.
    if auth_active {
        return true;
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
    if let Some(public_url) = public_url
        && let Some(expected_origin) = extract_origin(public_url)
        && trimmed.eq_ignore_ascii_case(&expected_origin)
    {
        return true;
    }
    false
}
