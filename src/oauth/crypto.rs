use axum::http::{HeaderMap, Uri, header};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use uuid::Uuid;

const MAX_REDIRECT_URI_LEN: usize = 2048;

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

pub(crate) fn is_valid_pkce_token(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

pub fn verify_pkce(verifier: &str, challenge: &str, method: &str) -> bool {
    if !method.eq_ignore_ascii_case("S256")
        || !is_valid_pkce_token(verifier)
        || !is_valid_pkce_token(challenge)
    {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    let computed = base64url_encode(&digest);
    constant_time_eq(computed.as_bytes(), challenge.as_bytes())
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn is_safe_redirect_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_REDIRECT_URI_LEN
        || trimmed.chars().any(char::is_control)
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains('\\')
    {
        return false;
    }

    let Ok(parsed) = trimmed.parse::<Uri>() else {
        return false;
    };
    let Some(scheme) = parsed.scheme_str() else {
        return false;
    };
    let Some(authority) = parsed.authority() else {
        return false;
    };
    if authority.as_str().contains('@') {
        return false;
    }

    let host = authority.host();
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return false;
    }

    if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        matches!(host, "localhost" | "127.0.0.1" | "[::1]")
    } else {
        false
    }
}

pub fn extract_request_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth.trim();
        if let Some(bearer) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            return Some(bearer.trim().to_string());
        }
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    if let Some(key) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let trimmed = key.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    None
}

fn normalize_ip_bucket(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            if v6.is_loopback() {
                return "::1".to_string();
            }
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

fn normalize_client_ip_str(raw: &str) -> String {
    if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        normalize_ip_bucket(ip)
    } else {
        raw.to_string()
    }
}

fn extract_forwarded_client_ip(headers: &HeaderMap) -> Option<String> {
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
    {
        return Some(normalize_client_ip_str(real_ip));
    }
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next_back())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
    {
        return Some(normalize_client_ip_str(xff));
    }
    None
}

pub(crate) fn rate_limit_bucket_key(headers: &HeaderMap) -> String {
    extract_forwarded_client_ip(headers).unwrap_or_else(|| "default".to_string())
}

/// Derives a rate-limit bucket key from the TCP peer address and, only when the peer is
/// a trusted loopback reverse proxy (e.g. local nginx), from `X-Real-IP` / `X-Forwarded-For`.
/// Direct non-loopback peers cannot spoof proxy headers to bypass throttling, and IPv6
/// addresses are bucketed by `/64` prefix to prevent suffix rotation.
pub fn rate_limit_bucket_key_for_peer(
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
) -> String {
    match peer {
        Some(addr) if !addr.ip().is_loopback() => normalize_ip_bucket(addr.ip()),
        Some(addr) => {
            extract_forwarded_client_ip(headers).unwrap_or_else(|| normalize_ip_bucket(addr.ip()))
        }
        None => rate_limit_bucket_key(headers),
    }
}

pub struct FixedWindowRateLimiter {
    window: std::time::Duration,
    max_requests: usize,
    max_buckets: usize,
    buckets: std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, usize)>>,
}

impl FixedWindowRateLimiter {
    pub fn new(window: std::time::Duration, max_requests: usize) -> Self {
        Self::with_max_buckets(window, max_requests, 2048)
    }

    pub fn with_max_buckets(
        window: std::time::Duration,
        max_requests: usize,
        max_buckets: usize,
    ) -> Self {
        Self {
            window,
            max_requests,
            max_buckets,
            buckets: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub fn check(&self, key: &str) -> bool {
        let now = std::time::Instant::now();
        let Ok(mut map) = self.buckets.lock() else {
            return false;
        };
        map.retain(|_, (start, _)| now.saturating_duration_since(*start) < self.window);
        if let Some((start, count)) = map.get_mut(key) {
            if now.saturating_duration_since(*start) >= self.window {
                *start = now;
                *count = 1;
                return true;
            }
            if *count >= self.max_requests {
                return false;
            }
            *count += 1;
            return true;
        }
        if self.max_buckets == 0 {
            return false;
        }
        while map.len() >= self.max_buckets {
            let oldest_key = map
                .iter()
                .min_by_key(|(_, (start, _))| *start)
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    map.remove(&k);
                }
                None => break,
            }
        }
        map.insert(key.to_string(), (now, 1));
        true
    }
}

pub fn www_authenticate_header(public_url: Option<&str>) -> String {
    match public_url.map(|u| u.trim_end_matches('/')) {
        Some(issuer) if !issuer.is_empty() => {
            let realm = issuer
                .strip_prefix("https://")
                .or_else(|| issuer.strip_prefix("http://"))
                .and_then(|rest| rest.split('/').next())
                .unwrap_or("baremcp");
            format!(
                "Bearer realm=\"{realm}\", resource_metadata=\"{issuer}/.well-known/oauth-protected-resource\""
            )
        }
        _ => "Bearer realm=\"baremcp\"".to_string(),
    }
}

pub(crate) fn random_hex() -> String {
    Uuid::new_v4().simple().to_string()
}

pub(crate) fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
