use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use axum::http::{HeaderValue, Uri};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

use crate::shell::{is_local_host, is_valid_env_key, validate_ssh_host};

pub const MAX_UPSTREAMS: usize = 256;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_URL_LEN: usize = 2048;
pub const MAX_HEADERS: usize = 64;
pub const MAX_HEADER_NAME_LEN: usize = 128;
pub const MAX_HEADER_VALUE_LEN: usize = 4096;
pub const MAX_COMMAND_LEN: usize = 8192;
pub const MAX_CWD_LEN: usize = 1024;
pub const MAX_ENV_VARS: usize = 64;
pub const MAX_ENV_VALUE_LEN: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    Stdio,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamEntry {
    pub name: String,
    pub host: String,
    pub transport: TransportKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RegistryFile {
    #[serde(default)]
    servers: Vec<UpstreamEntry>,
}

pub fn normalize_host(host: Option<&str>) -> Result<String, String> {
    let trimmed = host.map(str::trim);
    if is_local_host(trimmed) {
        return Ok("local".to_string());
    }
    let raw = trimmed.unwrap_or("");
    validate_ssh_host(raw)?;
    Ok(raw.to_string())
}

pub fn validate_upstream_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(format!(
            "invalid MCP name '{name}': must be 1..={MAX_NAME_LEN} characters"
        ));
    }
    if name.starts_with('-') || name.starts_with('.') {
        return Err(format!(
            "invalid MCP name '{name}': cannot start with '-' or '.'"
        ));
    }
    let valid = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !valid {
        return Err(format!(
            "invalid MCP name '{name}': only [A-Za-z0-9._-] are allowed"
        ));
    }
    Ok(())
}

fn is_numeric_ipv4_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    label.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn is_blocked_metadata_host(host: &str) -> bool {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    if matches!(
        h.as_str(),
        "169.254.169.254"
            | "169.254.170.2"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "fd00:ec2::254"
    ) {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_link_local(),
            std::net::IpAddr::V6(v6) => {
                v6.is_unicast_link_local()
                    || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_link_local())
            }
        };
    }
    // Reject non-canonical numeric/hex/octal IPv4 notations (e.g. 2852039166, 0xa9fea9fe,
    // 0251.0376.0251.0376, 169.254.43518) that curl resolves but IpAddr::parse rejects.
    let labels: Vec<&str> = h.split('.').collect();
    if !labels.is_empty() && labels.len() <= 4 && labels.iter().all(|l| is_numeric_ipv4_label(l)) {
        return true;
    }
    false
}

pub fn validate_upstream_url(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("invalid MCP url: must not be empty".to_string());
    }
    if raw.len() > MAX_URL_LEN {
        return Err(format!(
            "invalid MCP url: exceeds maximum length of {MAX_URL_LEN} bytes"
        ));
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) || raw.contains('#') {
        return Err(
            "invalid MCP url: contains whitespace, control characters, or fragment".to_string(),
        );
    }
    let uri: Uri = raw
        .parse()
        .map_err(|e| format!("invalid MCP url: failed to parse URI ({e})"))?;
    let scheme = uri.scheme_str().unwrap_or("");
    if !matches!(scheme, "http" | "https") {
        return Err("invalid MCP url: scheme must be http or https".to_string());
    }
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err("invalid MCP url: embedded credentials are not allowed".to_string());
    }
    let host = uri.host().unwrap_or("");
    if host.is_empty() {
        return Err("invalid MCP url: missing host".to_string());
    }
    if is_blocked_metadata_host(host) {
        return Err(format!(
            "invalid MCP url: link-local, metadata, or non-canonical numeric host '{host}' is blocked"
        ));
    }
    Ok(())
}

fn is_rfc7230_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

pub fn validate_headers(headers: &BTreeMap<String, String>) -> Result<(), String> {
    if headers.len() > MAX_HEADERS {
        return Err(format!("too many HTTP headers: maximum is {MAX_HEADERS}"));
    }
    for (k, v) in headers {
        if k.is_empty() || k.len() > MAX_HEADER_NAME_LEN || !k.bytes().all(is_rfc7230_tchar) {
            return Err(format!("invalid HTTP header name '{k}'"));
        }
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "content-type"
                | "accept"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "upgrade"
        ) {
            return Err(format!("forbidden HTTP framing header '{k}'"));
        }
        if v.len() > MAX_HEADER_VALUE_LEN
            || !v.bytes().all(|b| (0x20..=0x7e).contains(&b))
            || HeaderValue::from_str(v).is_err()
        {
            return Err(format!("invalid HTTP header value for '{k}'"));
        }
    }
    Ok(())
}

pub fn validate_env(env: &BTreeMap<String, String>) -> Result<(), String> {
    if env.len() > MAX_ENV_VARS {
        return Err(format!("too many env entries: maximum is {MAX_ENV_VARS}"));
    }
    for (k, v) in env {
        if !is_valid_env_key(k) {
            return Err(format!("invalid env key '{k}'"));
        }
        if v.len() > MAX_ENV_VALUE_LEN {
            return Err(format!(
                "invalid env value for '{k}': exceeds {MAX_ENV_VALUE_LEN} bytes"
            ));
        }
        if v.contains('\0') {
            return Err(format!("invalid env value for '{k}': contains NUL byte"));
        }
    }
    Ok(())
}

pub fn validate_entry(entry: &UpstreamEntry) -> Result<(), String> {
    validate_upstream_name(&entry.name)?;
    let normalized = normalize_host(Some(&entry.host))?;
    if normalized != entry.host {
        return Err(format!("host '{}' must be normalized", entry.host));
    }
    validate_env(&entry.env)?;
    validate_headers(&entry.headers)?;
    if let Some(cwd) = entry.cwd.as_deref()
        && (cwd.len() > MAX_CWD_LEN || cwd.contains('\0') || cwd.chars().any(char::is_control))
    {
        return Err(format!(
            "invalid cwd: must be <= {MAX_CWD_LEN} bytes without control or NUL characters"
        ));
    }
    if let Some(secs) = entry.timeout_secs
        && !(1..=3600).contains(&secs)
    {
        return Err("timeout_secs must be between 1 and 3600".to_string());
    }
    match entry.transport {
        TransportKind::Stdio => {
            let raw_cmd = entry.command.as_deref().unwrap_or("");
            if raw_cmd.trim().is_empty() {
                return Err("stdio MCP requires non-empty 'command'".to_string());
            }
            if raw_cmd.len() > MAX_COMMAND_LEN {
                return Err(format!(
                    "stdio MCP 'command' exceeds {MAX_COMMAND_LEN} bytes"
                ));
            }
            if raw_cmd.contains('\0') {
                return Err("stdio MCP 'command' contains NUL byte".to_string());
            }
            if entry.url.is_some() {
                return Err("stdio MCP cannot also specify 'url'".to_string());
            }
        }
        TransportKind::Http => {
            let url = entry.url.as_deref().unwrap_or("");
            validate_upstream_url(url)?;
            if entry.command.is_some() {
                return Err("http MCP cannot also specify 'command'".to_string());
            }
        }
    }
    Ok(())
}

pub fn default_registry_path() -> PathBuf {
    if let Ok(path) = std::env::var("BAREMCP_MCPS_FILE")
        && !path.trim().is_empty()
    {
        return PathBuf::from(path);
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".config")
            .join("baremcp")
            .join("mcps.json");
    }
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.trim().is_empty()
    {
        return PathBuf::from(runtime_dir).join("baremcp").join("mcps.json");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            return std::env::temp_dir()
                .join(format!("baremcp-{}", meta.uid()))
                .join("mcps.json");
        }
    }
    let user_tag = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .map(|u| {
            u.chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "user".to_string());
    std::env::temp_dir()
        .join(format!("baremcp-{user_tag}"))
        .join("mcps.json")
}

fn resolve_in_map(
    entries: &BTreeMap<(String, String), UpstreamEntry>,
    name: &str,
    host: Option<&str>,
) -> Result<UpstreamEntry, String> {
    if let Some(h) = host.filter(|s| !s.trim().is_empty()) {
        let norm = normalize_host(Some(h))?;
        return entries
            .get(&(norm.clone(), name.to_string()))
            .cloned()
            .ok_or_else(|| format!("MCP '{name}' not found on host '{norm}'"));
    }

    let matches: Vec<&UpstreamEntry> = entries.values().filter(|e| e.name == name).collect();
    match matches.as_slice() {
        [] => Err(format!("MCP '{name}' is not registered")),
        [single] => Ok((*single).clone()),
        many => {
            let hosts: Vec<&str> = many.iter().map(|e| e.host.as_str()).collect();
            Err(format!(
                "MCP '{name}' exists on multiple hosts ({}); specify 'host' explicitly",
                hosts.join(", ")
            ))
        }
    }
}

pub struct UpstreamRegistry {
    path: PathBuf,
    entries: RwLock<BTreeMap<(String, String), UpstreamEntry>>,
    write_lock: Mutex<()>,
    load_error: Option<String>,
}

impl UpstreamRegistry {
    pub fn load_or_empty(path: PathBuf) -> Self {
        let mut map = BTreeMap::new();
        let mut load_error = None;

        match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<RegistryFile>(&text) {
                Ok(file) => {
                    for entry in file.servers {
                        if validate_entry(&entry).is_ok() && map.len() < MAX_UPSTREAMS {
                            map.insert((entry.host.clone(), entry.name.clone()), entry);
                        }
                    }
                }
                Err(e) => {
                    load_error = Some(format!("failed to parse JSON: {e}"));
                }
            },
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                load_error = Some(format!("failed to read file: {e}"));
            }
        }

        Self {
            path,
            entries: RwLock::new(map),
            write_lock: Mutex::new(()),
            load_error,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn check_writable(&self) -> Result<(), String> {
        if let Some(msg) = &self.load_error {
            return Err(format!(
                "refusing to overwrite unreadable/corrupt registry {}: {msg}",
                self.path.display()
            ));
        }
        Ok(())
    }

    pub async fn list(&self, host_filter: Option<&str>) -> Result<Vec<UpstreamEntry>, String> {
        let normalized = match host_filter {
            Some(h) if !h.trim().is_empty() => Some(normalize_host(Some(h))?),
            _ => None,
        };
        let guard = self.entries.read().await;
        let out = guard
            .values()
            .filter(|e| normalized.as_deref().is_none_or(|h| e.host == h))
            .cloned()
            .collect();
        Ok(out)
    }

    pub async fn upsert(&self, entry: UpstreamEntry) -> Result<UpstreamEntry, String> {
        validate_entry(&entry)?;
        let _write_guard = self.write_lock.lock().await;
        self.check_writable()?;

        let mut candidate = self.entries.read().await.clone();
        let key = (entry.host.clone(), entry.name.clone());
        if !candidate.contains_key(&key) && candidate.len() >= MAX_UPSTREAMS {
            return Err(format!(
                "upstream MCP limit reached ({MAX_UPSTREAMS} entries)"
            ));
        }
        candidate.insert(key, entry.clone());
        let snapshot: Vec<UpstreamEntry> = candidate.values().cloned().collect();

        persist_atomic(&self.path, &snapshot).await?;
        *self.entries.write().await = candidate;
        Ok(entry)
    }

    pub async fn resolve(&self, name: &str, host: Option<&str>) -> Result<UpstreamEntry, String> {
        validate_upstream_name(name)?;
        let guard = self.entries.read().await;
        resolve_in_map(&guard, name, host)
    }

    pub async fn remove(&self, name: &str, host: Option<&str>) -> Result<UpstreamEntry, String> {
        validate_upstream_name(name)?;
        let _write_guard = self.write_lock.lock().await;
        self.check_writable()?;

        let mut candidate = self.entries.read().await.clone();
        let target = resolve_in_map(&candidate, name, host)?;
        let key = (target.host.clone(), target.name.clone());
        candidate
            .remove(&key)
            .ok_or_else(|| format!("MCP '{}' not found on host '{}'", target.name, target.host))?;
        let snapshot: Vec<UpstreamEntry> = candidate.values().cloned().collect();

        persist_atomic(&self.path, &snapshot).await?;
        *self.entries.write().await = candidate;
        Ok(target)
    }
}

fn verify_parent_metadata(parent: &Path, meta: &std::fs::Metadata) -> Result<(), String> {
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to use symlink registry dir '{}'",
            parent.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "registry parent '{}' is not a directory",
            parent.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(self_meta) = std::fs::metadata("/proc/self")
            && meta.uid() != self_meta.uid()
        {
            return Err(format!(
                "refusing to use registry dir '{}' not owned by current user",
                parent.display()
            ));
        }
        if (meta.mode() & 0o002) != 0 {
            return Err(format!(
                "refusing to use world-writable registry dir '{}'",
                parent.display()
            ));
        }
    }
    Ok(())
}

async fn verify_safe_parent(parent: &Path) -> Result<(), String> {
    match tokio::fs::symlink_metadata(parent).await {
        Ok(meta) => verify_parent_metadata(parent, &meta),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut builder = tokio::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                builder.mode(0o700);
            }
            builder.create(parent).await.map_err(|err| {
                format!(
                    "failed to create registry dir '{}': {err}",
                    parent.display()
                )
            })?;
            let meta = tokio::fs::symlink_metadata(parent).await.map_err(|err| {
                format!(
                    "failed to verify registry dir '{}': {err}",
                    parent.display()
                )
            })?;
            verify_parent_metadata(parent, &meta)
        }
        Err(e) => Err(format!(
            "failed to inspect registry dir '{}': {e}",
            parent.display()
        )),
    }
}

async fn verify_safe_target(path: &Path) -> Result<(), String> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to overwrite symlink registry '{}'",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "refusing to overwrite non-regular registry '{}'",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "failed to inspect registry '{}': {e}",
            path.display()
        )),
    }
}

async fn persist_atomic(path: &Path, servers: &[UpstreamEntry]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        verify_safe_parent(parent).await?;
    }
    verify_safe_target(path).await?;

    let payload = serde_json::to_string_pretty(&RegistryFile {
        servers: servers.to_vec(),
    })
    .map_err(|e| format!("failed to serialize MCP registry: {e}"))?;

    let tmp_name = format!(".mcps-{}.tmp", Uuid::new_v4().simple());
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).await.map_err(|e| {
        format!(
            "failed to create temp registry '{}': {e}",
            tmp_path.display()
        )
    })?;

    if let Err(e) = file.write_all(payload.as_bytes()).await {
        drop(file);
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!(
            "failed to write temp registry '{}': {e}",
            tmp_path.display()
        ));
    }

    if let Err(e) = file.sync_all().await {
        drop(file);
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!(
            "failed to sync temp registry '{}': {e}",
            tmp_path.display()
        ));
    }

    drop(file);

    if let Err(e) = tokio::fs::rename(&tmp_path, path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!(
            "failed to replace registry '{}': {e}",
            path.display()
        ));
    }

    Ok(())
}
