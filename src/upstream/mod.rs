pub mod http_client;
pub mod registry;
pub mod stdio_client;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::http::Uri;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::executor::ExecConfig;
use crate::upstream::registry::{
    TransportKind, UpstreamEntry, UpstreamRegistry, default_registry_path, normalize_host,
    validate_env, validate_headers, validate_upstream_name, validate_upstream_url,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpActionError {
    InvalidParams(String),
    Execution(String),
}

pub struct UpstreamManager {
    registry: Arc<UpstreamRegistry>,
    exec_cfg: Arc<ExecConfig>,
}

impl UpstreamManager {
    pub fn new(exec_cfg: Arc<ExecConfig>, registry_path: Option<PathBuf>) -> Self {
        let path = registry_path.unwrap_or_else(default_registry_path);
        Self {
            registry: Arc::new(UpstreamRegistry::load_or_empty(path)),
            exec_cfg,
        }
    }

    pub fn registry(&self) -> &UpstreamRegistry {
        &self.registry
    }

    pub async fn handle_action(&self, req: McpActionRequest) -> Result<Value, McpActionError> {
        match req.action.as_str() {
            "list" => {
                reject_disallowed_fields(
                    "list",
                    &[
                        ("name", req.name.is_some()),
                        ("command", req.command.is_some()),
                        ("url", req.url.is_some()),
                        ("cwd", req.cwd.is_some()),
                        ("env", req.env.is_some()),
                        ("headers", req.headers.is_some()),
                        ("timeout_secs", req.timeout_secs.is_some()),
                        ("tool", req.tool.is_some()),
                        ("arguments", req.arguments.is_some()),
                    ],
                )?;
                if let Some(host) = req.host.as_deref() {
                    normalize_host(Some(host)).map_err(McpActionError::InvalidParams)?;
                }
                let entries = self
                    .registry
                    .list(req.host.as_deref())
                    .await
                    .map_err(McpActionError::Execution)?;
                let sanitized: Vec<Value> = entries.iter().map(redacted_entry_json).collect();
                Ok(json!({ "mcps": sanitized }))
            }
            "add" => {
                reject_disallowed_fields(
                    "add",
                    &[
                        ("tool", req.tool.is_some()),
                        ("arguments", req.arguments.is_some()),
                    ],
                )?;
                let name = req
                    .name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        McpActionError::InvalidParams("action 'add' requires 'name'".to_string())
                    })?;
                validate_upstream_name(name).map_err(McpActionError::InvalidParams)?;
                let host =
                    normalize_host(req.host.as_deref()).map_err(McpActionError::InvalidParams)?;

                if let Some(t) = req.timeout_secs
                    && !(1..=3600).contains(&t)
                {
                    return Err(McpActionError::InvalidParams(format!(
                        "invalid timeout_secs {t}: must be between 1 and 3600"
                    )));
                }

                let (transport, command, url) = match (req.command, req.url) {
                    (Some(_), Some(_)) => {
                        return Err(McpActionError::InvalidParams(
                            "action 'add' accepts either 'command' (stdio) or 'url' (http), not both"
                                .to_string(),
                        ));
                    }
                    (Some(cmd), None) => {
                        if cmd.trim().is_empty() {
                            return Err(McpActionError::InvalidParams(
                                "action 'add' requires a non-empty 'command'".to_string(),
                            ));
                        }
                        if req.headers.is_some() {
                            return Err(McpActionError::InvalidParams(
                                "action 'add' with stdio transport ('command') does not accept 'headers'"
                                    .to_string(),
                            ));
                        }
                        (TransportKind::Stdio, Some(cmd), None)
                    }
                    (None, Some(u)) => {
                        if u.trim().is_empty() {
                            return Err(McpActionError::InvalidParams(
                                "action 'add' requires a non-empty 'url'".to_string(),
                            ));
                        }
                        if req.cwd.is_some() || req.env.is_some() {
                            return Err(McpActionError::InvalidParams(
                                "action 'add' with http transport ('url') does not accept 'cwd' or 'env'"
                                    .to_string(),
                            ));
                        }
                        validate_upstream_url(&u).map_err(McpActionError::InvalidParams)?;
                        (TransportKind::Http, None, Some(u))
                    }
                    (None, None) => {
                        return Err(McpActionError::InvalidParams(
                            "action 'add' requires either 'command' (stdio) or 'url' (http)"
                                .to_string(),
                        ));
                    }
                };

                let env = req.env.unwrap_or_default();
                let headers = req.headers.unwrap_or_default();
                validate_env(&env).map_err(McpActionError::InvalidParams)?;
                validate_headers(&headers).map_err(McpActionError::InvalidParams)?;

                let entry = UpstreamEntry {
                    name: name.to_string(),
                    host,
                    transport,
                    command,
                    url,
                    cwd: req.cwd.filter(|s| !s.trim().is_empty()),
                    env,
                    headers,
                    timeout_secs: req.timeout_secs,
                };
                let saved = self
                    .registry
                    .upsert(entry)
                    .await
                    .map_err(McpActionError::Execution)?;
                Ok(json!({
                    "ok": true,
                    "mcp": redacted_entry_json(&saved)
                }))
            }
            "remove" => {
                reject_disallowed_fields(
                    "remove",
                    &[
                        ("command", req.command.is_some()),
                        ("url", req.url.is_some()),
                        ("cwd", req.cwd.is_some()),
                        ("env", req.env.is_some()),
                        ("headers", req.headers.is_some()),
                        ("timeout_secs", req.timeout_secs.is_some()),
                        ("tool", req.tool.is_some()),
                        ("arguments", req.arguments.is_some()),
                    ],
                )?;
                let name = req
                    .name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        McpActionError::InvalidParams("action 'remove' requires 'name'".to_string())
                    })?;
                if let Some(host) = req.host.as_deref() {
                    normalize_host(Some(host)).map_err(McpActionError::InvalidParams)?;
                }
                let removed = self
                    .registry
                    .remove(name, req.host.as_deref())
                    .await
                    .map_err(McpActionError::Execution)?;
                Ok(json!({
                    "ok": true,
                    "removed": {
                        "name": removed.name,
                        "host": removed.host
                    }
                }))
            }
            "tools" => {
                reject_disallowed_fields(
                    "tools",
                    &[
                        ("command", req.command.is_some()),
                        ("url", req.url.is_some()),
                        ("cwd", req.cwd.is_some()),
                        ("env", req.env.is_some()),
                        ("headers", req.headers.is_some()),
                        ("timeout_secs", req.timeout_secs.is_some()),
                        ("tool", req.tool.is_some()),
                        ("arguments", req.arguments.is_some()),
                    ],
                )?;
                let name = req
                    .name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        McpActionError::InvalidParams("action 'tools' requires 'name'".to_string())
                    })?;
                if let Some(host) = req.host.as_deref() {
                    normalize_host(Some(host)).map_err(McpActionError::InvalidParams)?;
                }
                let entry = self
                    .registry
                    .resolve(name, req.host.as_deref())
                    .await
                    .map_err(McpActionError::Execution)?;
                let result = self
                    .dispatch_upstream(&entry, "tools/list", json!({}))
                    .await
                    .map_err(McpActionError::Execution)?;
                Ok(json!({
                    "mcp": entry.name,
                    "host": entry.host,
                    "tools": result.get("tools").cloned().unwrap_or_else(|| json!([]))
                }))
            }
            "call" => {
                reject_disallowed_fields(
                    "call",
                    &[
                        ("command", req.command.is_some()),
                        ("url", req.url.is_some()),
                        ("cwd", req.cwd.is_some()),
                        ("env", req.env.is_some()),
                        ("headers", req.headers.is_some()),
                        ("timeout_secs", req.timeout_secs.is_some()),
                    ],
                )?;
                let name = req
                    .name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        McpActionError::InvalidParams("action 'call' requires 'name'".to_string())
                    })?;
                if let Some(host) = req.host.as_deref() {
                    normalize_host(Some(host)).map_err(McpActionError::InvalidParams)?;
                }
                let tool = req
                    .tool
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        McpActionError::InvalidParams("action 'call' requires 'tool'".to_string())
                    })?;
                let arguments = match req.arguments {
                    None => json!({}),
                    Some(Value::Object(map)) => Value::Object(map),
                    Some(_) => {
                        return Err(McpActionError::InvalidParams(
                            "action 'call' requires 'arguments' to be a JSON object".to_string(),
                        ));
                    }
                };
                let entry = self
                    .registry
                    .resolve(name, req.host.as_deref())
                    .await
                    .map_err(McpActionError::Execution)?;
                let params = json!({
                    "name": tool,
                    "arguments": arguments
                });
                let result = self
                    .dispatch_upstream(&entry, "tools/call", params)
                    .await
                    .map_err(McpActionError::Execution)?;
                Ok(json!({
                    "mcp": entry.name,
                    "host": entry.host,
                    "tool": tool,
                    "result": result
                }))
            }
            other => Err(McpActionError::InvalidParams(format!(
                "invalid action '{other}': expected one of list, add, remove, tools, call"
            ))),
        }
    }

    async fn dispatch_upstream(
        &self,
        entry: &UpstreamEntry,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let res = match entry.transport {
            TransportKind::Stdio => {
                stdio_client::stdio_request(&self.exec_cfg, entry, method, params).await
            }
            TransportKind::Http => {
                http_client::http_request(&self.exec_cfg, entry, method, params).await
            }
        };
        res.map_err(|msg| scrub_secrets(&msg, entry))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpActionRequest {
    pub action: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub arguments: Option<Value>,
}

fn reject_disallowed_fields(
    action: &str,
    disallowed: &[(&str, bool)],
) -> Result<(), McpActionError> {
    for (field, present) in disallowed {
        if *present {
            return Err(McpActionError::InvalidParams(format!(
                "action '{action}' does not accept field '{field}'"
            )));
        }
    }
    Ok(())
}

fn is_sensitive_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ["TOKEN", "KEY", "SECRET", "PASS", "AUTH"]
        .iter()
        .any(|needle| upper.contains(needle))
}

fn is_sensitive_flag(flag: &str) -> bool {
    let trimmed = flag.trim_start_matches('-');
    !trimmed.is_empty() && is_sensitive_name(trimmed)
}

fn split_command_tokens(cmd: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in cmd.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            current.push(ch);
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            current.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            current.push(ch);
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }

    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn redact_command(cmd: &str) -> String {
    let tokens = split_command_tokens(cmd);
    let mut out = Vec::with_capacity(tokens.len());
    let mut redact_next = false;

    for token in tokens {
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }

        if let Some((lhs, _rhs)) = token.split_once('=') {
            if lhs.starts_with('-') {
                if is_sensitive_flag(lhs) {
                    out.push(format!("{lhs}=[REDACTED]"));
                    continue;
                }
            } else if is_sensitive_name(lhs) {
                out.push(format!("{lhs}=[REDACTED]"));
                continue;
            }
        } else if token.starts_with('-') && is_sensitive_flag(&token) {
            out.push(token);
            redact_next = true;
            continue;
        }

        out.push(token);
    }

    out.join(" ")
}

fn redact_url(raw: &str) -> String {
    let Ok(uri) = raw.trim().parse::<Uri>() else {
        return "[REDACTED_URL]".to_string();
    };
    let (Some(scheme), Some(host)) = (uri.scheme_str(), uri.host()) else {
        return "[REDACTED_URL]".to_string();
    };
    let mut out = format!("{scheme}://{host}");
    if let Some(port) = uri.port_u16() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out.push_str(uri.path());
    if uri.query().is_some() {
        out.push_str("?REDACTED");
    }
    out
}

fn scrub_secrets(msg: &str, entry: &UpstreamEntry) -> String {
    let mut secrets: Vec<&str> = entry
        .env
        .values()
        .chain(entry.headers.values())
        .map(String::as_str)
        .filter(|v| !v.is_empty())
        .collect();
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));

    let mut scrubbed = msg.to_string();
    for secret in secrets {
        scrubbed = scrubbed.replace(secret, "[REDACTED]");
    }
    scrubbed
}

fn redacted_entry_json(entry: &UpstreamEntry) -> Value {
    let header_keys: Vec<&str> = entry.headers.keys().map(String::as_str).collect();
    let env_keys: Vec<&str> = entry.env.keys().map(String::as_str).collect();
    let redacted_command = entry.command.as_deref().map(redact_command);
    let redacted_url = entry.url.as_deref().map(redact_url);
    json!({
        "name": entry.name,
        "host": entry.host,
        "transport": entry.transport,
        "command": redacted_command,
        "url": redacted_url,
        "cwd": entry.cwd,
        "env_keys": env_keys,
        "header_keys": header_keys,
        "timeout_secs": entry.timeout_secs
    })
}
