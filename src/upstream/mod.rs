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
    validate_entry, validate_env, validate_headers, validate_upstream_name, validate_upstream_url,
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
                        ("query", req.query.is_some()),
                        ("names_only", req.names_only.is_some()),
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
                        ("query", req.query.is_some()),
                        ("names_only", req.names_only.is_some()),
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
                validate_entry(&entry).map_err(McpActionError::InvalidParams)?;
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
                        ("query", req.query.is_some()),
                        ("names_only", req.names_only.is_some()),
                    ],
                )?;
                let name = req
                    .name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        McpActionError::InvalidParams("action 'remove' requires 'name'".to_string())
                    })?;
                validate_upstream_name(name).map_err(McpActionError::InvalidParams)?;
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
                validate_upstream_name(name).map_err(McpActionError::InvalidParams)?;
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
                let raw_tools = result
                    .get("tools")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let total_tools = raw_tools.len();
                let query_lc = req
                    .query
                    .as_deref()
                    .map(|q| q.trim().to_ascii_lowercase())
                    .filter(|q| !q.is_empty());
                let names_only = req.names_only.unwrap_or(false);
                let filtered: Vec<Value> = raw_tools
                    .into_iter()
                    .filter(|t| {
                        let Some(ref q) = query_lc else {
                            return true;
                        };
                        let name_match = t
                            .get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s.to_ascii_lowercase().contains(q));
                        let desc_match = t
                            .get("description")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s.to_ascii_lowercase().contains(q));
                        name_match || desc_match
                    })
                    .map(|t| {
                        if names_only {
                            let mut obj = serde_json::Map::new();
                            if let Some(n) = t.get("name") {
                                obj.insert("name".to_string(), n.clone());
                            }
                            if let Some(d) = t.get("description") {
                                obj.insert("description".to_string(), d.clone());
                            }
                            Value::Object(obj)
                        } else {
                            t
                        }
                    })
                    .collect();
                Ok(json!({
                    "mcp": entry.name,
                    "host": entry.host,
                    "total_tools": total_tools,
                    "tools": filtered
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
                        ("query", req.query.is_some()),
                        ("names_only", req.names_only.is_some()),
                    ],
                )?;
                let name = req
                    .name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        McpActionError::InvalidParams("action 'call' requires 'name'".to_string())
                    })?;
                validate_upstream_name(name).map_err(McpActionError::InvalidParams)?;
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
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub names_only: Option<bool>,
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

fn is_sensitive_header_name(name: &str) -> bool {
    is_sensitive_name(name) || name.to_ascii_uppercase().contains("COOKIE")
}

fn is_sensitive_flag(flag: &str) -> bool {
    let trimmed = flag.trim_start_matches('-');
    !trimmed.is_empty() && is_sensitive_name(trimmed)
}

fn is_header_flag(flag: &str) -> bool {
    flag == "-H" || flag == "--header"
}

fn strip_surrounding_quotes(s: &str) -> (&str, Option<char>) {
    if s.len() >= 2 {
        if s.starts_with('"') && s.ends_with('"') {
            return (&s[1..s.len() - 1], Some('"'));
        }
        if s.starts_with('\'') && s.ends_with('\'') {
            return (&s[1..s.len() - 1], Some('\''));
        }
    }
    (s, None)
}

fn strip_auth_scheme(value: &str) -> Option<(&'static str, &str)> {
    let trimmed = value.trim();
    if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
        && let Some(rest) = trimmed.get(7..)
    {
        let cred = rest.trim();
        if !cred.is_empty() {
            return Some(("Bearer", cred));
        }
    }
    if trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("basic "))
        && let Some(rest) = trimmed.get(6..)
    {
        let cred = rest.trim();
        if !cred.is_empty() {
            return Some(("Basic", cred));
        }
    }
    None
}

fn is_http_url(s: &str) -> bool {
    s.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || s.get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

fn is_sensitive_header_arg(arg: &str) -> bool {
    let (unquoted, _) = strip_surrounding_quotes(arg);
    if let Some((hdr_name, hdr_val)) = unquoted.split_once(':') {
        is_sensitive_header_name(hdr_name.trim()) || strip_auth_scheme(hdr_val).is_some()
    } else {
        strip_auth_scheme(unquoted).is_some()
    }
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum NextTokenMode {
    Normal,
    RedactAlways,
    RedactIfSensitiveHeader,
}

fn redact_token_value(token: &str) -> Option<String> {
    let (unquoted, quote) = strip_surrounding_quotes(token);
    if let Some((scheme, _)) = strip_auth_scheme(unquoted) {
        return Some(match quote {
            Some(q) => format!("{q}{scheme} [REDACTED]{q}"),
            None => format!("{scheme} [REDACTED]"),
        });
    }
    if is_http_url(unquoted) {
        let redacted = redact_url(unquoted);
        return Some(match quote {
            Some(q) => format!("{q}{redacted}{q}"),
            None => redacted,
        });
    }
    None
}

fn redact_command(cmd: &str) -> String {
    let tokens = split_command_tokens(cmd);
    let mut out = Vec::with_capacity(tokens.len());
    let mut next_mode = NextTokenMode::Normal;

    for token in tokens {
        match next_mode {
            NextTokenMode::RedactAlways => {
                out.push("[REDACTED]".to_string());
                next_mode = NextTokenMode::Normal;
                continue;
            }
            NextTokenMode::RedactIfSensitiveHeader => {
                next_mode = NextTokenMode::Normal;
                if is_sensitive_header_arg(&token) {
                    out.push("[REDACTED]".to_string());
                    continue;
                }
                if let Some(redacted) = redact_token_value(&token) {
                    out.push(redacted);
                    continue;
                }
                out.push(token);
                continue;
            }
            NextTokenMode::Normal => {}
        }

        let (unquoted_tok, _) = strip_surrounding_quotes(&token);
        if is_http_url(unquoted_tok)
            && let Some(redacted) = redact_token_value(&token)
        {
            out.push(redacted);
            continue;
        }

        if let Some((lhs, rhs)) = token.split_once('=') {
            if is_header_flag(lhs) {
                if is_sensitive_header_arg(rhs) {
                    out.push(format!("{lhs}=[REDACTED]"));
                    continue;
                }
            } else if lhs.starts_with('-') {
                if is_sensitive_flag(lhs) {
                    out.push(format!("{lhs}=[REDACTED]"));
                    continue;
                }
            } else if is_sensitive_name(lhs) {
                out.push(format!("{lhs}=[REDACTED]"));
                continue;
            }
            if let Some(redacted_rhs) = redact_token_value(rhs) {
                out.push(format!("{lhs}={redacted_rhs}"));
                continue;
            }
        } else if is_header_flag(&token) {
            out.push(token);
            next_mode = NextTokenMode::RedactIfSensitiveHeader;
            continue;
        } else if (token.starts_with('-') && is_sensitive_flag(&token))
            || token.eq_ignore_ascii_case("bearer")
            || token.eq_ignore_ascii_case("basic")
        {
            out.push(token);
            next_mode = NextTokenMode::RedactAlways;
            continue;
        } else if let Some(redacted) = redact_token_value(&token) {
            out.push(redacted);
            continue;
        }

        out.push(token);
    }

    out.join(" ")
}

fn push_secret_value(secrets: &mut Vec<String>, raw: &str) {
    let (unquoted, _) = strip_surrounding_quotes(raw);
    let trimmed = unquoted.trim();
    if !trimmed.is_empty() {
        secrets.push(trimmed.to_string());
    }
    if let Some((_, cred)) = strip_auth_scheme(trimmed) {
        secrets.push(cred.to_string());
    }
}

fn push_url_query_secret(secrets: &mut Vec<String>, raw: &str) {
    let (unquoted, _) = strip_surrounding_quotes(raw);
    if !is_http_url(unquoted) {
        return;
    }
    if let Some((_, after_scheme)) = unquoted.split_once("://") {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(after_scheme);
        if let Some((userinfo, _)) = authority.rsplit_once('@')
            && !userinfo.is_empty()
        {
            secrets.push(userinfo.to_string());
            if let Some((_, pass)) = userinfo.split_once(':')
                && !pass.is_empty()
            {
                secrets.push(pass.to_string());
            }
        }
    }
    if let Some((_, query)) = unquoted.split_once('?')
        && !query.is_empty()
    {
        secrets.push(query.to_string());
    }
}

fn push_header_arg_secrets(secrets: &mut Vec<String>, arg: &str) {
    if !is_sensitive_header_arg(arg) {
        return;
    }
    let (unquoted, _) = strip_surrounding_quotes(arg);
    if let Some((_, hdr_val)) = unquoted.split_once(':') {
        push_secret_value(secrets, hdr_val);
    } else {
        push_secret_value(secrets, unquoted);
    }
}

fn extract_command_secrets(cmd: &str) -> Vec<String> {
    let tokens = split_command_tokens(cmd);
    let mut secrets = Vec::new();
    let mut next_mode = NextTokenMode::Normal;

    for token in tokens {
        match next_mode {
            NextTokenMode::RedactAlways => {
                push_secret_value(&mut secrets, &token);
                next_mode = NextTokenMode::Normal;
                continue;
            }
            NextTokenMode::RedactIfSensitiveHeader => {
                next_mode = NextTokenMode::Normal;
                push_header_arg_secrets(&mut secrets, &token);
                push_url_query_secret(&mut secrets, &token);
                continue;
            }
            NextTokenMode::Normal => {}
        }

        let (unquoted_tok, _) = strip_surrounding_quotes(&token);
        if is_http_url(unquoted_tok) {
            push_url_query_secret(&mut secrets, &token);
            continue;
        }

        if let Some((lhs, rhs)) = token.split_once('=') {
            if is_header_flag(lhs) {
                push_header_arg_secrets(&mut secrets, rhs);
            } else if (lhs.starts_with('-') && is_sensitive_flag(lhs))
                || (!lhs.starts_with('-') && is_sensitive_name(lhs))
            {
                push_secret_value(&mut secrets, rhs);
            } else {
                let (unquoted_rhs, _) = strip_surrounding_quotes(rhs);
                if let Some((_, cred)) = strip_auth_scheme(unquoted_rhs) {
                    secrets.push(cred.to_string());
                }
                push_url_query_secret(&mut secrets, rhs);
            }
        } else if is_header_flag(&token) {
            next_mode = NextTokenMode::RedactIfSensitiveHeader;
        } else if (token.starts_with('-') && is_sensitive_flag(&token))
            || token.eq_ignore_ascii_case("bearer")
            || token.eq_ignore_ascii_case("basic")
        {
            next_mode = NextTokenMode::RedactAlways;
        } else {
            let (unquoted, _) = strip_surrounding_quotes(&token);
            if let Some((_, cred)) = strip_auth_scheme(unquoted) {
                secrets.push(cred.to_string());
            }
            push_url_query_secret(&mut secrets, &token);
        }
    }

    secrets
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
    let mut scrubbed = msg.to_string();

    let mut secrets: Vec<String> = Vec::new();

    if let Some(raw_url) = entry.url.as_deref().filter(|s| !s.is_empty()) {
        scrubbed = scrubbed.replace(raw_url, &redact_url(raw_url));
        if let Some((_, query)) = raw_url.split_once('?')
            && !query.is_empty()
        {
            secrets.push(query.to_string());
        }
    }

    for v in entry.env.values() {
        if !v.is_empty() {
            secrets.push(v.clone());
        }
    }

    for v in entry.headers.values() {
        if !v.is_empty() {
            secrets.push(v.clone());
            if let Some((_, cred)) = strip_auth_scheme(v) {
                secrets.push(cred.to_string());
            }
        }
    }

    if let Some(cmd) = entry.command.as_deref() {
        secrets.extend(extract_command_secrets(cmd));
    }

    secrets.retain(|s| !s.is_empty());
    secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();

    for secret in secrets {
        scrubbed = scrubbed.replace(&secret, "[REDACTED]");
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
