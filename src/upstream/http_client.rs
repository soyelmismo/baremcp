use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use uuid::Uuid;

use crate::executor::{ExecConfig, ExecRequest, run_exec};
use crate::mcp::PROTOCOL_VERSION;
use crate::shell::is_local_host;
use crate::upstream::registry::UpstreamEntry;

const MAX_SESSION_ID_LEN: usize = 512;
const MAX_CONNECT_TIMEOUT_SECS: u64 = 10;
const NOTIFY_TIMEOUT_CAP_SECS: u64 = 5;
const DELETE_TIMEOUT_CAP_SECS: u64 = 3;

pub async fn http_request(
    exec_cfg: &ExecConfig,
    entry: &UpstreamEntry,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let raw_url = entry
        .url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("MCP '{}' is missing http url", entry.name))?;
    let url = validate_url(raw_url)?;
    validate_headers(&entry.headers)?;

    let timeout_secs = entry
        .timeout_secs
        .unwrap_or(exec_cfg.default_timeout_secs)
        .clamp(1, 3600);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);

    let init_timeout = remaining_secs(deadline)
        .ok_or_else(|| format!("upstream HTTP MCP '{}' timed out", entry.name))?;
    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "baremcp",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    });
    let (init_resp, session_id) =
        curl_json_rpc(exec_cfg, entry, url, &init_payload, 1, None, init_timeout).await?;
    if let Some(err) = init_resp.get("error").filter(|v| !v.is_null()) {
        cleanup_session(exec_cfg, entry, url, session_id.as_deref(), deadline).await;
        return Err(format!("upstream initialize error: {err}"));
    }

    if let Some(rem) = remaining_secs(deadline) {
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let _ = curl_fire_and_forget(
            exec_cfg,
            entry,
            url,
            "POST",
            Some(&notif),
            session_id.as_deref(),
            rem.min(NOTIFY_TIMEOUT_CAP_SECS),
        )
        .await;
    }

    let call_timeout = match remaining_secs(deadline) {
        Some(rem) => rem,
        None => {
            cleanup_session(exec_cfg, entry, url, session_id.as_deref(), deadline).await;
            return Err(format!("upstream HTTP MCP '{}' timed out", entry.name));
        }
    };
    let call_payload = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": method,
        "params": params
    });
    let call_result = curl_json_rpc(
        exec_cfg,
        entry,
        url,
        &call_payload,
        2,
        session_id.as_deref(),
        call_timeout,
    )
    .await;

    cleanup_session(exec_cfg, entry, url, session_id.as_deref(), deadline).await;

    let (resp, _) = call_result?;
    if let Some(err) = resp.get("error").filter(|v| !v.is_null()) {
        return Err(format!("upstream {method} error: {err}"));
    }
    resp.get("result")
        .cloned()
        .ok_or_else(|| format!("upstream {method} response missing 'result'"))
}

async fn cleanup_session(
    exec_cfg: &ExecConfig,
    entry: &UpstreamEntry,
    url: &str,
    session_id: Option<&str>,
    deadline: Instant,
) {
    if let Some(sid) = session_id {
        let timeout_secs = remaining_secs(deadline).map_or(DELETE_TIMEOUT_CAP_SECS, |rem| {
            rem.min(DELETE_TIMEOUT_CAP_SECS)
        });
        let _ = curl_fire_and_forget(
            exec_cfg,
            entry,
            url,
            "DELETE",
            None,
            Some(sid),
            timeout_secs,
        )
        .await;
    }
}

fn remaining_secs(deadline: Instant) -> Option<u64> {
    let rem = deadline.checked_duration_since(Instant::now())?;
    if rem.is_zero() {
        None
    } else {
        Some(rem.as_secs().max(1))
    }
}

fn extract_url_host(rest: &str) -> Option<String> {
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.is_empty() {
        return None;
    }
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let end = bracketed.find(']')?;
        let host = &bracketed[..end];
        if host.is_empty() {
            return None;
        }
        return Some(host.to_ascii_lowercase());
    }
    let host = host_port.split(':').next()?;
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn is_blocked_metadata_host(host: &str) -> bool {
    let h = host.trim_end_matches('.');
    if matches!(
        h,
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
    false
}

fn validate_url(url: &str) -> Result<&str, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid upstream HTTP url: contains control or whitespace characters".into());
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| {
            "invalid upstream HTTP url: only http:// and https:// are allowed".to_string()
        })?;
    let Some(host) = extract_url_host(rest) else {
        return Err("invalid upstream HTTP url: missing host".into());
    };
    if is_blocked_metadata_host(&host) {
        return Err(format!(
            "invalid upstream HTTP url: link-local/metadata host '{host}' is blocked"
        ));
    }
    Ok(trimmed)
}

fn is_reserved_upstream_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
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
    )
}

fn validate_headers(headers: &BTreeMap<String, String>) -> Result<(), String> {
    for (k, v) in headers {
        if k.is_empty()
            || k.chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == ':')
        {
            return Err(format!("invalid upstream HTTP header name '{k}'"));
        }
        if is_reserved_upstream_header(k) {
            return Err(format!(
                "invalid upstream HTTP header '{k}': reserved transport header cannot be overridden"
            ));
        }
        if v.chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0' || (c.is_control() && c != '\t'))
        {
            return Err(format!("invalid upstream HTTP header value for '{k}'"));
        }
    }
    Ok(())
}

fn validate_session_id(sid: &str) -> Result<&str, String> {
    let trimmed = sid.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SESSION_ID_LEN
        || trimmed
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_control())
    {
        return Err("invalid upstream Mcp-Session-Id header".into());
    }
    Ok(trimmed)
}

fn curl_config_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out
}

fn unique_heredoc_delim(prefix: &str, content: &str) -> String {
    loop {
        let candidate = format!("{prefix}_{}", Uuid::new_v4().simple());
        if !content.contains(&candidate) {
            return candidate;
        }
    }
}

fn build_curl_script(
    url: &str,
    headers: &BTreeMap<String, String>,
    session_id: Option<&str>,
    http_method: &str,
    body: Option<&str>,
    include_response_headers: bool,
    timeout_secs: u64,
) -> Result<String, String> {
    let url = validate_url(url)?;
    validate_headers(headers)?;
    let validated_sid = match session_id.filter(|s| !s.is_empty()) {
        Some(sid) => Some(validate_session_id(sid)?),
        None => None,
    };

    let mut cfg = String::new();
    cfg.push_str("url = \"");
    cfg.push_str(&curl_config_escape(url));
    cfg.push_str("\"\n");
    if body.is_some() {
        cfg.push_str("header = \"Content-Type: application/json\"\n");
    }
    cfg.push_str("header = \"Accept: application/json, text/event-stream\"\n");
    for (k, v) in headers {
        let line = format!("{k}: {v}");
        cfg.push_str("header = \"");
        cfg.push_str(&curl_config_escape(&line));
        cfg.push_str("\"\n");
    }
    if let Some(sid) = validated_sid {
        let line = format!("Mcp-Session-Id: {sid}");
        cfg.push_str("header = \"");
        cfg.push_str(&curl_config_escape(&line));
        cfg.push_str("\"\n");
    }

    let cfg_delim = unique_heredoc_delim("BAREMCP_CURL_CFG", &cfg);
    let conn_timeout = timeout_secs.min(MAX_CONNECT_TIMEOUT_SECS);
    let inc_flag = if include_response_headers { " -i" } else { "" };
    let redirect_out = if include_response_headers {
        ""
    } else {
        " >/dev/null"
    };

    let mut script = format!(
        "umask 077\ncfg_file=\"$(mktemp)\" || exit 1\ntrap 'rm -f \"$cfg_file\"' EXIT\ncat <<'{cfg_delim}' >\"$cfg_file\"\n{cfg}{cfg_delim}\nexec 3<\"$cfg_file\"\nrm -f \"$cfg_file\"\ncurl -sS{inc_flag} -g --proto =http,https --connect-timeout {conn_timeout} --max-time {timeout_secs} -X {http_method} --config /dev/fd/3"
    );

    if let Some(body_str) = body {
        let body_delim = unique_heredoc_delim("BAREMCP_CURL_BODY", body_str);
        script.push_str(&format!(
            " --data-binary @-{redirect_out} <<'{body_delim}'\n{body_str}\n{body_delim}\n"
        ));
    } else {
        script.push_str(&format!("{redirect_out}\n"));
    }

    Ok(script)
}

async fn curl_fire_and_forget(
    exec_cfg: &ExecConfig,
    entry: &UpstreamEntry,
    url: &str,
    http_method: &str,
    payload: Option<&Value>,
    session_id: Option<&str>,
    timeout_secs: u64,
) -> Result<(), String> {
    let body = match payload {
        Some(p) => {
            Some(serde_json::to_string(p).map_err(|e| format!("failed to encode request: {e}"))?)
        }
        None => None,
    };
    let cmd = build_curl_script(
        url,
        &entry.headers,
        session_id,
        http_method,
        body.as_deref(),
        false,
        timeout_secs,
    )?;
    let host = if is_local_host(Some(&entry.host)) {
        None
    } else {
        Some(entry.host.clone())
    };
    let _ = run_exec(
        exec_cfg,
        ExecRequest {
            command: cmd,
            host,
            cwd: None,
            timeout_secs: Some(timeout_secs),
            env: None,
        },
    )
    .await;
    Ok(())
}

async fn curl_json_rpc(
    exec_cfg: &ExecConfig,
    entry: &UpstreamEntry,
    url: &str,
    payload: &Value,
    expected_id: i64,
    session_id: Option<&str>,
    timeout_secs: u64,
) -> Result<(Value, Option<String>), String> {
    let body =
        serde_json::to_string(payload).map_err(|e| format!("failed to encode request: {e}"))?;
    let cmd = build_curl_script(
        url,
        &entry.headers,
        session_id,
        "POST",
        Some(&body),
        true,
        timeout_secs,
    )?;
    let host = if is_local_host(Some(&entry.host)) {
        None
    } else {
        Some(entry.host.clone())
    };
    let out = run_exec(
        exec_cfg,
        ExecRequest {
            command: cmd,
            host,
            cwd: None,
            timeout_secs: Some(timeout_secs),
            env: None,
        },
    )
    .await?;

    if out.timed_out {
        return Err(format!("upstream HTTP MCP '{}' timed out", entry.name));
    }
    if out.exit_code != 0 {
        return Err(format!(
            "upstream HTTP MCP '{}' curl failed (exit {}): {}",
            entry.name,
            out.exit_code,
            out.stderr.trim()
        ));
    }
    if out.truncated {
        return Err("upstream HTTP response exceeded max_output_bytes".to_string());
    }

    parse_http_response(&out.stdout, expected_id)
}

pub fn parse_http_response(raw: &str, expected_id: i64) -> Result<(Value, Option<String>), String> {
    let (headers_block, body) = split_final_http_response(raw)
        .ok_or_else(|| "malformed HTTP response from upstream MCP".to_string())?;

    let status_code = headers_block
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(format!(
            "upstream HTTP MCP returned status {status_code}: {}",
            body.trim()
        ));
    }

    let mut session_id = None;
    for line in headers_block.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("mcp-session-id")
        {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                session_id = Some(validate_session_id(trimmed)?.to_string());
            }
        }
    }

    let json_val = parse_json_or_sse_body(body, expected_id)?;
    Ok((json_val, session_id))
}

fn split_header_body(input: &str) -> Option<(&str, &str)> {
    let crlf = input.find("\r\n\r\n").map(|idx| (idx, 4));
    let lf = input.find("\n\n").map(|idx| (idx, 2));
    let (idx, sep_len) = match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a.0 <= b.0 {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    Some((&input[..idx], &input[idx + sep_len..]))
}

fn split_final_http_response(raw: &str) -> Option<(&str, &str)> {
    let mut rest = raw;
    loop {
        let (head, tail) = split_header_body(rest)?;
        let first_line = head.lines().next().unwrap_or("");
        let status_code = first_line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let is_informational = first_line.starts_with("HTTP/") && (100..200).contains(&status_code);
        let is_proxy_connect = first_line.starts_with("HTTP/")
            && status_code == 200
            && first_line
                .to_ascii_lowercase()
                .contains("connection established");
        let next = tail.trim_start_matches(['\r', '\n']);
        if (is_informational || is_proxy_connect) && next.starts_with("HTTP/") {
            rest = next;
            continue;
        }
        return Some((head, tail));
    }
}

fn is_matching_rpc_response(value: &Value, expected_id: i64) -> bool {
    value.is_object()
        && value.get("method").is_none()
        && value.get("id").and_then(Value::as_i64) == Some(expected_id)
}

fn parse_json_or_sse_body(body: &str, expected_id: i64) -> Result<Value, String> {
    let trimmed = body.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        if is_matching_rpc_response(&v, expected_id) {
            return Ok(v);
        }
        if let Some(items) = v.as_array()
            && let Some(matched) = items
                .iter()
                .find(|item| is_matching_rpc_response(item, expected_id))
        {
            return Ok(matched.clone());
        }
        return Err(format!(
            "upstream HTTP MCP JSON response did not match expected id {expected_id}"
        ));
    }

    let normalized = body.replace("\r\n", "\n");
    let mut event_lines: Vec<&str> = Vec::new();
    for line in normalized.split('\n') {
        if line.is_empty() {
            if let Some(matched) = parse_sse_event(&mut event_lines, expected_id) {
                return Ok(matched);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let data = rest.strip_prefix(' ').unwrap_or(rest);
            event_lines.push(data);
        }
    }
    if let Some(matched) = parse_sse_event(&mut event_lines, expected_id) {
        return Ok(matched);
    }

    Err(format!(
        "upstream HTTP MCP returned no JSON-RPC response for id {expected_id}"
    ))
}

fn parse_sse_event(event_lines: &mut Vec<&str>, expected_id: i64) -> Option<Value> {
    if event_lines.is_empty() {
        return None;
    }
    let joined = event_lines.join("\n");
    event_lines.clear();
    let parsed = serde_json::from_str::<Value>(joined.trim()).ok()?;
    if is_matching_rpc_response(&parsed, expected_id) {
        Some(parsed)
    } else {
        None
    }
}
