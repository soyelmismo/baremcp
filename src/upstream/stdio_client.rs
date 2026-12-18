use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::time::Instant;
use uuid::Uuid;

use crate::executor::{ExecConfig, ensure_ssh_control_master};
use crate::mcp::PROTOCOL_VERSION;
use crate::shell::{
    is_local_host, is_valid_env_key, shell_quote, ssh_control_socket_path,
    ssh_strict_host_key_checking, validate_ssh_host,
};
use crate::upstream::registry::UpstreamEntry;

const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SKIPPED_LINES: usize = 256;

struct ChildGroupGuard {
    child: Child,
    disarmed: bool,
}

impl ChildGroupGuard {
    fn new(child: Child) -> Self {
        Self {
            child,
            disarmed: false,
        }
    }
}

impl Drop for ChildGroupGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            #[cfg(unix)]
            if let Some(pid) = self.child.id() {
                let _ = std::process::Command::new("kill")
                    .args(["-KILL", "--", &format!("-{pid}")])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
            }
        }
    }
}

pub async fn stdio_request(
    exec_cfg: &ExecConfig,
    entry: &UpstreamEntry,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let command_str = entry
        .command
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("MCP '{}' is missing stdio command", entry.name))?;

    let timeout_secs = entry
        .timeout_secs
        .unwrap_or(exec_cfg.default_timeout_secs)
        .clamp(1, 3600);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);

    let local = is_local_host(Some(&entry.host));
    let mut remote_env_pairs: Vec<(&str, &str)> = Vec::new();
    let mut remote_env_sentinel: Option<String> = None;

    let mut cmd = if local {
        let mut c = Command::new("bash");
        if let Some(cwd_str) = entry.cwd.as_deref().filter(|s| !s.is_empty()) {
            let p = PathBuf::from(cwd_str);
            let resolved = if p.is_absolute() {
                p
            } else {
                exec_cfg.default_cwd.join(p)
            };
            let meta = tokio::fs::metadata(&resolved).await.map_err(|e| {
                format!(
                    "invalid cwd '{}' for MCP '{}': {e}",
                    resolved.display(),
                    entry.name
                )
            })?;
            if !meta.is_dir() {
                return Err(format!(
                    "invalid cwd '{}' for MCP '{}': not a directory",
                    resolved.display(),
                    entry.name
                ));
            }
            let canonical = tokio::fs::canonicalize(&resolved).await.map_err(|e| {
                format!(
                    "failed to canonicalize cwd '{}' for MCP '{}': {e}",
                    resolved.display(),
                    entry.name
                )
            })?;
            let wrapped = format!(
                "cd -- {} || exit 1; {command_str}",
                shell_quote(&canonical.to_string_lossy())
            );
            c.arg("-l").arg("-c").arg(wrapped);
            c.current_dir(&canonical);
        } else {
            c.arg("-l").arg("-c").arg(command_str);
            c.current_dir(&exec_cfg.default_cwd);
        }
        c.env_remove("BAREMCP_TOKEN");
        c.env_remove("BAREMCP_ADMIN_TOKEN");
        for (k, v) in &entry.env {
            if is_valid_env_key(k) {
                c.env(k, v);
            }
        }
        c
    } else {
        validate_ssh_host(&entry.host)?;
        for (k, v) in &entry.env {
            if is_valid_env_key(k) {
                if v.contains('\0') {
                    return Err(format!(
                        "invalid env value for key '{k}' in MCP '{}': contains NUL byte",
                        entry.name
                    ));
                }
                remote_env_pairs.push((k.as_str(), v.as_str()));
            }
        }
        if !remote_env_pairs.is_empty() {
            let mut sentinel = format!("__BAREMCP_ENV_END_{}__", Uuid::new_v4().simple());
            while remote_env_pairs
                .iter()
                .any(|(k, v)| k.contains(&sentinel) || v.contains(&sentinel))
            {
                sentinel = format!("__BAREMCP_ENV_END_{}__", Uuid::new_v4().simple());
            }
            remote_env_sentinel = Some(sentinel);
        }

        let socket_path = ssh_control_socket_path(&entry.host)?;
        let control_path_opt = format!("ControlPath={}", socket_path.display());
        ensure_ssh_control_master(&entry.host, &control_path_opt, deadline).await;
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return Err("upstream MCP timed out establishing SSH connection".to_string());
        }

        let remote_cmd = build_remote_exec_command(
            command_str,
            entry.cwd.as_deref(),
            remote_env_sentinel.as_deref(),
        );
        let mut c = Command::new("ssh");
        c.args([
            "-o",
            &control_path_opt,
            "-o",
            "ControlMaster=no",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "TCPKeepAlive=yes",
            "-o",
            ssh_strict_host_key_checking(),
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-T",
            "--",
            &entry.host,
            &remote_cmd,
        ]);
        c
    };

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    #[cfg(unix)]
    cmd.process_group(0);

    let child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn upstream MCP '{}': {e}", entry.name))?;
    let mut guard = ChildGroupGuard::new(child);

    let mut stdin = guard
        .child
        .stdin
        .take()
        .ok_or_else(|| "missing upstream MCP stdin".to_string())?;
    let stdout = guard
        .child
        .stdout
        .take()
        .ok_or_else(|| "missing upstream MCP stdout".to_string())?;
    let mut reader = BufReader::new(stdout);

    let result = async {
        if let Some(ref sentinel) = remote_env_sentinel {
            send_remote_env_preamble(&mut stdin, &remote_env_pairs, sentinel, deadline).await?;
        }
        run_mcp_session(&mut stdin, &mut reader, method, params, deadline).await
    }
    .await;

    drop(stdin);
    terminate_child(&mut guard).await;
    result
}

fn build_remote_exec_command(
    command: &str,
    cwd: Option<&str>,
    env_sentinel: Option<&str>,
) -> String {
    let mut prefix = String::new();
    if let Some(sentinel) = env_sentinel {
        prefix.push_str("while IFS= read -r -d '' __bm_k; do [ \"$__bm_k\" = ");
        prefix.push_str(&shell_quote(sentinel));
        prefix.push_str(
            " ] && break; IFS= read -r -d '' __bm_v || exit 1; export \"$__bm_k=$__bm_v\"; done; unset __bm_k __bm_v; ",
        );
    }
    if let Some(dir) = cwd.filter(|d| !d.is_empty()) {
        prefix.push_str("cd -- ");
        prefix.push_str(&shell_quote(dir));
        prefix.push_str(" || exit 1; ");
    }
    let full = format!("{prefix}{command}");
    format!("bash -l -c {}", shell_quote(&full))
}

async fn send_remote_env_preamble<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    env_pairs: &[(&str, &str)],
    sentinel: &str,
    deadline: Instant,
) -> Result<(), String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("upstream MCP timed out".to_string());
    }
    let mut payload = Vec::new();
    for (k, v) in env_pairs {
        payload.extend_from_slice(k.as_bytes());
        payload.push(0);
        payload.extend_from_slice(v.as_bytes());
        payload.push(0);
    }
    payload.extend_from_slice(sentinel.as_bytes());
    payload.push(0);
    tokio::time::timeout(remaining, async {
        writer.write_all(&payload).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| "upstream MCP env preamble write timed out".to_string())?
    .map_err(|e| format!("upstream MCP env preamble write error: {e}"))
}

async fn run_mcp_session<R: tokio::io::AsyncRead + Unpin, W: tokio::io::AsyncWrite + Unpin>(
    stdin: &mut W,
    reader: &mut BufReader<R>,
    method: &str,
    params: Value,
    deadline: Instant,
) -> Result<Value, String> {
    let init_req = json!({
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
    send_json_line(stdin, &init_req, deadline).await?;
    let init_resp = read_response_for_id(reader, 1, deadline).await?;
    if let Some(err) = init_resp.get("error").filter(|v| !v.is_null()) {
        return Err(format!("upstream initialize error: {err}"));
    }

    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    send_json_line(stdin, &notif, deadline).await?;

    let req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": method,
        "params": params
    });
    send_json_line(stdin, &req, deadline).await?;
    let resp = read_response_for_id(reader, 2, deadline).await?;
    if let Some(err) = resp.get("error").filter(|v| !v.is_null()) {
        return Err(format!("upstream {method} error: {err}"));
    }
    resp.get("result")
        .cloned()
        .ok_or_else(|| format!("upstream {method} response missing 'result'"))
}

async fn send_json_line<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
    deadline: Instant,
) -> Result<(), String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("upstream MCP timed out".to_string());
    }
    let mut line =
        serde_json::to_string(value).map_err(|e| format!("failed to encode MCP request: {e}"))?;
    line.push('\n');
    tokio::time::timeout(remaining, async {
        writer.write_all(line.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| "upstream MCP write timed out".to_string())?
    .map_err(|e| format!("upstream MCP write error: {e}"))
}

async fn read_response_for_id<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    expected_id: i64,
    deadline: Instant,
) -> Result<Value, String> {
    for _ in 0..MAX_SKIPPED_LINES {
        let Some(line) = read_bounded_line(reader, deadline).await? else {
            return Err("upstream MCP closed stdout before responding".to_string());
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("id").and_then(Value::as_i64) == Some(expected_id)
            && val.get("method").is_none()
            && (val.get("result").is_some() || val.get("error").is_some_and(|e| !e.is_null()))
        {
            return Ok(val);
        }
    }
    Err("upstream MCP exceeded maximum non-matching stdout lines".to_string())
}

async fn read_bounded_line<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    deadline: Instant,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("upstream MCP timed out waiting for response".to_string());
        }
        let available = tokio::time::timeout(remaining, reader.fill_buf())
            .await
            .map_err(|_| "upstream MCP read timed out".to_string())?
            .map_err(|e| format!("upstream MCP read error: {e}"))?;

        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > MAX_LINE_BYTES {
                reader.consume(take);
                return Err("upstream MCP response line exceeded 2 MiB limit".to_string());
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(take);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }

        let len = available.len();
        if buf.len().saturating_add(len) > MAX_LINE_BYTES {
            reader.consume(len);
            return Err("upstream MCP response line exceeded 2 MiB limit".to_string());
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

async fn terminate_child(guard: &mut ChildGroupGuard) {
    #[cfg(unix)]
    if let Some(pid) = guard.child.id() {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    let _ = guard.child.kill().await;
    let _ = tokio::time::timeout(Duration::from_millis(250), guard.child.wait()).await;
    guard.disarmed = true;
}
