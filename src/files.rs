use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::executor::{ExecConfig, ExecRequest, run_exec};
use crate::shell::{is_local_host, resolve_local_path, shell_quote};

pub struct ReadFileRequest<'a> {
    pub path: &'a str,
    pub host: Option<&'a str>,
    pub offset_line: Option<usize>,
    pub max_lines: Option<usize>,
}

pub struct WriteFileRequest<'a> {
    pub path: &'a str,
    pub content: &'a str,
    pub host: Option<&'a str>,
    pub create_dirs: bool,
}

pub async fn read_file(cfg: &ExecConfig, req: ReadFileRequest<'_>) -> Result<String, String> {
    let raw = if is_local_host(req.host) {
        let resolved = resolve_local_path(&cfg.default_cwd, req.path);
        let bytes = tokio::fs::read(&resolved)
            .await
            .map_err(|e| format!("failed to read {}: {e}", resolved.display()))?;
        let capped = bytes.len().min(cfg.max_output_bytes);
        String::from_utf8_lossy(&bytes[..capped]).into_owned()
    } else {
        let out = run_exec(
            cfg,
            ExecRequest {
                command: format!("cat -- {}", shell_quote(req.path)),
                host: req.host.map(str::to_string),
                cwd: None,
                timeout_secs: Some(30),
                env: None,
            },
        )
        .await?;
        if out.exit_code != 0 {
            return Err(format!(
                "remote read_file failed (exit {}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
        out.stdout
    };

    if req.offset_line.is_none() && req.max_lines.is_none() {
        return Ok(raw);
    }

    let start = req.offset_line.unwrap_or(1).saturating_sub(1);
    let lines: Vec<&str> = raw.lines().collect();
    if start >= lines.len() {
        return Ok(String::new());
    }
    let slice = match req.max_lines {
        Some(n) => &lines[start..(start + n).min(lines.len())],
        None => &lines[start..],
    };
    Ok(slice.join("\n"))
}

pub async fn write_file(cfg: &ExecConfig, req: WriteFileRequest<'_>) -> Result<usize, String> {
    if is_local_host(req.host) {
        let resolved = resolve_local_path(&cfg.default_cwd, req.path);
        if req.create_dirs
            && let Some(parent) = resolved.parent()
        {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| format!("failed to create parent dirs: {e}"))?;
        }
        tokio::fs::write(&resolved, req.content.as_bytes())
            .await
            .map_err(|e| format!("failed to write {}: {e}", resolved.display()))?;
        return Ok(req.content.len());
    }

    let remote_host = req.host.unwrap_or("local");
    let quoted_path = shell_quote(req.path);
    let remote_cmd = if req.create_dirs {
        format!("mkdir -p -- \"$(dirname -- {quoted_path})\" && cat > {quoted_path}")
    } else {
        format!("cat > {quoted_path}")
    };

    let mut child = Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-T",
            "--",
            remote_host,
            &remote_cmd,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("failed to spawn ssh for write_file: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(req.content.as_bytes())
            .await
            .map_err(|e| format!("failed to stream content to ssh: {e}"))?;
        let _ = stdin.shutdown().await;
    }

    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .map_err(|_| "remote write_file timed out".to_string())?
        .map_err(|e| format!("ssh write_file error: {e}"))?;

    if !output.status.success() {
        return Err(format!(
            "remote write_file failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    Ok(req.content.len())
}
