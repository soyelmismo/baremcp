use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::shell::{
    build_stdin_script, is_local_host, is_valid_env_key, read_capped, ssh_control_socket_path,
    validate_ssh_host,
};

#[derive(Debug, Clone)]
pub struct ExecConfig {
    pub default_cwd: PathBuf,
    pub default_timeout_secs: u64,
    pub max_output_bytes: usize,
}

#[derive(Debug, Deserialize)]
pub struct ExecRequest {
    pub command: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Serialize)]
pub struct ExecOutput {
    pub host: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
}

pub async fn run_exec(cfg: &ExecConfig, req: ExecRequest) -> Result<ExecOutput, String> {
    let timeout_secs = req
        .timeout_secs
        .unwrap_or(cfg.default_timeout_secs)
        .clamp(1, 3600);
    let local = is_local_host(req.host.as_deref());
    let host_label = if local {
        "local".to_string()
    } else {
        req.host.clone().unwrap_or_else(|| "local".to_string())
    };

    let mut cmd = if local {
        let mut c = Command::new("bash");
        c.arg("-l").arg("-s");
        let effective_cwd = req
            .cwd
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| cfg.default_cwd.clone());
        c.current_dir(effective_cwd);
        if let Some(vars) = &req.env {
            for (k, v) in vars {
                if is_valid_env_key(k) {
                    c.env(k, v);
                }
            }
        }
        c
    } else {
        validate_ssh_host(&host_label)?;
        let socket_path = ssh_control_socket_path(&host_label)?;
        let control_path_opt = format!("ControlPath={}", socket_path.display());

        let mut c = Command::new("ssh");
        c.args([
            "-o",
            &control_path_opt,
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=300",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "TCPKeepAlive=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-T",
            "--",
            &host_label,
            "bash -l -s",
        ]);
        c
    };

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn process: {e}"))?;

    let stdin_script = if local {
        build_stdin_script(&req.command, None, None, false)
    } else {
        build_stdin_script(&req.command, req.cwd.as_deref(), req.env.as_ref(), true)
    };

    if let Some(mut stdin) = child.stdin.take() {
        let write_res = stdin.write_all(stdin_script.as_bytes()).await;
        let _ = stdin.shutdown().await;
        if let Err(e) = write_res {
            return Err(format!("failed to write command to stdin: {e}"));
        }
    }

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "missing child stdout".to_string())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "missing child stderr".to_string())?;

    let max_bytes = cfg.max_output_bytes;
    let stdout_task = tokio::spawn(read_capped(stdout_pipe, max_bytes));
    let stderr_task = tokio::spawn(read_capped(stderr_pipe, max_bytes));

    let wait_res = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await;

    let (exit_code, timed_out) = match wait_res {
        Ok(Ok(status)) => (status.code().unwrap_or(-1), false),
        Ok(Err(e)) => return Err(format!("failed waiting for process: {e}")),
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            (-1, true)
        }
    };

    let (stdout, out_trunc) = stdout_task
        .await
        .map_err(|e| format!("stdout reader join error: {e}"))?
        .map_err(|e| format!("stdout read error: {e}"))?;
    let (stderr, err_trunc) = stderr_task
        .await
        .map_err(|e| format!("stderr reader join error: {e}"))?
        .map_err(|e| format!("stderr read error: {e}"))?;

    Ok(ExecOutput {
        host: host_label,
        exit_code,
        stdout,
        stderr,
        timed_out,
        truncated: out_trunc || err_trunc,
    })
}
