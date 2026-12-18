use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::shell::{
    CappedRead, build_stdin_script, is_local_host, is_valid_env_key, read_head_tail_cancelable,
    ssh_control_socket_path, ssh_strict_host_key_checking, validate_ssh_host,
};

#[derive(Debug, Clone)]
pub struct ExecConfig {
    pub default_cwd: PathBuf,
    pub default_timeout_secs: u64,
    pub max_output_bytes: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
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
    pub duration_ms: u64,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
}

fn exit_status_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .or_else(|| status.signal().map(|s| 128 + s))
            .unwrap_or(-1)
    }
    #[cfg(not(unix))]
    {
        status.code().unwrap_or(-1)
    }
}

const MAX_SSH_MASTER_LOCKS: usize = 256;

static SSH_MASTER_LOCKS: OnceLock<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

pub fn ssh_master_lock_for_bounded(
    map: &mut HashMap<String, Arc<tokio::sync::Mutex<()>>>,
    key: &str,
    max_entries: usize,
) -> Arc<tokio::sync::Mutex<()>> {
    if let Some(existing) = map.get(key) {
        return Arc::clone(existing);
    }
    if map.len() >= max_entries {
        map.retain(|_, lock| Arc::strong_count(lock) > 1);
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    if map.len() < max_entries {
        map.insert(key.to_string(), Arc::clone(&lock));
    }
    lock
}

fn ssh_master_lock_for(key: &str) -> Arc<tokio::sync::Mutex<()>> {
    let map_mutex = SSH_MASTER_LOCKS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut map = map_mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    ssh_master_lock_for_bounded(&mut map, key, MAX_SSH_MASTER_LOCKS)
}

async fn remove_stale_ssh_socket(path: &Path) {
    if !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path.extension().and_then(|e| e.to_str()) != Some("sock")
    {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let is_socket = tokio::fs::symlink_metadata(path)
            .await
            .is_ok_and(|m| m.file_type().is_socket());
        if !is_socket {
            return;
        }
    }
    let _ = tokio::fs::remove_file(path).await;
}

pub(crate) async fn ensure_ssh_control_master(
    host_label: &str,
    control_path_opt: &str,
    deadline: Instant,
) {
    let lock_key = control_path_opt
        .strip_prefix("ControlPath=")
        .filter(|s| !s.is_empty())
        .unwrap_or(host_label);
    let master_lock = ssh_master_lock_for(lock_key);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return;
    }
    let Ok(_master_guard) = tokio::time::timeout(remaining, master_lock.lock()).await else {
        return;
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return;
    }

    let mut check_cmd = Command::new("ssh");
    check_cmd
        .args([
            "-O",
            "check",
            "-o",
            control_path_opt,
            "-o",
            "BatchMode=yes",
            "--",
            host_label,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let check_failed_cleanly =
        match tokio::time::timeout(Duration::from_secs(2).min(remaining), check_cmd.status()).await
        {
            Ok(Ok(status)) if status.success() => return,
            Ok(Ok(_)) => true,
            Ok(Err(_)) | Err(_) => false,
        };

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return;
    }

    if check_failed_cleanly
        && let Some(sock_path) = control_path_opt.strip_prefix("ControlPath=")
        && !sock_path.is_empty()
    {
        remove_stale_ssh_socket(Path::new(sock_path)).await;
    }

    let mut master_cmd = Command::new("ssh");
    master_cmd
        .args([
            "-o",
            control_path_opt,
            "-o",
            "ControlMaster=yes",
            "-o",
            "ControlPersist=300",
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
            "-N",
            "-f",
            "--",
            host_label,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let _ = tokio::time::timeout(remaining, master_cmd.status()).await;
}

async fn drain_output(
    mut task: tokio::task::JoinHandle<std::io::Result<CappedRead>>,
    stop_tx: watch::Sender<bool>,
    stream_name: &str,
) -> Result<CappedRead, String> {
    match tokio::time::timeout(Duration::from_millis(250), &mut task).await {
        Ok(join_res) => join_res
            .map_err(|e| format!("{stream_name} reader join error: {e}"))?
            .map_err(|e| format!("{stream_name} read error: {e}")),
        Err(_) => {
            let _ = stop_tx.send(true);
            match tokio::time::timeout(Duration::from_millis(100), &mut task).await {
                Ok(join_res) => join_res
                    .map_err(|e| format!("{stream_name} reader join error: {e}"))?
                    .map_err(|e| format!("{stream_name} read error: {e}")),
                Err(_) => {
                    task.abort();
                    Ok(CappedRead {
                        text: String::new(),
                        truncated: true,
                        total_bytes: 0,
                    })
                }
            }
        }
    }
}

pub async fn run_exec(cfg: &ExecConfig, req: ExecRequest) -> Result<ExecOutput, String> {
    let started_at = Instant::now();
    let timeout_secs = req
        .timeout_secs
        .unwrap_or(cfg.default_timeout_secs)
        .clamp(1, 3600);
    let deadline = started_at + Duration::from_secs(timeout_secs);
    let local = is_local_host(req.host.as_deref());
    let host_label = if local {
        "local".to_string()
    } else {
        req.host.clone().unwrap_or_else(|| "local".to_string())
    };

    let mut local_cwd: Option<PathBuf> = None;

    let mut cmd = if local {
        let mut c = Command::new("bash");
        c.arg("-l").arg("-s");
        let effective_cwd = match req.cwd.as_deref().filter(|s| !s.is_empty()) {
            Some(raw) => {
                let p = PathBuf::from(raw);
                if p.is_absolute() {
                    p
                } else {
                    cfg.default_cwd.join(p)
                }
            }
            None => cfg.default_cwd.clone(),
        };
        let meta = tokio::fs::metadata(&effective_cwd).await.map_err(|e| {
            format!(
                "invalid cwd '{}': cannot access directory: {e}",
                effective_cwd.display()
            )
        })?;
        if !meta.is_dir() {
            return Err(format!(
                "invalid cwd '{}': path is not a directory",
                effective_cwd.display()
            ));
        }
        let canonical_cwd = tokio::fs::canonicalize(&effective_cwd).await.map_err(|e| {
            format!(
                "invalid cwd '{}': cannot canonicalize directory: {e}",
                effective_cwd.display()
            )
        })?;
        c.current_dir(&canonical_cwd);
        local_cwd = Some(canonical_cwd);
        c.env_remove("BAREMCP_ADMIN_TOKEN");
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

        ensure_ssh_control_master(&host_label, &control_path_opt, deadline).await;

        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return Ok(ExecOutput {
                host: host_label,
                exit_code: -1,
                stdout: String::new(),
                stderr: String::new(),
                timed_out: true,
                truncated: false,
                duration_ms: started_at.elapsed().as_millis() as u64,
                stdout_bytes: 0,
                stderr_bytes: 0,
            });
        }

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
            &host_label,
            "bash -l -s",
        ]);
        c
    };

    #[cfg(unix)]
    cmd.process_group(0);

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn process: {e}"))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "missing child stdout".to_string())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "missing child stderr".to_string())?;
    let stdin_pipe = child.stdin.take();

    let max_bytes = cfg.max_output_bytes;
    let (stdout_stop_tx, stdout_stop_rx) = watch::channel(false);
    let (stderr_stop_tx, stderr_stop_rx) = watch::channel(false);
    let stdout_task = tokio::spawn(read_head_tail_cancelable(
        stdout_pipe,
        max_bytes,
        stdout_stop_rx,
    ));
    let stderr_task = tokio::spawn(read_head_tail_cancelable(
        stderr_pipe,
        max_bytes,
        stderr_stop_rx,
    ));

    let stdin_script = if local {
        let cwd_str = local_cwd.as_deref().and_then(|p| p.to_str());
        build_stdin_script(&req.command, cwd_str, None, true)
    } else {
        build_stdin_script(&req.command, req.cwd.as_deref(), req.env.as_ref(), true)
    };

    let stdin_task = stdin_pipe.map(|mut stdin| {
        tokio::spawn(async move {
            let write_res = stdin.write_all(stdin_script.as_bytes()).await;
            let _ = stdin.shutdown().await;
            match write_res {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                Err(e) => Err(e),
            }
        })
    });

    let remaining = deadline.saturating_duration_since(Instant::now());
    let wait_res = if remaining.is_zero() {
        Err(())
    } else {
        tokio::time::timeout(remaining, child.wait())
            .await
            .map_err(|_| ())
    };

    let (exit_code, timed_out) = match wait_res {
        Ok(Ok(status)) => (exit_status_code(status), false),
        Ok(Err(e)) => {
            if let Some(task) = stdin_task {
                task.abort();
            }
            stdout_task.abort();
            stderr_task.abort();
            return Err(format!("failed waiting for process: {e}"));
        }
        Err(()) => {
            if let Some(task) = stdin_task.as_ref() {
                task.abort();
            }
            #[cfg(unix)]
            if let Some(pid) = child.id() {
                let _ = Command::new("kill")
                    .args(["-KILL", "--", &format!("-{pid}")])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            (-1, true)
        }
    };

    if let Some(mut task) = stdin_task {
        if timed_out {
            task.abort();
        } else {
            match tokio::time::timeout(Duration::from_millis(250), &mut task).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(e))) => {
                    stdout_task.abort();
                    stderr_task.abort();
                    return Err(format!("failed to write command to stdin: {e}"));
                }
                Ok(Err(e)) => {
                    stdout_task.abort();
                    stderr_task.abort();
                    return Err(format!("stdin writer join error: {e}"));
                }
                Err(_) => {
                    task.abort();
                }
            }
        }
    }

    let (stdout_res, stderr_res) = tokio::join!(
        drain_output(stdout_task, stdout_stop_tx, "stdout"),
        drain_output(stderr_task, stderr_stop_tx, "stderr"),
    );
    let stdout_read = stdout_res?;
    let stderr_read = stderr_res?;

    Ok(ExecOutput {
        host: host_label,
        exit_code,
        stdout: stdout_read.text,
        stderr: stderr_read.text,
        timed_out,
        truncated: stdout_read.truncated || stderr_read.truncated,
        duration_ms: started_at.elapsed().as_millis() as u64,
        stdout_bytes: stdout_read.total_bytes,
        stderr_bytes: stderr_read.total_bytes,
    })
}
