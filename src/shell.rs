use std::collections::{BTreeMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::ErrorKind;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_CONTROL_SOCKET_PATH_BYTES: usize = 88;

pub fn is_local_host(host: Option<&str>) -> bool {
    matches!(host, None | Some("") | Some("local") | Some("localhost"))
}

fn is_valid_host_token(token: &str) -> bool {
    !token.is_empty()
        && !token.starts_with('-')
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn is_valid_ipv6_host(hostname: &str) -> bool {
    let candidate =
        if let Some(inner) = hostname.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            inner
        } else if hostname.contains('[') || hostname.contains(']') {
            return false;
        } else {
            hostname
        };
    candidate.parse::<Ipv6Addr>().is_ok()
}

pub fn validate_ssh_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("SSH host cannot be empty".to_string());
    }

    let hostname = if let Some((user, rest)) = host.split_once('@') {
        if !is_valid_host_token(user) {
            return Err(format!("invalid SSH user in host '{host}'"));
        }
        rest
    } else {
        host
    };

    if hostname.is_empty() {
        return Err(format!("invalid SSH host '{host}': hostname is empty"));
    }
    if hostname.starts_with('-') {
        return Err(format!(
            "invalid SSH host '{host}': hostname cannot start with '-'"
        ));
    }
    if hostname.contains('@') {
        return Err(format!(
            "invalid SSH host '{host}': contains multiple '@' characters"
        ));
    }

    if is_valid_ipv6_host(hostname) {
        return Ok(());
    }

    if hostname == "." || hostname == ".." || !is_valid_host_token(hostname) {
        return Err(format!(
            "invalid SSH host '{host}': contains illegal characters"
        ));
    }

    Ok(())
}

fn is_valid_socket_path(path: &Path) -> bool {
    path.to_str().is_some_and(|s| {
        s.len() <= MAX_CONTROL_SOCKET_PATH_BYTES
            && !s.contains('%')
            && !s.chars().any(char::is_whitespace)
    })
}

#[cfg(unix)]
fn current_uid() -> Result<u32, String> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .map_err(|e| format!("failed to determine current uid from /proc/self: {e}"))
}

#[cfg(unix)]
fn is_owned_dir(path: &Path, expected_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|meta| {
        !meta.file_type().is_symlink() && meta.file_type().is_dir() && meta.uid() == expected_uid
    })
}

#[cfg(unix)]
fn ensure_secure_socket_dir(dir: &Path, expected_uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(format!(
                "failed to create SSH socket dir '{}': {e}",
                dir.display()
            ));
        }
    }

    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("failed to inspect SSH socket dir '{}': {e}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "insecure SSH socket dir '{}': path is a symlink",
            dir.display()
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(format!(
            "insecure SSH socket dir '{}': path is not a directory",
            dir.display()
        ));
    }
    if meta.uid() != expected_uid {
        return Err(format!(
            "insecure SSH socket dir '{}': owned by uid {}, expected {expected_uid}",
            dir.display(),
            meta.uid()
        ));
    }
    let mode = meta.mode() & 0o777;
    if mode != 0o700 {
        return Err(format!(
            "insecure SSH socket dir '{}': mode {:04o}, expected 0700",
            dir.display(),
            mode
        ));
    }

    Ok(())
}

pub fn ssh_control_socket_path(host: &str) -> Result<PathBuf, String> {
    let mut hasher = DefaultHasher::new();
    host.hash(&mut hasher);
    let sock_name = format!("{:016x}.sock", hasher.finish());

    #[cfg(unix)]
    {
        let uid = current_uid()?;
        let primary_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| is_owned_dir(p, uid))
            .map_or_else(
                || std::env::temp_dir().join(format!("baremcp-ssh-{uid}")),
                |p| p.join("baremcp-ssh"),
            );

        let primary_sock = primary_dir.join(&sock_name);
        let (dir, sock_path) = if is_valid_socket_path(&primary_sock) {
            (primary_dir, primary_sock)
        } else {
            let fallback_dir = PathBuf::from(format!("/tmp/bm-{uid}"));
            let fallback_sock = fallback_dir.join(&sock_name);
            if !is_valid_socket_path(&fallback_sock) {
                return Err(format!(
                    "SSH control socket path '{}' is invalid or exceeds {MAX_CONTROL_SOCKET_PATH_BYTES} bytes",
                    fallback_sock.display()
                ));
            }
            (fallback_dir, fallback_sock)
        };

        ensure_secure_socket_dir(&dir, uid)?;
        Ok(sock_path)
    }

    #[cfg(not(unix))]
    {
        let dir = std::env::temp_dir().join("baremcp-ssh");
        match std::fs::DirBuilder::new().create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(format!(
                    "failed to create SSH socket dir '{}': {e}",
                    dir.display()
                ));
            }
        }
        let sock_path = dir.join(&sock_name);
        if !is_valid_socket_path(&sock_path) {
            return Err(format!(
                "SSH control socket path '{}' is invalid or exceeds {MAX_CONTROL_SOCKET_PATH_BYTES} bytes",
                sock_path.display()
            ));
        }
        Ok(sock_path)
    }
}

pub fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

pub fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn build_stdin_script(
    command: &str,
    cwd: Option<&str>,
    env: Option<&BTreeMap<String, String>>,
    include_cd: bool,
) -> String {
    let mut script = String::new();
    if let Some(vars) = env {
        for (k, v) in vars {
            if is_valid_env_key(k) {
                script.push_str("export ");
                script.push_str(k);
                script.push('=');
                script.push_str(&shell_quote(v));
                script.push('\n');
            }
        }
    }
    if include_cd && let Some(dir) = cwd.filter(|d| !d.is_empty()) {
        script.push_str("cd -- ");
        script.push_str(&shell_quote(dir));
        script.push_str(" || exit 1\n");
    }
    script.push_str(command);
    if !command.ends_with('\n') {
        script.push('\n');
    }
    script
}

pub fn trim_incomplete_utf8_tail(buf: &mut Vec<u8>) {
    if let Some(last) = buf.utf8_chunks().last() {
        let invalid = last.invalid();
        if !invalid.is_empty()
            && let Err(err) = std::str::from_utf8(invalid)
            && err.error_len().is_none()
        {
            let new_len = buf.len().saturating_sub(invalid.len());
            buf.truncate(new_len);
        }
    }
}

pub async fn read_capped<R: AsyncRead + Unpin>(
    reader: R,
    max_bytes: usize,
) -> std::io::Result<(String, bool)> {
    let (tx, rx) = tokio::sync::watch::channel(false);
    let res = read_capped_cancelable(reader, max_bytes, rx).await;
    drop(tx);
    res
}

pub async fn read_capped_cancelable<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<(String, bool)> {
    let mut buf = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];

    loop {
        if *stop_rx.borrow() {
            truncated = true;
            break;
        }
        let n = tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    truncated = true;
                    break;
                }
                continue;
            }
            res = reader.read(&mut chunk) => res?,
        };
        if n == 0 {
            break;
        }
        if buf.len() < max_bytes {
            let remaining = max_bytes - buf.len();
            if n <= remaining {
                buf.extend_from_slice(&chunk[..n]);
            } else {
                buf.extend_from_slice(&chunk[..remaining]);
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }

    if truncated {
        trim_incomplete_utf8_tail(&mut buf);
    }

    Ok((String::from_utf8_lossy(&buf).into_owned(), truncated))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CappedRead {
    pub text: String,
    pub truncated: bool,
    pub total_bytes: usize,
}

fn trim_incomplete_utf8_head(buf: &mut Vec<u8>) {
    let mut drop_n = 0usize;
    while drop_n < buf.len() && drop_n < 3 && (buf[drop_n] & 0b1100_0000) == 0b1000_0000 {
        drop_n += 1;
    }
    if drop_n > 0 {
        buf.drain(..drop_n);
    }
}

pub async fn read_head_tail_cancelable<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<CappedRead> {
    let mut head_buf: Vec<u8> = Vec::new();
    let mut tail_buf: VecDeque<u8> = VecDeque::new();
    let mut overflowed = false;
    let mut canceled = false;
    let mut total_bytes: usize = 0;
    let mut chunk = [0u8; 8192];

    let head_cap = max_bytes / 4;
    let tail_cap = max_bytes.saturating_sub(head_cap);

    let push_tail = |tail: &mut VecDeque<u8>, bytes: &[u8], cap: usize| {
        if cap == 0 || bytes.is_empty() {
            return;
        }
        if bytes.len() >= cap {
            tail.clear();
            tail.extend(&bytes[bytes.len() - cap..]);
            return;
        }
        let excess = (tail.len() + bytes.len()).saturating_sub(cap);
        if excess > 0 {
            tail.drain(..excess);
        }
        tail.extend(bytes);
    };

    loop {
        if *stop_rx.borrow() {
            canceled = true;
            break;
        }
        let n = tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    canceled = true;
                    break;
                }
                continue;
            }
            res = reader.read(&mut chunk) => res?,
        };
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n);
        let data = &chunk[..n];

        if max_bytes == 0 {
            overflowed = true;
            continue;
        }

        if !overflowed {
            if head_buf.len() + n <= max_bytes {
                head_buf.extend_from_slice(data);
            } else {
                overflowed = true;
                if tail_cap > 0 {
                    tail_buf.reserve(tail_cap.min(64 * 1024));
                }
                if head_buf.len() > head_cap {
                    push_tail(&mut tail_buf, &head_buf[head_cap..], tail_cap);
                    head_buf.truncate(head_cap);
                } else {
                    let need_head = head_cap - head_buf.len();
                    let take = need_head.min(n);
                    head_buf.extend_from_slice(&data[..take]);
                    push_tail(&mut tail_buf, &data[take..], tail_cap);
                    continue;
                }
                push_tail(&mut tail_buf, data, tail_cap);
            }
        } else {
            push_tail(&mut tail_buf, data, tail_cap);
        }
    }

    let truncated = overflowed || canceled;
    if !overflowed {
        if truncated {
            trim_incomplete_utf8_tail(&mut head_buf);
        }
        return Ok(CappedRead {
            text: String::from_utf8_lossy(&head_buf).into_owned(),
            truncated,
            total_bytes,
        });
    }

    if max_bytes == 0 {
        return Ok(CappedRead {
            text: String::new(),
            truncated: true,
            total_bytes,
        });
    }

    trim_incomplete_utf8_tail(&mut head_buf);
    let mut tail_vec: Vec<u8> = tail_buf.into_iter().collect();
    trim_incomplete_utf8_head(&mut tail_vec);
    let omitted = total_bytes.saturating_sub(head_buf.len() + tail_vec.len());

    let head_str = String::from_utf8_lossy(&head_buf);
    let tail_str = String::from_utf8_lossy(&tail_vec);

    let text = if omitted == 0 {
        format!("{head_str}{tail_str}")
    } else if head_buf.is_empty() {
        format!(
            "[... {omitted} bytes omitted ...]
{tail_str}"
        )
    } else if tail_vec.is_empty() {
        format!(
            "{head_str}
[... {omitted} bytes omitted ...]"
        )
    } else {
        format!(
            "{head_str}
[... {omitted} bytes omitted ...]
{tail_str}"
        )
    };

    Ok(CappedRead {
        text,
        truncated: true,
        total_bytes,
    })
}

pub fn ssh_strict_host_key_checking_from(val: Option<&str>) -> &'static str {
    match val.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("yes" | "1" | "true") => "StrictHostKeyChecking=yes",
        _ => "StrictHostKeyChecking=accept-new",
    }
}

pub fn ssh_strict_host_key_checking() -> &'static str {
    let env_val = std::env::var("BAREMCP_SSH_STRICT_HOST_KEY").ok();
    ssh_strict_host_key_checking_from(env_val.as_deref())
}
