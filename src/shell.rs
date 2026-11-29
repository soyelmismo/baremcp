use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use tokio::io::{AsyncRead, AsyncReadExt};

pub fn is_local_host(host: Option<&str>) -> bool {
    matches!(host, None | Some("") | Some("local") | Some("localhost"))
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

pub fn resolve_local_path(default_cwd: &Path, path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        default_cwd.join(p)
    }
}

pub async fn read_capped<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
) -> std::io::Result<(String, bool)> {
    let mut buf = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];

    loop {
        let n = reader.read(&mut chunk).await?;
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

    Ok((String::from_utf8_lossy(&buf).into_owned(), truncated))
}
