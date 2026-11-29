use std::path::PathBuf;

use crate::shell::{is_local_host, validate_ssh_host};

fn strip_inline_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn extract_host_args(line: &str) -> Option<&str> {
    let trimmed = strip_inline_comment(line).trim();
    if trimmed.is_empty() {
        return None;
    }
    let idx = trimmed.find(|c: char| c.is_whitespace() || c == '=')?;
    let (keyword, rest) = trimmed.split_at(idx);
    if !keyword.eq_ignore_ascii_case("Host") {
        return None;
    }
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    Some(rest)
}

fn unquote_token(token: &str) -> &str {
    if let Some(inner) = token.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        inner
    } else if let Some(inner) = token.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        inner
    } else {
        token
    }
}

pub fn parse_ssh_config_hosts(content: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for line in content.lines() {
        let Some(args) = extract_host_args(line) else {
            continue;
        };
        for raw_token in args.split_whitespace() {
            let alias = unquote_token(raw_token);
            if alias.is_empty()
                || alias.contains('*')
                || alias.contains('?')
                || alias.starts_with('!')
                || is_local_host(Some(alias))
                || validate_ssh_host(alias).is_err()
            {
                continue;
            }
            if !hosts.iter().any(|h| h == alias) {
                hosts.push(alias.to_string());
            }
        }
    }
    hosts
}

pub async fn list_hosts() -> Vec<String> {
    let mut result = vec!["local".to_string()];
    if let Ok(home) = std::env::var("HOME") {
        let cfg_path = PathBuf::from(home).join(".ssh").join("config");
        if let Ok(text) = tokio::fs::read_to_string(cfg_path).await {
            for host in parse_ssh_config_hosts(&text) {
                if !result.iter().any(|existing| existing == &host) {
                    result.push(host);
                }
            }
        }
    }
    result
}
