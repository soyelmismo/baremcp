use std::path::PathBuf;

use super::rpc::McpHttpClient;
use super::session::{
    ExchangeSession, client_env_path, load_client_config, parse_env_file, resolve_session_context,
};

pub fn redact_url_credentials(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let auth_end = tail
            .find(|c: char| {
                matches!(
                    c,
                    '/' | '?' | '#' | ' ' | '\t' | '\r' | '\n' | ',' | ')' | ']' | '"' | '\''
                )
            })
            .unwrap_or(tail.len());
        let authority = &tail[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("***@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &tail[auth_end..];
    }
    out.push_str(rest);
    out
}

pub fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        let msg = redact_url_credentials(e.to_string().trim());
        if !msg.is_empty() && parts.last().is_none_or(|prev| prev != &msg) {
            parts.push(msg);
        }
        current = e.source();
    }
    parts.join(": ")
}

pub fn classify_error_cause(
    chain_lower: &str,
    is_timeout: bool,
    is_connect: bool,
    is_redirect: bool,
    is_body_or_decode: bool,
) -> &'static str {
    if is_timeout || chain_lower.contains("timed out") || chain_lower.contains("timeout") {
        "timeout"
    } else if chain_lower.contains("proxy") {
        "proxy"
    } else if chain_lower.contains("dns")
        || chain_lower.contains("failed to lookup")
        || chain_lower.contains("name or service not known")
        || chain_lower.contains("nodename")
        || chain_lower.contains("temporary failure in name resolution")
    {
        "dns"
    } else if chain_lower.contains("tls")
        || chain_lower.contains("ssl")
        || chain_lower.contains("certificate")
        || chain_lower.contains("rustls")
        || chain_lower.contains("handshake")
    {
        "tls"
    } else if is_connect
        || chain_lower.contains("connection refused")
        || chain_lower.contains("connection reset")
        || chain_lower.contains("connect")
    {
        "connect"
    } else if is_redirect {
        "redirect"
    } else if is_body_or_decode {
        "response-body"
    } else {
        "network"
    }
}

pub fn format_reqwest_error(url: &str, err: &reqwest::Error) -> String {
    let chain = format_error_chain(err);
    let lower = chain.to_ascii_lowercase();
    let kind = classify_error_cause(
        &lower,
        err.is_timeout(),
        err.is_connect(),
        err.is_redirect(),
        err.is_body() || err.is_decode(),
    );
    let safe_url = redact_url_credentials(url);
    format!("HTTP request to {safe_url} failed [{kind}]: {chain}")
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub version: String,
    pub url: Option<String>,
    pub client_env_path: PathBuf,
    pub client_env_exists: bool,
    pub token_configured: bool,
    pub session_path: PathBuf,
    pub session_summary: String,
    pub proxies: Vec<(String, String)>,
    pub health_status: String,
    pub healthy: bool,
}

pub fn collect_proxy_env_redacted<I, K, V>(vars: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut out: Vec<(String, String)> = vars
        .into_iter()
        .filter_map(|(k, v)| {
            let ks = k.as_ref();
            let vs = v.as_ref().trim();
            if vs.is_empty() {
                return None;
            }
            if matches!(
                ks.to_ascii_uppercase().as_str(),
                "HTTPS_PROXY" | "HTTP_PROXY" | "ALL_PROXY" | "NO_PROXY"
            ) {
                Some((ks.to_string(), redact_url_credentials(vs)))
            } else {
                None
            }
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!("version:    {}", report.version));
    lines.push(format!(
        "url:        {}",
        report
            .url
            .as_deref()
            .map(redact_url_credentials)
            .unwrap_or_else(|| "<unset>".to_string())
    ));
    lines.push(format!(
        "client_env: {} ({})",
        report.client_env_path.display(),
        if report.client_env_exists {
            "exists"
        } else {
            "missing"
        }
    ));
    lines.push(format!(
        "token:      {}",
        if report.token_configured {
            "configured (redacted)"
        } else {
            "missing"
        }
    ));
    lines.push(format!(
        "session:    {} ({})",
        report.session_path.display(),
        report.session_summary
    ));
    if report.proxies.is_empty() {
        lines.push("proxy:      none".to_string());
    } else {
        let joined = report
            .proxies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("proxy:      {joined}"));
    }
    lines.push(format!("health:     {}", report.health_status));
    lines.join(
        "
",
    )
}

pub(super) async fn run_doctor(
    url_override: Option<String>,
    token_override: Option<String>,
    session_override: Option<PathBuf>,
    profile_override: Option<String>,
) -> Result<i32, String> {
    let env_path = client_env_path();
    let env_exists = env_path.is_file();
    let file_vars = std::fs::read_to_string(&env_path)
        .ok()
        .map(|s| parse_env_file(&s))
        .unwrap_or_default();

    let token_configured = token_override
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || std::env::var("BAREMCP_TOKEN")
            .ok()
            .is_some_and(|s| !s.trim().is_empty())
        || file_vars
            .get("BAREMCP_TOKEN")
            .is_some_and(|s| !s.trim().is_empty());

    let session_ctx = resolve_session_context(session_override, profile_override)?;
    let cfg_res = load_client_config(url_override, token_override);

    let session_summary = if !session_ctx.path.exists() {
        "missing".to_string()
    } else {
        match std::fs::read_to_string(&session_ctx.path)
            .ok()
            .and_then(|raw| serde_json::from_str::<ExchangeSession>(&raw).ok())
        {
            Some(sess) => {
                let rooms_str = if sess.rooms.is_empty() {
                    "-".to_string()
                } else {
                    sess.rooms.join(",")
                };
                let ttl_str = sess
                    .ttl_secs
                    .map_or_else(|| "default".to_string(), |t| format!("{t}s"));
                let url_note = match &cfg_res {
                    Ok(cfg) if sess.url != cfg.mcp_url => "; url-mismatch",
                    _ => "",
                };
                format!(
                    "exists; nick=@{}, rooms={rooms_str}, ttl={ttl_str}{url_note}",
                    sess.nick
                )
            }
            None => "exists; invalid JSON".to_string(),
        }
    };

    let proxies = collect_proxy_env_redacted(std::env::vars());

    let (url_display, health_status, healthy) = match cfg_res {
        Ok(cfg) => {
            let mcp_url = cfg.mcp_url.clone();
            let base_url = cfg.base_url.clone();
            match McpHttpClient::new(cfg) {
                Ok(client) => match client.health().await {
                    Ok((status, _)) if (200..300).contains(&status) => (
                        Some(mcp_url),
                        format!("HTTP {status} ({base_url}/health)"),
                        true,
                    ),
                    Ok((status, body)) => {
                        let snippet = body.trim();
                        let detail = if snippet.is_empty() {
                            format!("HTTP {status} ({base_url}/health)")
                        } else {
                            format!("HTTP {status} ({base_url}/health): {snippet}")
                        };
                        (Some(mcp_url), detail, false)
                    }
                    Err(err) => (Some(mcp_url), format!("ERROR: {err}"), false),
                },
                Err(err) => (Some(mcp_url), format!("ERROR: {err}"), false),
            }
        }
        Err(err) => (None, format!("skipped ({err})"), false),
    };

    let report = DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        url: url_display,
        client_env_path: env_path,
        client_env_exists: env_exists,
        token_configured,
        session_path: session_ctx.path,
        session_summary,
        proxies,
        health_status,
        healthy,
    };
    println!("{}", format_doctor_report(&report));
    Ok(if report.healthy { 0 } else { 1 })
}
