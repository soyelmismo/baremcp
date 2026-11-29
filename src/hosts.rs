use std::path::PathBuf;

pub fn parse_ssh_config_hosts(content: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let Some(directive) = parts.next()
            && directive.eq_ignore_ascii_case("Host")
        {
            for alias in parts {
                if !alias.contains('*')
                    && !alias.contains('?')
                    && !alias.starts_with('!')
                    && !hosts.iter().any(|h| h == alias)
                {
                    hosts.push(alias.to_string());
                }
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
            result.extend(parse_ssh_config_hosts(&text));
        }
    }
    result
}
