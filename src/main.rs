use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use baremcp::client::{ClientCommand, run_client};
use baremcp::exchange::store::default_exchange_dir;
use baremcp::executor::ExecConfig;
use baremcp::mcp::McpServer;
use baremcp::transport::{self, HttpConfig};
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "baremcp",
    version,
    about = "Minimal Rust MCP server: direct local shell, SSH terminal bridge, multi-host upstream MCP router, and built-in OAuth 2.1"
)]
struct Cli {
    /// Run over stdio instead of Streamable HTTP
    #[arg(long)]
    stdio: bool,

    /// Bind address for Streamable HTTP mode
    #[arg(long, env = "BAREMCP_BIND", default_value = "127.0.0.1:8010")]
    bind: SocketAddr,

    /// Default working directory for local shell commands
    #[arg(long, env = "BAREMCP_CWD")]
    cwd: Option<PathBuf>,

    /// Default command timeout in seconds
    #[arg(
        long,
        env = "BAREMCP_TIMEOUT_SECS",
        default_value_t = 60,
        value_parser = clap::value_parser!(u64).range(1..=3600)
    )]
    timeout_secs: u64,

    /// Maximum captured bytes per stdout/stderr stream
    #[arg(
        long,
        env = "BAREMCP_MAX_OUTPUT_BYTES",
        default_value_t = 262_144,
        value_parser = parse_positive_usize
    )]
    max_output_bytes: usize,

    /// Optional API key / Bearer token (server auth or client Bearer token)
    #[arg(long, global = true, env = "BAREMCP_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// Remote MCP endpoint URL for client subcommands (overrides BAREMCP_URL / client.env)
    #[arg(long, global = true, env = "BAREMCP_URL")]
    url: Option<String>,

    /// Explicit Exchange session file path for client subcommands (overrides default / --profile)
    #[arg(long, global = true, env = "BAREMCP_SESSION")]
    session: Option<PathBuf>,

    /// Named agent profile for multi-agent CLI sessions (~/.config/baremcp/sessions/<name>.json)
    #[arg(long, global = true, env = "BAREMCP_PROFILE")]
    profile: Option<String>,

    /// Public base URL (e.g. https://mcp.example.tld) to enable built-in OAuth 2.1 discovery and endpoints
    #[arg(long, env = "BAREMCP_PUBLIC_URL")]
    public_url: Option<String>,

    /// Path to persistent upstream MCP registry JSON file (default: ~/.config/baremcp/mcps.json)
    #[arg(
        long,
        env = "BAREMCP_MCPS_FILE",
        value_parser = parse_non_empty_file_path
    )]
    mcps_file: Option<PathBuf>,

    /// Directory for persistent Exchange rooms and chat history (default: ~/.config/baremcp/exchange)
    #[arg(long, env = "BAREMCP_EXCHANGE_DIR")]
    exchange_dir: Option<PathBuf>,

    /// Hard cap in days for Exchange message history retention (1..=365)
    #[arg(
        long,
        env = "BAREMCP_EXCHANGE_RETENTION_DAYS",
        default_value_t = 14,
        value_parser = clap::value_parser!(u64).range(1..=365)
    )]
    exchange_retention_days: u64,

    /// Optional client subcommand (omit to run the MCP server)
    #[command(subcommand)]
    command: Option<ClientCommand>,
}

fn parse_positive_usize(s: &str) -> Result<usize, String> {
    let val: usize = s
        .parse()
        .map_err(|_| format!("invalid positive integer '{s}'"))?;
    if val == 0 {
        return Err("value must be at least 1".to_string());
    }
    Ok(val)
}

fn parse_non_empty_file_path(s: &str) -> Result<PathBuf, String> {
    if s.trim().is_empty() {
        return Err("file path cannot be empty or whitespace".to_string());
    }
    if Path::new(s).is_dir() {
        return Err(format!("path '{s}' is a directory, expected a file"));
    }
    Ok(PathBuf::from(s))
}

fn default_cwd() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .ok()
        .filter(|p| p.is_dir())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn validate_http_cli(cli: &Cli) -> Result<(), String> {
    if let Some(raw_token) = cli.token.as_deref()
        && raw_token.trim().is_empty()
    {
        return Err("--token / BAREMCP_TOKEN cannot be empty or whitespace".to_string());
    }

    let has_token = cli
        .token
        .as_deref()
        .is_some_and(|token| !token.trim().is_empty());

    if !cli.bind.ip().is_loopback() && !has_token {
        return Err(format!(
            "refusing to bind to non-loopback address {} without --token / BAREMCP_TOKEN",
            cli.bind
        ));
    }

    if cli
        .public_url
        .as_deref()
        .is_some_and(|url| !url.trim().is_empty())
        && !has_token
    {
        return Err(
            "--public-url / BAREMCP_PUBLIC_URL requires a non-empty --token / BAREMCP_TOKEN"
                .to_string(),
        );
    }

    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Some(cmd) = cli.command {
        match run_client(cmd, cli.url, cli.token, cli.session, cli.profile).await {
            Ok(code) => std::process::exit(code),
            Err(e) => {
                eprintln!("baremcp error: {e}");
                std::process::exit(1);
            }
        }
    }

    let cfg = ExecConfig {
        default_cwd: cli.cwd.clone().unwrap_or_else(default_cwd),
        default_timeout_secs: cli.timeout_secs,
        max_output_bytes: cli.max_output_bytes,
    };

    let exchange_dir = Some(
        cli.exchange_dir
            .clone()
            .filter(|p| !p.to_string_lossy().trim().is_empty())
            .unwrap_or_else(default_exchange_dir),
    );
    let server = Arc::new(McpServer::with_exchange_config(
        cfg,
        cli.mcps_file.clone(),
        exchange_dir,
        cli.exchange_retention_days,
    ));

    let res = if cli.stdio {
        transport::run_stdio(server).await
    } else {
        if let Err(e) = validate_http_cli(&cli) {
            eprintln!("baremcp error: {e}");
            std::process::exit(1);
        }
        transport::run_http(
            server,
            cli.bind,
            HttpConfig {
                token: cli.token,
                public_url: cli.public_url,
            },
        )
        .await
    };

    if let Err(e) = res {
        eprintln!("baremcp error: {e}");
        std::process::exit(1);
    }
}
