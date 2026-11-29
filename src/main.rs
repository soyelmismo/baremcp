use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use baremcp::executor::ExecConfig;
use baremcp::mcp::McpServer;
use baremcp::transport::{self, HttpConfig};
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "baremcp",
    version,
    about = "Minimal Rust MCP server: direct local shell, SSH terminal bridge, and built-in OAuth 2.1"
)]
struct Cli {
    /// Run over stdio instead of Streamable HTTP
    #[arg(long)]
    stdio: bool,

    /// Bind address for Streamable HTTP mode
    #[arg(long, env = "BAREMCP_BIND", default_value = "0.0.0.0:8010")]
    bind: SocketAddr,

    /// Default working directory for local shell commands
    #[arg(long, env = "BAREMCP_CWD")]
    cwd: Option<PathBuf>,

    /// Default command timeout in seconds
    #[arg(long, env = "BAREMCP_TIMEOUT_SECS", default_value_t = 60)]
    timeout_secs: u64,

    /// Maximum captured bytes per stdout/stderr stream
    #[arg(long, env = "BAREMCP_MAX_OUTPUT_BYTES", default_value_t = 262_144)]
    max_output_bytes: usize,

    /// Optional API key / Bearer token required for HTTP requests to /mcp
    #[arg(long, env = "BAREMCP_TOKEN")]
    token: Option<String>,

    /// Public base URL (e.g. https://mcp.listo.click) to enable built-in OAuth 2.1 discovery and endpoints
    #[arg(long, env = "BAREMCP_PUBLIC_URL")]
    public_url: Option<String>,
}

fn default_cwd() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .ok()
        .filter(|p| p.is_dir())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("/"))
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let cfg = ExecConfig {
        default_cwd: cli.cwd.unwrap_or_else(default_cwd),
        default_timeout_secs: cli.timeout_secs,
        max_output_bytes: cli.max_output_bytes,
    };

    let server = Arc::new(McpServer::new(cfg));

    let res = if cli.stdio {
        transport::run_stdio(server).await
    } else {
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
