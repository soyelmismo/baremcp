use std::sync::Arc;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::mcp::{JsonRpcRequest, JsonRpcResponse, McpServer};

pub async fn run_stdio(server: Arc<McpServer>) -> Result<(), String> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|e| format!("stdin read error: {e}"))?
    {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(req) => server.handle_request(req).await,
            Err(e) => Some(JsonRpcResponse::err(
                Value::Null,
                -32700,
                format!("parse error: {e}"),
            )),
        };

        if let Some(resp) = resp {
            let mut out = serde_json::to_string(&resp)
                .map_err(|e| format!("response serialize error: {e}"))?;
            out.push('\n');
            stdout
                .write_all(out.as_bytes())
                .await
                .map_err(|e| format!("stdout write error: {e}"))?;
            stdout
                .flush()
                .await
                .map_err(|e| format!("stdout flush error: {e}"))?;
        }
    }

    Ok(())
}
