use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::mcp::{JsonRpcRequest, JsonRpcResponse, McpServer};

pub const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BATCH_SIZE: usize = 64;

enum ReadLineStatus {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<ReadLineStatus> {
    let mut buf = Vec::new();
    let mut exceeded = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if exceeded {
                return Ok(ReadLineStatus::TooLong);
            }
            if buf.is_empty() {
                return Ok(ReadLineStatus::Eof);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(ReadLineStatus::Line(buf));
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if !exceeded {
                if buf.len() + pos > max_bytes {
                    exceeded = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&available[..pos]);
                }
            }
            reader.consume(pos + 1);
            if exceeded {
                return Ok(ReadLineStatus::TooLong);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(ReadLineStatus::Line(buf));
        }

        let len = available.len();
        if !exceeded {
            if buf.len() + len > max_bytes {
                exceeded = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }
}

async fn write_json_line<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), String> {
    let mut out =
        serde_json::to_string(value).map_err(|e| format!("response serialize error: {e}"))?;
    out.push('\n');
    writer
        .write_all(out.as_bytes())
        .await
        .map_err(|e| format!("stdout write error: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("stdout flush error: {e}"))?;
    Ok(())
}

pub async fn run_stdio(server: Arc<McpServer>) -> Result<(), String> {
    run_stdio_io(server, tokio::io::stdin(), tokio::io::stdout()).await
}

pub async fn run_stdio_io<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    server: Arc<McpServer>,
    reader: R,
    mut writer: W,
) -> Result<(), String> {
    let mut reader = BufReader::new(reader);

    loop {
        let line_bytes = match read_bounded_line(&mut reader, MAX_LINE_BYTES)
            .await
            .map_err(|e| format!("stdin read error: {e}"))?
        {
            ReadLineStatus::Eof => break,
            ReadLineStatus::TooLong => {
                let err = JsonRpcResponse::err(
                    Value::Null,
                    -32600,
                    format!("invalid request: line exceeds limit of {MAX_LINE_BYTES} bytes"),
                );
                write_json_line(&mut writer, &err).await?;
                continue;
            }
            ReadLineStatus::Line(bytes) => bytes,
        };

        let line = match String::from_utf8(line_bytes) {
            Ok(s) => s,
            Err(e) => {
                let err = JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {e}"));
                write_json_line(&mut writer, &err).await?;
                continue;
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let payload: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {e}"));
                write_json_line(&mut writer, &err).await?;
                continue;
            }
        };

        match payload {
            Value::Array(items) => {
                if items.is_empty() {
                    let err =
                        JsonRpcResponse::err(Value::Null, -32600, "invalid request: empty batch");
                    write_json_line(&mut writer, &err).await?;
                    continue;
                }
                if items.len() > MAX_BATCH_SIZE {
                    let err = JsonRpcResponse::err(
                        Value::Null,
                        -32600,
                        format!("invalid request: batch size exceeds limit of {MAX_BATCH_SIZE}"),
                    );
                    write_json_line(&mut writer, &err).await?;
                    continue;
                }

                let mut out = Vec::new();
                for item in items {
                    match serde_json::from_value::<JsonRpcRequest>(item) {
                        Ok(req) => {
                            if let Some(resp) = server.handle_request(req).await {
                                out.push(resp);
                            }
                        }
                        Err(e) => out.push(JsonRpcResponse::err(
                            Value::Null,
                            -32600,
                            format!("invalid request: {e}"),
                        )),
                    }
                }
                if !out.is_empty() {
                    write_json_line(&mut writer, &out).await?;
                }
            }
            single => match serde_json::from_value::<JsonRpcRequest>(single) {
                Ok(req) => {
                    if let Some(resp) = server.handle_request(req).await {
                        write_json_line(&mut writer, &resp).await?;
                    }
                }
                Err(e) => {
                    let err =
                        JsonRpcResponse::err(Value::Null, -32600, format!("invalid request: {e}"));
                    write_json_line(&mut writer, &err).await?;
                }
            },
        }
    }

    Ok(())
}
