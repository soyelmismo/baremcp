use serde::Deserialize;
use serde_json::{Value, json};

use crate::executor::{self, ExecConfig, ExecRequest};
use crate::files::{self, ReadFileRequest, WriteFileRequest};
use crate::hosts;

pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "exec",
            "description": "Execute a shell command or multiline script locally (bash -l -s) or on a remote SSH host (ssh <host> bash -l -s). Pipes, redirects, &&, subshells, and heredocs are natively supported.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Shell command or script to execute."
                    },
                    "host": {
                        "type": "string",
                        "description": "Target host: omit or 'local' for this machine, or pass an SSH target/alias (e.g. 'root@listo.click')."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory on the target host."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "description": "Command timeout in seconds (1..=3600). Defaults to server setting."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional environment variables to export for the command."
                    }
                },
                "required": ["command"]
            }
        },
        {
            "name": "read_file",
            "description": "Read a UTF-8 file from the local machine or a remote SSH host, with optional 1-indexed line slicing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "File path to read."
                    },
                    "host": {
                        "type": "string",
                        "description": "Target host ('local' by default, or SSH target/alias)."
                    },
                    "offset_line": {
                        "type": "integer",
                        "description": "Optional 1-indexed starting line number."
                    },
                    "max_lines": {
                        "type": "integer",
                        "description": "Optional maximum number of lines to return."
                    }
                },
                "required": ["path"]
            }
        },
        {
            "name": "write_file",
            "description": "Write UTF-8 content to a file on the local machine or a remote SSH host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Destination file path."
                    },
                    "content": {
                        "type": "string",
                        "description": "UTF-8 file content to write."
                    },
                    "host": {
                        "type": "string",
                        "description": "Target host ('local' by default, or SSH target/alias)."
                    },
                    "create_dirs": {
                        "type": "boolean",
                        "description": "Create missing parent directories (default: true)."
                    }
                },
                "required": ["path", "content"]
            }
        },
        {
            "name": "list_hosts",
            "description": "List available execution targets ('local' plus non-wildcard Host aliases from ~/.ssh/config).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }
    ])
}

#[derive(Debug, Deserialize)]
struct ReadFileArgs {
    path: String,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    offset_line: Option<usize>,
    #[serde(default)]
    max_lines: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct WriteFileArgs {
    path: String,
    content: String,
    #[serde(default)]
    host: Option<String>,
    #[serde(default = "default_true")]
    create_dirs: bool,
}

fn default_true() -> bool {
    true
}

fn ok_text(text: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    })
}

fn err_text(msg: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg }],
        "isError": true
    })
}

pub async fn call_tool(cfg: &ExecConfig, name: &str, arguments: Value) -> Result<Value, String> {
    match name {
        "exec" => {
            let req: ExecRequest = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for exec: {e}"))?;
            match executor::run_exec(cfg, req).await {
                Ok(out) => {
                    let text = serde_json::to_string_pretty(&out)
                        .unwrap_or_else(|_| format!("exit_code={}", out.exit_code));
                    Ok(ok_text(text))
                }
                Err(e) => Ok(err_text(e)),
            }
        }
        "read_file" => {
            let args: ReadFileArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for read_file: {e}"))?;
            let req = ReadFileRequest {
                path: &args.path,
                host: args.host.as_deref(),
                offset_line: args.offset_line,
                max_lines: args.max_lines,
            };
            match files::read_file(cfg, req).await {
                Ok(content) => Ok(ok_text(content)),
                Err(e) => Ok(err_text(e)),
            }
        }
        "write_file" => {
            let args: WriteFileArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for write_file: {e}"))?;
            let req = WriteFileRequest {
                path: &args.path,
                content: &args.content,
                host: args.host.as_deref(),
                create_dirs: args.create_dirs,
            };
            match files::write_file(cfg, req).await {
                Ok(bytes) => Ok(ok_text(
                    json!({ "ok": true, "path": args.path, "bytes_written": bytes }).to_string(),
                )),
                Err(e) => Ok(err_text(e)),
            }
        }
        "list_hosts" => {
            let found = hosts::list_hosts().await;
            let text = serde_json::to_string_pretty(&json!({ "hosts": found }))
                .unwrap_or_else(|_| "[]".to_string());
            Ok(ok_text(text))
        }
        other => Err(format!("unknown tool: {other}")),
    }
}
