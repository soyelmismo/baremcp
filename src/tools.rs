use serde_json::{Value, json};

use crate::executor::{self, ExecConfig, ExecRequest};
use crate::hosts;
use crate::upstream::{McpActionError, McpActionRequest, UpstreamManager};

const ALLOWED_EXEC_KEYS: &[&str] = &["command", "host", "cwd", "timeout_secs", "env"];
const ALLOWED_MCP_KEYS: &[&str] = &[
    "action",
    "name",
    "host",
    "command",
    "url",
    "cwd",
    "env",
    "headers",
    "timeout_secs",
    "tool",
    "arguments",
];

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
                        "description": "Target host: omit or 'local' for this machine, or pass an SSH target/alias (e.g. 'root@example.tld')."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory on the target host."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 3600,
                        "description": "Command timeout in seconds (1..=3600). Defaults to server setting."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional environment variables to export for the command."
                    }
                },
                "required": ["command"],
                "additionalProperties": false
            }
        },
        {
            "name": "list_hosts",
            "description": "List available execution targets ('local' plus non-wildcard Host aliases from ~/.ssh/config).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "mcp",
            "description": "Manage and invoke upstream MCP servers registered per (host, name) on 'local' or any SSH host. Supports stdio MCPs (via command) and Streamable HTTP MCPs (via url). Same MCP name can coexist on multiple hosts; pass 'host' to disambiguate.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "add", "remove", "tools", "call"],
                        "description": "Operation to perform: list registered MCPs, add/update one, remove one, list its tools, or call one of its tools."
                    },
                    "name": {
                        "type": "string",
                        "description": "Upstream MCP server name (1..=64 chars: [A-Za-z0-9._-]). Required for add, remove, tools, call."
                    },
                    "host": {
                        "type": "string",
                        "description": "Target host ('local' or SSH alias). For 'list': optional filter. For 'add': defaults to 'local'. For 'remove'/'tools'/'call': required if the same name exists on multiple hosts."
                    },
                    "command": {
                        "type": "string",
                        "description": "For action 'add' (stdio transport): shell command to launch the MCP server on the target host."
                    },
                    "url": {
                        "type": "string",
                        "description": "For action 'add' (HTTP transport): http:// or https:// MCP endpoint URL evaluated from the target host."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory on the target host for stdio MCP servers."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional environment variables for stdio MCP servers."
                    },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional HTTP headers (e.g. Authorization) for HTTP MCP servers."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 3600,
                        "description": "For action 'add': optional timeout in seconds (1..=3600) for upstream MCP calls."
                    },
                    "tool": {
                        "type": "string",
                        "description": "For action 'call': tool name exposed by the target upstream MCP."
                    },
                    "arguments": {
                        "type": "object",
                        "description": "For action 'call': JSON object of arguments forwarded to the upstream MCP tool."
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        }
    ])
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

pub async fn call_tool(
    cfg: &ExecConfig,
    upstream: &UpstreamManager,
    name: &str,
    arguments: Value,
) -> Result<Value, String> {
    let Some(arg_map) = arguments.as_object() else {
        return Err("tool arguments must be a JSON object".to_string());
    };

    match name {
        "exec" => {
            for key in arg_map.keys() {
                if !ALLOWED_EXEC_KEYS.contains(&key.as_str()) {
                    return Err(format!("unknown argument for exec: {key}"));
                }
            }
            let req: ExecRequest = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for exec: {e}"))?;
            match executor::run_exec(cfg, req).await {
                Ok(out) => {
                    let text = serde_json::to_string_pretty(&out)
                        .unwrap_or_else(|_| format!("exit_code={}", out.exit_code));
                    // A nonzero exit code is normal command output, not a tool
                    // failure. Only a timeout means the tool could not complete.
                    if out.timed_out {
                        Ok(err_text(text))
                    } else {
                        Ok(ok_text(text))
                    }
                }
                Err(e) => Ok(err_text(e)),
            }
        }
        "list_hosts" => {
            if !arg_map.is_empty() {
                return Err("list_hosts does not accept any arguments".to_string());
            }
            let found = hosts::list_hosts().await;
            let text = serde_json::to_string_pretty(&json!({ "hosts": found }))
                .unwrap_or_else(|_| "[]".to_string());
            Ok(ok_text(text))
        }
        "mcp" => {
            for key in arg_map.keys() {
                if !ALLOWED_MCP_KEYS.contains(&key.as_str()) {
                    return Err(format!("unknown argument for mcp: {key}"));
                }
            }
            let req: McpActionRequest = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for mcp: {e}"))?;
            match upstream.handle_action(req).await {
                Ok(val) => {
                    let upstream_is_err = val
                        .get("result")
                        .and_then(|r| r.get("isError"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let text =
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                    if upstream_is_err {
                        Ok(err_text(text))
                    } else {
                        Ok(ok_text(text))
                    }
                }
                Err(McpActionError::InvalidParams(msg)) => Err(msg),
                Err(McpActionError::Execution(msg)) => Ok(err_text(msg)),
            }
        }
        other => Err(format!("unknown tool: {other}")),
    }
}
