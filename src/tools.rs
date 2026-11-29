use serde_json::{Value, json};

use crate::executor::{self, ExecConfig, ExecRequest};
use crate::hosts;

const ALLOWED_EXEC_KEYS: &[&str] = &["command", "host", "cwd", "timeout_secs", "env"];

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

pub async fn call_tool(cfg: &ExecConfig, name: &str, arguments: Value) -> Result<Value, String> {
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
                    if out.exit_code == 0 && !out.timed_out {
                        Ok(ok_text(text))
                    } else {
                        Ok(err_text(text))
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
        other => Err(format!("unknown tool: {other}")),
    }
}
