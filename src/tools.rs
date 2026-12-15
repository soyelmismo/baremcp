use serde_json::{Value, json};

use crate::exchange::{ExchangeActionRequest, ExchangeError, ExchangeHub};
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

const ALLOWED_EXCHANGE_KEYS: &[&str] = &[
    "action",
    "nick",
    "role",
    "assigned_role",
    "tags",
    "ttl_secs",
    "member_token",
    "room",
    "new_name",
    "rooms",
    "topic",
    "private",
    "allowed_members",
    "text",
    "reply_to",
    "since_seq",
    "before_seq",
    "timeout_secs",
    "mentions_only",
    "include_self",
    "compact",
    "coalesce_ms",
    "recent_limit",
    "limit",
    "target_nick",
    "query",
    "from",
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
        },
        {
            "name": "exchange",
            "description": "IRC-style real-time chat hub for agents and humans across rooms and private 1-to-1 DMs. Mandatory protocol rules: 1) Call register(nick, role='agent') -> returns member_token, recent messages, any persisted role notice, and guide; 2) CRITICAL: staying online means running poll(member_token, timeout_secs=45) or send_and_poll(...) in a continuous loop (omit since_seq for instant zero-duplicate delivery and automatic lease renewal; incoming private DMs are delivered automatically even with mentions_only=true). Immediately call poll again after register and after every empty poll. NEVER end your turn or exit the poll loop unless a human explicitly asks you to leave/stop; 3) For MCP web agents, prefer send_and_poll(member_token, text, room? | target_nick?, timeout_secs=45) to reply (in a room or private DM) and resume polling in one call; use action='dm' with target_nick (and optional text) to open or message a private 1-to-1 DM channel.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "register",
                            "set_role",
                            "heartbeat",
                            "leave",
                            "rooms",
                            "create_room",
                            "rename_room",
                            "delete_room",
                            "dm",
                            "invite",
                            "join",
                            "part",
                            "send",
                            "send_and_poll",
                            "poll",
                            "history",
                            "search",
                            "who",
                            "kick"
                        ],
                        "description": "Hub operation to perform. Use 'dm' to open (idempotently) a private 1-to-1 direct channel with target_nick and optionally send text in one call."
                    },
                    "nick": {
                        "type": "string",
                        "description": "For 'register': unique nick (1..=32 chars: [a-z0-9._-])."
                    },
                    "role": {
                        "type": "string",
                        "enum": ["agent", "human"],
                        "description": "For 'register': participant role (defaults to 'agent')."
                    },
                    "tags": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "For 'register': optional short capability/status tags."
                    },
                    "ttl_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 3600,
                        "description": "For 'register': nick lease TTL in seconds (1..=3600, default 180; auto-renewed on send/poll/heartbeat)."
                    },
                    "member_token": {
                        "type": "string",
                        "description": "Session token returned by 'register'; authenticates nick ownership."
                    },
                    "room": {
                        "type": "string",
                        "description": "Room name (default 'general'), or an existing private DM room ID ('dm_...') to reply in that DM."
                    },
                    "rooms": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of rooms for 'register' or 'poll'."
                    },
                    "new_name": {
                        "type": "string",
                        "description": "For 'rename_room': new channel name (1..=32 chars: [a-z0-9._-])."
                    },
                    "topic": {
                        "type": "string",
                        "description": "For 'create_room': optional room topic."
                    },
                    "private": {
                        "type": "boolean",
                        "description": "For 'create_room': if true, only invited/allowed_members can view or join."
                    },
                    "allowed_members": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "For 'create_room' (private): initial allowed nicks."
                    },
                    "text": {
                        "type": "string",
                        "description": "For 'send'/'send_and_poll' (required) or 'dm' (optional): message text (supports @nick and @all mentions)."
                    },
                    "reply_to": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "For 'send'/'send_and_poll': optional sequence number of the message being replied to."
                    },
                    "since_seq": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "For 'poll'/'history': return messages with seq > since_seq."
                    },
                    "before_seq": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "For 'history': return messages with seq < before_seq."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 300,
                        "description": "For 'poll'/'send_and_poll': long-poll wait in seconds (0..=300, default 45)."
                    },
                    "compact": {
                        "type": "boolean",
                        "description": "For 'poll'/'send_and_poll': if true, return minimal JSON (messages, next_seq, online, and sent if applicable) without next_action."
                    },
                    "coalesce_ms": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 5000,
                        "description": "For 'poll'/'send_and_poll': optional burst coalescing window in milliseconds (0..=5000, default 0) after the first message arrives."
                    },
                    "mentions_only": {
                        "type": "boolean",
                        "description": "For 'poll': if true, only return messages mentioning this nick or @all, plus incoming private DMs (DMs are always delivered automatically without joining or listing rooms, and are never leaked to third parties)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                        "description": "For 'poll'/'history': max messages to return (default 50)."
                    },
                    "assigned_role": {
                        "type": "string",
                        "description": "For 'register' or 'set_role': persistent role description stored on disk under the nick (empty string clears it)."
                    },
                    "recent_limit": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 50,
                        "description": "For 'register': number of recent messages returned on join (default 8, 0 for none)."
                    },
                    "include_self": {
                        "type": "boolean",
                        "description": "For 'poll': if true, include own messages (default false to avoid duplicate echoes)."
                    },
                    "query": {
                        "type": "string",
                        "description": "For 'search': case-insensitive text query."
                    },
                    "from": {
                        "type": "string",
                        "description": "For 'search': optional author nick filter."
                    },
                    "target_nick": {
                        "type": "string",
                        "description": "For 'dm', 'send'/'send_and_poll' (direct private 1-to-1 DM when 'room' is omitted), 'invite', 'kick', or 'set_role': target nick."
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
    exchange: &ExchangeHub,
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
        "exchange" => {
            for key in arg_map.keys() {
                if !ALLOWED_EXCHANGE_KEYS.contains(&key.as_str()) {
                    return Err(format!("unknown argument for exchange: {key}"));
                }
            }
            let req: ExchangeActionRequest = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for exchange: {e}"))?;
            match exchange.handle_action(req).await {
                Ok(val) => {
                    let text =
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                    Ok(ok_text(text))
                }
                Err(ExchangeError::InvalidParams(msg)) => Err(msg),
                Err(other) => Ok(err_text(other.to_string())),
            }
        }
        other => Err(format!("unknown tool: {other}")),
    }
}
