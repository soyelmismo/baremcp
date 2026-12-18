mod chat;
mod cli;
mod doctor;
mod rpc;
mod session;
mod watch;

use std::path::PathBuf;

use serde_json::{Map, Value, json};

pub use cli::{
    CallArgs, ChatArgs, ChatSubcommand, ClientCommand, JsonFlagArgs, ShArgs, ToolsArgs, WatchArgs,
};
pub use doctor::{
    DoctorReport, classify_error_cause, collect_proxy_env_redacted, format_doctor_report,
    format_error_chain, format_reqwest_error, redact_url_credentials,
};
pub use session::{
    ClientConfig, SessionContext, client_env_path, config_dir, config_dir_from,
    exchange_session_path, is_invalid_member_token_error, load_client_config, parse_env_file,
    resolve_client_env_path_from, resolve_session_context, resolve_session_context_from,
};
pub use watch::{
    AUTO_ACK_MAX_AGE_SECS, DEFAULT_AUTO_ACK_REPLY, append_jsonl_0600, classify_mention,
    next_watch_backoff_secs, should_auto_ack, write_heartbeat_0600,
};

use chat::run_chat;
use doctor::run_doctor;
use rpc::{DEFAULT_HTTP_TIMEOUT_SECS, McpHttpClient, extract_text_blocks};
use watch::run_watch_control;

fn format_chat_message(msg: &Value) -> String {
    let room = msg.get("room").and_then(Value::as_str).unwrap_or("general");
    let from = msg.get("from").and_then(Value::as_str).unwrap_or("?");
    let seq = msg
        .get("seq")
        .and_then(Value::as_u64)
        .map_or_else(|| "?".to_string(), |s| s.to_string());
    let text = msg.get("text").and_then(Value::as_str).unwrap_or("");
    let is_dm = msg.get("is_dm").and_then(Value::as_bool).unwrap_or(false)
        || room.starts_with(crate::exchange::DM_ROOM_PREFIX);
    if is_dm {
        format!("[DM #{room}] <{from}> (#{seq}): {text}")
    } else {
        format!("[#{room}] <{from}> (#{seq}): {text}")
    }
}

fn parse_assignments(items: &[String]) -> Result<Map<String, Value>, String> {
    let mut map = Map::new();
    for item in items {
        let Some((k, v)) = item.split_once('=') else {
            return Err(format!("expected KEY=VALUE, got '{item}'"));
        };
        let parsed = serde_json::from_str::<Value>(v).unwrap_or_else(|_| Value::String(v.into()));
        map.insert(k.to_string(), parsed);
    }
    Ok(map)
}

fn print_json(val: &Value) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn parse_rooms_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub async fn run_client(
    cmd: ClientCommand,
    url_override: Option<String>,
    token_override: Option<String>,
    session_override: Option<PathBuf>,
    profile_override: Option<String>,
) -> Result<i32, String> {
    if matches!(cmd, ClientCommand::Doctor) {
        return run_doctor(
            url_override,
            token_override,
            session_override,
            profile_override,
        )
        .await;
    }

    if let ClientCommand::Chat(ChatArgs {
        command: ChatSubcommand::Watch(ref args),
        ..
    }) = cmd
        && (args.status || args.stop)
    {
        return run_watch_control(args).await;
    }

    let cfg = load_client_config(url_override, token_override)?;
    let session_ctx = resolve_session_context(session_override, profile_override)?;
    let mut client = McpHttpClient::new(cfg)?;

    let result = run_client_command(&mut client, cmd, &session_ctx).await;
    client.close_session().await;
    result
}

async fn run_client_command(
    client: &mut McpHttpClient,
    cmd: ClientCommand,
    session_ctx: &SessionContext,
) -> Result<i32, String> {
    match cmd {
        ClientCommand::Doctor => unreachable!("handled above"),
        ClientCommand::Health => {
            let (status, body) = client.health().await?;
            println!("HTTP {status} {}/health", client.cfg.base_url);
            let trimmed = body.trim();
            if !trimmed.is_empty() {
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| trimmed.to_string())
                    );
                } else {
                    println!("{trimmed}");
                }
            }
            Ok(if (200..300).contains(&status) { 0 } else { 2 })
        }
        ClientCommand::Tools(args) => {
            let tools = client.list_tools().await?;
            if args.json {
                print_json(&json!({ "tools": tools }))?;
                return Ok(0);
            }
            println!("{} tool(s) @ {}\n", tools.len(), client.cfg.mcp_url);
            for tool in &tools {
                let name = tool.get("name").and_then(Value::as_str).unwrap_or("?");
                let desc = tool
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                println!("{name}");
                for line in desc.lines() {
                    println!("  {line}");
                }
                if args.full
                    && let Some(schema) = tool.get("inputSchema")
                {
                    println!("  schema: {schema}");
                }
                println!();
            }
            Ok(0)
        }
        ClientCommand::Hosts(args) => {
            let res = client.call_tool("list_hosts", json!({}), 30).await?;
            let text = extract_text_blocks(&res);
            if args.json {
                println!("{text}");
                return Ok(0);
            }
            if let Ok(val) = serde_json::from_str::<Value>(&text)
                && let Some(hosts) = val.get("hosts").and_then(Value::as_array)
            {
                for h in hosts {
                    if let Some(s) = h.as_str() {
                        println!("{s}");
                    }
                }
                return Ok(0);
            }
            println!("{text}");
            Ok(0)
        }
        ClientCommand::Sh(args) => {
            let mut params = Map::new();
            params.insert("command".to_string(), Value::String(args.command));
            if let Some(host) = args.host {
                params.insert("host".to_string(), Value::String(host));
            }
            if let Some(cwd) = args.cwd {
                params.insert("cwd".to_string(), Value::String(cwd));
            }
            if let Some(t) = args.timeout {
                params.insert("timeout_secs".to_string(), json!(t));
            }
            let http_timeout = args
                .timeout
                .map_or(DEFAULT_HTTP_TIMEOUT_SECS, |t| t.saturating_add(15));
            let res = client
                .call_tool("exec", Value::Object(params), http_timeout)
                .await?;
            let text = extract_text_blocks(&res);
            let Ok(data) = serde_json::from_str::<Value>(&text) else {
                if res.get("isError").and_then(Value::as_bool).unwrap_or(false) {
                    eprintln!("{text}");
                    return Ok(3);
                }
                println!("{text}");
                return Ok(0);
            };
            if let Some(stdout) = data.get("stdout").and_then(Value::as_str)
                && !stdout.is_empty()
            {
                print!("{stdout}");
                if !stdout.ends_with('\n') {
                    println!();
                }
            }
            if let Some(stderr) = data.get("stderr").and_then(Value::as_str)
                && !stderr.is_empty()
            {
                eprint!("{stderr}");
                if !stderr.ends_with('\n') {
                    eprintln!();
                }
            }
            if data
                .get("timed_out")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                eprintln!("[timed out]");
            }
            if data
                .get("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                eprintln!("[server truncated output]");
            }
            let code = data
                .get("exit_code")
                .and_then(Value::as_i64)
                .and_then(|c| i32::try_from(c).ok())
                .unwrap_or(0);
            Ok(code)
        }
        ClientCommand::Call(args) => {
            let mut params = Map::new();
            if let Some(raw_json) = args.json_args {
                let parsed: Value = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("--json is not valid JSON: {e}"))?;
                let Some(obj) = parsed.as_object() else {
                    return Err("--json must be a JSON object".to_string());
                };
                for (k, v) in obj {
                    params.insert(k.clone(), v.clone());
                }
            }
            for (k, v) in parse_assignments(&args.assignments)? {
                params.insert(k, v);
            }
            let res = client
                .call_tool(&args.tool, Value::Object(params), DEFAULT_HTTP_TIMEOUT_SECS)
                .await?;
            if args.raw {
                print_json(&res)?;
                return Ok(0);
            }
            let text = extract_text_blocks(&res);
            if res.get("isError").and_then(Value::as_bool).unwrap_or(false) {
                eprintln!("TOOL ERROR:\n{text}");
                return Ok(3);
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                println!("{}", serde_json::to_string_pretty(&parsed).unwrap_or(text));
            } else {
                println!("{text}");
            }
            Ok(0)
        }
        ClientCommand::Chat(chat) => run_chat(client, chat.command, chat.json, session_ctx).await,
    }
}
