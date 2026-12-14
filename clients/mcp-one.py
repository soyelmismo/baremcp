#!/usr/bin/env python3
"""mcp-one - a single-file MCP client for agents that only have a shell.

Usage:
  mcp-one tools --card
  mcp-one sh 'uptime; df -h' host=pc
  mcp-one call exec command='uptime'
  mcp-one hosts
  mcp-one health
  mcp-one session renew

Configuration (first match wins):
  --url / BAREMCP_URL and BAREMCP_TOKEN environment variables
  $BAREMCP_CLIENT_CONFIG
  ${XDG_CONFIG_HOME:-$HOME/.config}/baremcp/client.json

Requires Python 3.8+ and nothing else.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import mimetypes
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

USER_AGENT = "mcp-one/1.0"
SESSION_TTL = 1800
DEFAULT_TIMEOUT = 300
DEFAULT_MAX_BYTES = 20000


class McpError(Exception):
    pass


class HttpError(McpError):
    def __init__(self, status: int, body: str, sid: Optional[str] = None):
        super().__init__(f"HTTP {status}: {body[:500]}")
        self.status = status
        self.body = body
        self.sid = sid


class RpcError(McpError):
    def __init__(self, code: Any, message: str):
        super().__init__(f"JSON-RPC error {code}: {message}")
        self.code = code
        self.message = message


# --------------------------------------------------------------------------- config

def default_config_path() -> Path:
    explicit = os.environ.get("BAREMCP_CLIENT_CONFIG")
    if explicit:
        return Path(explicit).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg).expanduser() / "baremcp" / "client.json"
    try:
        home = Path.home()
    except RuntimeError:
        return Path(tempfile_dir()) / "baremcp-client.json"
    return home / ".config" / "baremcp" / "client.json"


def tempfile_dir() -> str:
    import tempfile
    return tempfile.gettempdir()


def load_config(args: argparse.Namespace) -> Tuple[str, Optional[str]]:
    url = args.url or os.environ.get("BAREMCP_URL")
    token = os.environ.get("BAREMCP_TOKEN")
    if url:
        return url.rstrip("/"), token or None

    path = default_config_path()
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise McpError(f"cannot read config {path}: {exc}")
        if isinstance(data, dict):
            url = data.get("url") or url
            token = token or data.get("token")
    if not url:
        raise McpError(
            "no MCP URL. Set BAREMCP_URL/BAREMCP_TOKEN, or create "
            f"{path} with {{\"url\":\"https://host/mcp\",\"token\":\"...\"}}."
        )
    return url.rstrip("/"), token or None


# --------------------------------------------------------------------------- http

def _headers(token: Optional[str], sid: Optional[str], protocol: Optional[str] = None) -> Dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if sid:
        headers["Mcp-Session-Id"] = sid
    if protocol:
        headers["MCP-Protocol-Version"] = protocol
    return headers


def post(url: str, token: Optional[str], payload: Dict[str, Any], sid: Optional[str] = None,
         protocol: Optional[str] = None, timeout: int = DEFAULT_TIMEOUT) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=_headers(token, sid, protocol), method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            new_sid = resp.headers.get("Mcp-Session-Id")
            ctype = resp.headers.get("Content-Type", "")
            if "text/event-stream" in ctype:
                obj = None
                for raw in resp:
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    if not line.startswith("data:"):
                        continue
                    event_data = line[5:].strip()
                    if not event_data or event_data == "[DONE]":
                        continue
                    try:
                        event = json.loads(event_data)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(event, dict) and event.get("id") == payload.get("id"):
                        obj = event
                        break
                if obj is None:
                    raise McpError("SSE stream ended without a JSON-RPC response")
                return obj, new_sid
            body = resp.read().decode("utf-8", "replace")
            if not body.strip():
                return None, new_sid
            try:
                return json.loads(body), new_sid
            except json.JSONDecodeError as exc:
                raise McpError(f"invalid JSON response: {exc}: {body[:300]}")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        raise HttpError(exc.code, body, exc.headers.get("Mcp-Session-Id") if exc.headers else None)


def delete(url: str, token: Optional[str], sid: Optional[str], protocol: Optional[str],
           timeout: int = 10) -> int:
    req = urllib.request.Request(url, headers=_headers(token, sid, protocol), method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        exc.read()
        return exc.code


# --------------------------------------------------------------------------- session

def session_path(url: str) -> Path:
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    base = os.environ.get("XDG_CACHE_HOME")
    if not base:
        try:
            base = str(Path.home() / ".cache")
        except RuntimeError:
            base = tempfile_dir()
    directory = Path(base) / "baremcp"
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f"session-{digest}.json"


def read_session(url: str) -> Optional[Dict[str, Any]]:
    path = session_path(url)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if data.get("url") != url or time.time() - float(data.get("ts", 0)) > SESSION_TTL:
        return None
    return data


def write_session(url: str, data: Dict[str, Any]) -> None:
    path = session_path(url)
    try:
        path.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(path, 0o600)
    except OSError:
        pass


def initialize(url: str, token: Optional[str], timeout: int) -> Dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mcp-one", "version": "1.0.0"},
        },
    }
    obj, sid = post(url, token, payload, timeout=timeout)
    if obj and "error" in obj:
        err = obj["error"] or {}
        raise RpcError(err.get("code"), err.get("message", "initialize failed"))
    result = (obj or {}).get("result", {}) or {}
    protocol = result.get("protocolVersion", "2025-03-26")
    if sid:
        post(url, token, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid, protocol, timeout)
    return {
        "sid": sid,
        "protocol": protocol,
        "server_info": result.get("serverInfo", {}) or {},
        "url": url,
        "ts": time.time(),
    }


def ensure_session(url: str, token: Optional[str], timeout: int, force: bool = False) -> Dict[str, Any]:
    if not force:
        cached = read_session(url)
        if cached:
            return cached
    data = initialize(url, token, timeout)
    write_session(url, data)
    return data


def _session_error(exc: Optional[BaseException], obj: Optional[Dict[str, Any]]) -> bool:
    if isinstance(exc, HttpError) and exc.status in (400, 404):
        return exc.status == 404 or "session" in exc.body.lower()
    if isinstance(obj, dict) and "error" in obj:
        err = obj["error"] or {}
        msg = str(err.get("message", "")).lower()
        code = err.get("code")
        return code in (-32600, -32000) and ("session" in msg or "initialized" in msg)
    return False


def rpc(url: str, token: Optional[str], method: str, params: Optional[Dict[str, Any]],
        timeout: int, force: bool = False, retry: bool = True) -> Any:
    sess = ensure_session(url, token, timeout, force=force)
    payload: Dict[str, Any] = {"jsonrpc": "2.0", "id": int(time.time() * 1000) % 1_000_000, "method": method}
    if params is not None:
        payload["params"] = params
    try:
        obj, new_sid = post(url, token, payload, sess.get("sid"), sess.get("protocol"), timeout)
    except HttpError as exc:
        if retry and _session_error(exc, None):
            return rpc(url, token, method, params, timeout, force=True, retry=False)
        raise
    if new_sid and new_sid != sess.get("sid"):
        sess["sid"] = new_sid
        write_session(url, sess)
    if obj and "error" in obj:
        if retry and _session_error(None, obj):
            return rpc(url, token, method, params, timeout, force=True, retry=False)
        err = obj["error"] or {}
        raise RpcError(err.get("code"), err.get("message", "RPC failed"))
    return (obj or {}).get("result")


# --------------------------------------------------------------------------- helpers

def list_tools(url: str, token: Optional[str], timeout: int) -> List[Dict[str, Any]]:
    tools: List[Dict[str, Any]] = []
    cursor = None
    while True:
        params = {} if cursor is None else {"cursor": cursor}
        result = rpc(url, token, "tools/list", params, timeout) or {}
        if isinstance(result, dict):
            batch = result.get("tools", [])
            if isinstance(batch, list):
                tools.extend(batch)
            cursor = result.get("nextCursor")
        if not cursor:
            break
    return tools


def type_name(prop: Dict[str, Any]) -> str:
    value = prop.get("type")
    if isinstance(value, list):
        return " | ".join(str(item) for item in value)
    if value:
        return str(value)
    if "properties" in prop or "additionalProperties" in prop:
        return "object"
    if "enum" in prop:
        return "enum"
    return "any"


def args_summary(schema: Dict[str, Any]) -> str:
    props = schema.get("properties", {}) if isinstance(schema, dict) else {}
    required = set(schema.get("required", []) or [])
    parts = [f"{key}{'*' if key in required else '?'}: {type_name(value)}"
             for key, value in props.items() if isinstance(value, dict)]
    return ", ".join(parts) if parts else "none"


def parse_assignments(items: List[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for item in items:
        if "=" not in item:
            raise McpError(f"expected key=value, got: {item!r}")
        key, value = item.split("=", 1)
        try:
            out[key] = json.loads(value)
        except json.JSONDecodeError:
            out[key] = value
    return out


def text_blocks(result: Any) -> List[str]:
    if not isinstance(result, dict):
        return []
    return [str(block.get("text", "")) for block in result.get("content", []) or []
            if isinstance(block, dict) and block.get("type") == "text"]


def pretty_if_json(text: str) -> str:
    try:
        return json.dumps(json.loads(text), indent=2, ensure_ascii=False)
    except (json.JSONDecodeError, TypeError):
        return text


def write_capped(text: str, stream: Any, max_bytes: int) -> None:
    if max_bytes and max_bytes > 0 and len(text) > max_bytes:
        cut = text[:max_bytes]
        newline = cut.rfind("\n")
        if newline > max_bytes // 2:
            cut = cut[:newline + 1]
        text = cut + f"\n...[truncated at {max_bytes} chars; use --max-bytes 0 for full output]"
    stream.write(text)
    if text and not text.endswith("\n"):
        stream.write("\n")


def exec_payload(result: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(result, dict):
        return None
    try:
        data = json.loads("\n".join(text_blocks(result)))
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) and "exit_code" in data else None


def print_call_result(result: Any, tool: str, max_bytes: int, raw: bool = False) -> None:
    if raw:
        write_capped(json.dumps(result, indent=2, ensure_ascii=False), sys.stdout, max_bytes)
        return
    if not isinstance(result, dict):
        write_capped(str(result), sys.stdout, max_bytes)
        return
    payload = exec_payload(result) if tool == "exec" else None
    if result.get("isError") and payload is None:
        body = "\n".join(text_blocks(result)) or json.dumps(result, ensure_ascii=False)
        sys.stderr.write("TOOL ERROR:\n" + body + "\n")
        raise SystemExit(3)
    printed = False
    for index, block in enumerate(result.get("content", []) or []):
        if not isinstance(block, dict):
            continue
        if block.get("type") == "text":
            write_capped(pretty_if_json(str(block.get("text", ""))), sys.stdout, max_bytes)
            printed = True
        elif block.get("type") in ("image", "audio"):
            data = block.get("data")
            if data:
                asset_dir = Path(os.environ.get("BAREMCP_ASSET_DIR", "mcp-one-assets"))
                asset_dir.mkdir(parents=True, exist_ok=True)
                extension = mimetypes.guess_extension(str(block.get("mimeType", ""))) or ".bin"
                safe_tool = "".join(char if char.isalnum() or char in "._-" else "_" for char in tool)
                asset_path = asset_dir / f"{safe_tool}_{index}{extension}"
                asset_path.write_bytes(base64.b64decode(data))
                print(f"[saved {block['type']}: {asset_path}]")
                printed = True
    if not printed and result.get("structuredContent") is not None:
        write_capped(json.dumps(result["structuredContent"], indent=2, ensure_ascii=False),
                     sys.stdout, max_bytes)
        printed = True
    if not printed:
        write_capped(json.dumps(result, indent=2, ensure_ascii=False), sys.stdout, max_bytes)


# --------------------------------------------------------------------------- commands

def cmd_health(url: str, token: Optional[str], args: argparse.Namespace) -> int:
    base = url[:-4] if url.endswith("/mcp") else url
    health_url = base.rstrip("/") + "/health"
    req = urllib.request.Request(health_url, headers=_headers(token, None), method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", "replace").strip()
            print(f"HTTP {resp.status} {health_url}")
            if body:
                try:
                    print(json.dumps(json.loads(body), indent=2, ensure_ascii=False))
                except json.JSONDecodeError:
                    print(body)
            return 0
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace").strip()
        print(f"HTTP {exc.code} {health_url}\n{body}")
        return 2


def cmd_tools(url: str, token: Optional[str], args: argparse.Namespace) -> int:
    tools = list_tools(url, token, args.timeout)
    if args.json:
        print(json.dumps({"tools": tools}, indent=2, ensure_ascii=False))
        return 0
    sess = read_session(url) or {}
    info = sess.get("server_info", {}) or {}
    label = f"{info.get('name', 'mcp')} {info.get('version', '')}".strip()
    print(f"{label} @ {url} (protocol {sess.get('protocol', '?')})")
    print(f"{len(tools)} tool(s)\n")
    for tool in tools:
        schema = tool.get("inputSchema", {}) or {}
        print(f"{tool.get('name')}({args_summary(schema)})")
        for line in (tool.get("description") or "").strip().splitlines():
            print(f"  {line}")
        if args.full:
            print("  schema: " + json.dumps(schema, ensure_ascii=False))
        print()
    return 0


def cmd_card(url: str, token: Optional[str], args: argparse.Namespace) -> int:
    tools = list_tools(url, token, args.timeout)
    sess = read_session(url) or {}
    info = sess.get("server_info", {}) or {}
    label = f"{info.get('name', 'mcp')} {info.get('version', '')}".strip()
    print(f"MCP SERVER: {label} @ {url}")
    print("CALL: mcp-one call <tool> key=value ...   |   mcp-one call <tool> --json '{...}'")
    print("SHELL: mcp-one sh '<command>'  (optional: host=pc cwd=/tmp timeout_secs=60)")
    print()
    for tool in tools:
        schema = tool.get("inputSchema", {}) or {}
        print(f"TOOL {tool.get('name')}({args_summary(schema)})")
        for line in (tool.get("description") or "").strip().splitlines()[:3]:
            print(f"  {line}")
    return 0


def cmd_schema(url: str, token: Optional[str], args: argparse.Namespace) -> int:
    for tool in list_tools(url, token, args.timeout):
        if tool.get("name") == args.tool:
            print(json.dumps(tool, indent=2, ensure_ascii=False))
            return 0
    print(f"tool not found: {args.tool}", file=sys.stderr)
    return 2


def cmd_call(url: str, token: Optional[str], args: argparse.Namespace) -> int:
    params: Dict[str, Any] = {}
    if args.json_args:
        try:
            parsed = json.loads(args.json_args)
        except json.JSONDecodeError as exc:
            raise McpError(f"--json is not valid JSON: {exc}")
        if not isinstance(parsed, dict):
            raise McpError("--json must be a JSON object")
        params.update(parsed)
    params.update(parse_assignments(args.assignments))

    try:
        tools = {tool.get("name"): tool for tool in list_tools(url, token, args.timeout)}
    except McpError:
        tools = {}
    if tools and args.tool not in tools:
        print(f"unknown tool: {args.tool}", file=sys.stderr)
        print("available: " + ", ".join(sorted(tools)), file=sys.stderr)
        return 2
    schema = tools.get(args.tool, {}).get("inputSchema", {}) if tools else {}
    required = set(schema.get("required", []) or [])
    missing = sorted(required - set(params))
    if missing:
        print(f"missing required argument(s): {', '.join(missing)}", file=sys.stderr)
        print(f"schema: {args_summary(schema)}", file=sys.stderr)
        return 2

    result = rpc(url, token, "tools/call", {"name": args.tool, "arguments": params}, args.timeout)
    print_call_result(result, args.tool, args.max_bytes, raw=args.raw)
    return 0


def cmd_sh(url: str, token: Optional[str], args: argparse.Namespace) -> int:
    params: Dict[str, Any] = {"command": args.shell_command}
    params.update(parse_assignments(args.options))
    result = rpc(url, token, "tools/call", {"name": "exec", "arguments": params}, args.timeout)
    data = exec_payload(result)
    if data is None:
        if isinstance(result, dict) and result.get("isError"):
            sys.stderr.write("\n".join(text_blocks(result)) or json.dumps(result, ensure_ascii=False))
            sys.stderr.write("\n")
            return 3
        write_capped(str(result), sys.stdout, args.max_bytes)
        return 0

    stdout = str(data.get("stdout", ""))
    stderr = str(data.get("stderr", ""))
    if stdout:
        write_capped(stdout if stdout.endswith("\n") else stdout + "\n", sys.stdout, args.max_bytes)
    if stderr:
        write_capped(stderr if stderr.endswith("\n") else stderr + "\n", sys.stderr, args.max_bytes)
    if data.get("timed_out"):
        sys.stderr.write(f"[timed out after {params.get('timeout_secs', 'server default')}s]\n")
    if data.get("truncated"):
        sys.stderr.write("[server truncated output]\n")
    code = int(data.get("exit_code", 0) or 0)
    if code != 0 and args.no_exit_code:
        sys.stderr.write(f"[exit_code: {code}]\n")
        return 0
    return code


def cmd_hosts(url: str, token: Optional[str], args: argparse.Namespace) -> int:
    result = rpc(url, token, "tools/call", {"name": "list_hosts", "arguments": {}}, args.timeout)
    raw = "\n".join(text_blocks(result)) if isinstance(result, dict) else str(result)
    try:
        data = json.loads(raw)
        hosts = data.get("hosts", [])
        if isinstance(hosts, list):
            for host in hosts:
                print(host)
            return 0
    except (json.JSONDecodeError, AttributeError):
        pass
    print(raw)
    return 0


def cmd_session(url: str, token: Optional[str], args: argparse.Namespace) -> int:
    path = session_path(url)
    if args.action == "clear":
        data = read_session(url)
        try:
            path.unlink()
        except OSError:
            pass
        if args.delete and data and data.get("sid"):
            status = delete(url, token, data["sid"], data.get("protocol"))
            print(f"DELETE /mcp -> HTTP {status}")
        print("session cleared")
        return 0
    if args.action == "renew":
        data = ensure_session(url, token, args.timeout, force=True)
        info = data.get("server_info", {}) or {}
        print(f"session: {data.get('sid') or '(stateless)'}")
        print(f"server: {info.get('name', '?')} {info.get('version', '')}")
        return 0
    data = read_session(url)
    if not data:
        print("no cached session")
        return 0
    info = data.get("server_info", {}) or {}
    print(f"session: {data.get('sid') or '(stateless)'}")
    print(f"server: {info.get('name', '?')} {info.get('version', '')}")
    print(f"url: {data.get('url')}")
    print(f"age: {int(time.time() - float(data.get('ts', 0)))}s")
    return 0


def cmd_raw(url: str, token: Optional[str], args: argparse.Namespace) -> int:
    params = None
    if args.params:
        try:
            params = json.loads(args.params)
        except json.JSONDecodeError as exc:
            raise McpError(f"params is not valid JSON: {exc}")
    result = rpc(url, token, args.method, params, args.timeout)
    text = json.dumps(result, indent=2, ensure_ascii=False)
    write_capped(text, sys.stdout, args.max_bytes)
    return 0


# --------------------------------------------------------------------------- main

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcp-one", description="Single-file MCP client for shell-only agents")
    parser.add_argument("--url", help="MCP endpoint URL (overrides config/env)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="read timeout seconds")
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="output cap, 0 = unlimited")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("health", help="GET <base>/health")

    tools = sub.add_parser("tools", help="list tools")
    tools.add_argument("--full", action="store_true", help="include full schemas")
    tools.add_argument("--card", action="store_true", help="compact agent cheat sheet")
    tools.add_argument("--json", action="store_true", help="dump raw tools JSON")

    schema = sub.add_parser("schema", help="show a tool schema")
    schema.add_argument("tool")

    call = sub.add_parser("call", help="call a tool")
    call.add_argument("tool")
    call.add_argument("assignments", nargs="*", metavar="key=value")
    call.add_argument("--json", dest="json_args", help="arguments as a JSON object")
    call.add_argument("--raw", action="store_true", help="print the raw JSON-RPC result")

    sh = sub.add_parser("sh", aliases=["exec"], help="run a shell command via exec")
    sh.add_argument("shell_command", metavar="command")
    sh.add_argument("options", nargs="*", metavar="key=value")
    sh.add_argument("--no-exit-code", action="store_true", help="always exit 0 on transport success")

    sub.add_parser("hosts", help="call list_hosts")

    session = sub.add_parser("session", help="show/renew/clear the cached session")
    session.add_argument("action", nargs="?", default="show", choices=["show", "renew", "clear"])
    session.add_argument("--delete", action="store_true", help="also send DELETE /mcp on clear")

    raw = sub.add_parser("raw", help="send an arbitrary JSON-RPC method")
    raw.add_argument("method")
    raw.add_argument("params", nargs="?", help="JSON params")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        url, token = load_config(args)
        if args.command == "health":
            return cmd_health(url, token, args)
        if args.command == "tools":
            return cmd_card(url, token, args) if args.card else cmd_tools(url, token, args)
        if args.command == "schema":
            return cmd_schema(url, token, args)
        if args.command == "call":
            return cmd_call(url, token, args)
        if args.command in ("sh", "exec"):
            return cmd_sh(url, token, args)
        if args.command == "hosts":
            return cmd_hosts(url, token, args)
        if args.command == "session":
            return cmd_session(url, token, args)
        if args.command == "raw":
            return cmd_raw(url, token, args)
        parser.error("unknown command")
        return 2
    except McpError as exc:
        print(f"mcp-one: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return 0
    except urllib.error.URLError as exc:
        print(f"mcp-one: network error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
