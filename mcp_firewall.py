import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mitmproxy import ctx, http


SCRIPT_DIR = Path(__file__).resolve().parent

OPTION_BLACKLIST = "mcpfirewall_blacklist"
OPTION_LOG_FILE = "mcpfirewall_log_file"

BLACKLIST_FILE = Path("/opt/mcpfirewall/blacklist.json")
DEFAULT_LOG_FILE = "/var/log/mcpfirewall/tool_calls.jsonl"

blocked_tools = None

def load(loader):
    global blocked_tools

    try:
        config = json.loads(BLACKLIST_FILE.read_text())
        blocked_tools = set(config["blocked_tools"])
        print(f"[MCPFirewall] Loaded {len(blocked_tools)} blocked tools")

    except (OSError, ValueError, KeyError, TypeError) as error:
        blocked_tools = None
        print(f"[MCPFirewall] Could not load blacklist: {error}")
        print("[MCPFirewall] All tool calls will be blocked")

def requestheaders(flow: http.HTTPFlow):
    if flow.request.method == "POST":
        flow.request.stream = False

def request(flow: http.HTTPFlow):
    if flow.request.method != "POST":
        return

    try:
        message = json.loads(flow.request.get_text())
    except (ValueError, UnicodeError):
        return

    if isinstance(message, list):
        flow.response = http.Response.make(
            400, b"Batch requests are not supported by MCP Firewall"
        )
        return

    if not isinstance(message, dict):
        return

    if message.get("method") != "tools/call":
        return

    request_id = message.get("id")
    is_notification = "id" not in message

    params = message.get("params")
    tool_name = params.get("name") if isinstance(params, dict) else None

    if not isinstance(tool_name, str) or not tool_name.strip():
        error_code = -32602
        error_message = "Invalid tools/call parameters"
        reason = "invalid_tool_name"

    elif blocked_tools is None:
        error_code = -32002
        error_message = "MCP Firewall policy unavailable"
        reason = "policy_unavailable"

    elif tool_name in blocked_tools:
        error_code = -32001
        error_message = "Tool blocked by MCP Firewall"
        reason = "blacklisted"

    else:
        print(f"[MCPFirewall] ALLOWED: {tool_name}")
        return

    print(f"[MCPFirewall] BLOCKED: {tool_name} ({reason})")

    if is_notification:
        flow.response = http.Response.make(202, b"")
        return

    response = {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": error_code,
            "message": error_message,
        },
    }

    flow.response = http.Response.make(
        200,
        json.dumps(response).encode(),
        {"Content-Type": "application/json"},
    )

class MCPFirewall:
    load = staticmethod(load)
    requestheaders = staticmethod(requestheaders)
    request = staticmethod(request)


addons = [MCPFirewall()]






