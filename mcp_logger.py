
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from mitmproxy import http


LOG_FILE = Path("/var/log/mcpfirewall/tool_calls.jsonl")

LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

logger = logging.getLogger("mcpfirewall")
logger.setLevel(logging.INFO)

handler = logging.FileHandler(LOG_FILE)
handler.setFormatter(logging.Formatter("%(message)s"))

if not logger.handlers:
    logger.addHandler(handler)


def emit(event):
    logger.info(json.dumps(event, default=str))


def extract_tool_calls(payload):
    """
    Extract tools/call messages from a JSON-RPC object
    or a JSON-RPC batch.
    """
    if isinstance(payload, dict):
        messages = [payload]
    elif isinstance(payload, list):
        messages = payload
    else:
        return []

    calls = []

    for message in messages:
        if not isinstance(message, dict):
            continue

        if message.get("jsonrpc") != "2.0":
            continue

        if message.get("method") != "tools/call":
            continue

        params = message.get("params", {})

        if not isinstance(params, dict):
            continue

        tool_name = params.get("name")

        if not isinstance(tool_name, str):
            continue

        calls.append({
            "tool": tool_name,
            "request_id": message.get("id"),
        })

    return calls


class MCPFirewall:
    def request(self, flow: http.HTTPFlow):
        request = flow.request

        if request.method != "POST":
            return

        try:
            payload = json.loads(request.get_text(strict=True))
        except (ValueError, TypeError, UnicodeDecodeError):
            return

        tool_calls = extract_tool_calls(payload)

        if not tool_calls:
            return

        for call in tool_calls:
            event = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "mcp_tool_call",
                "host": request.pretty_host,
                "port": request.port,
                "path": request.path,
                "method": request.method,
                "tool": call["tool"],
                "request_id": call["request_id"],
                "client": flow.client_conn.peername,
            }

            emit(event)

            print(
                f"[MCPFirewall] TOOL CALL: "
                f"{call['tool']} -> {request.pretty_host}",
                flush=True
            )


addons = [MCPFirewall()]
