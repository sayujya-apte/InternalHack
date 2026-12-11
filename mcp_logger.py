"""
MCP Firewall: mitmproxy addon that logs MCP tool calls and blocks
blacklisted ones before they reach the MCP server.

Run with:  mitmdump -s mcp_logger.py [--set mcpfirewall_blacklist=PATH]
                                     [--set mcpfirewall_log_file=PATH]

Lifecycle: importing this module has no side effects (no files or handlers
are opened). The audit log handler and the blacklist are set up in
configure() and released in done(), which mitmproxy calls on shutdown and
before every script reload.
"""

# No `from __future__ import annotations`: mitmproxy executes scripts
# without registering them in sys.modules, and @dataclass then fails to
# resolve string annotations at import time.
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mitmproxy import ctx
from mitmproxy import http


SCRIPT_DIR = Path(__file__).resolve().parent

OPTION_BLACKLIST = "mcpfirewall_blacklist"
OPTION_LOG_FILE = "mcpfirewall_log_file"

DEFAULT_BLACKLIST_FILE = "blacklist.json"
DEFAULT_LOG_FILE = "/var/log/mcpfirewall/tool_calls.jsonl"

BLACKLIST_KEY = "blocked_tools"

# JSON-RPC 2.0 error codes. -32000..-32099 are reserved for server errors.
PARSE_ERROR = -32700
INVALID_PARAMS = -32602
TOOL_BLOCKED = -32001
POLICY_UNAVAILABLE = -32002

# flow.metadata key holding errors for blocked batch entries that must be
# merged into the upstream response for the rest of the batch.
PENDING_ERRORS_KEY = "mcpfirewall_pending_errors"

# Audit log (JSONL). This logger is owned exclusively by this addon.
logger = logging.getLogger("mcpfirewall")
logger.setLevel(logging.INFO)

# Operational messages (policy errors etc.) go to mitmproxy's own log.
status_log = logging.getLogger(__name__)


def emit(event):
    logger.info(json.dumps(event, default=str))


# --------------------------------------------------------------------------
# Audit log handler lifecycle
# --------------------------------------------------------------------------

def detach_audit_handlers() -> int:
    """
    Remove and close every handler on the audit logger.

    The "mcpfirewall" logger lives in the logging module and survives
    script reloads. Clearing all of its handlers (not only ones created by
    this version of the script) also releases handlers left behind by an
    earlier version that opened its FileHandler at import time.
    """
    removed = 0
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
        removed += 1
    return removed


def attach_audit_handler(log_file: Path) -> logging.FileHandler:
    """Attach exactly one FileHandler for log_file to the audit logger."""
    detach_audit_handlers()
    log_file.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(log_file, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return handler


# --------------------------------------------------------------------------
# Blacklist configuration
# --------------------------------------------------------------------------

class PolicyError(Exception):
    """The blacklist could not be loaded or is invalid."""


@dataclass(frozen=True)
class Blacklist:
    blocked_tools: frozenset[str]
    source: Path

    def blocks(self, tool_name: str) -> bool:
        return tool_name in self.blocked_tools


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def parse_json_strict(text: str) -> Any:
    """
    json.loads that rejects duplicate object keys.

    Duplicate keys (e.g. two "name" fields) are rejected because the
    firewall and the MCP server could otherwise resolve them differently,
    letting a blocked tool name slip past the check.
    """
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys)


def resolve_config_path(value: str, default: str) -> Path:
    """Empty -> default. Relative paths are relative to this script's directory."""
    path = Path(value or default).expanduser()
    if not path.is_absolute():
        path = SCRIPT_DIR / path
    return path


def load_blacklist(path: Path) -> Blacklist:
    """Load and validate a blacklist file. Raises PolicyError on any problem."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"cannot read blacklist {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise PolicyError(f"blacklist {path} is not valid UTF-8: {exc}") from exc

    try:
        data = parse_json_strict(text)
    except ValueError as exc:
        raise PolicyError(f"blacklist {path} is not valid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyError(f"blacklist {path}: top level must be a JSON object")

    unknown = set(data) - {BLACKLIST_KEY}
    if unknown:
        raise PolicyError(
            f"blacklist {path}: unknown key(s) {sorted(unknown)}; "
            f"only {BLACKLIST_KEY!r} is allowed"
        )
    if BLACKLIST_KEY not in data:
        raise PolicyError(f"blacklist {path}: missing {BLACKLIST_KEY!r}")

    tools = data[BLACKLIST_KEY]
    if not isinstance(tools, list):
        raise PolicyError(f"blacklist {path}: {BLACKLIST_KEY!r} must be a list")

    for index, name in enumerate(tools):
        if not isinstance(name, str) or not name.strip():
            raise PolicyError(
                f"blacklist {path}: {BLACKLIST_KEY}[{index}] must be a "
                f"non-empty string"
            )
        if name != name.strip():
            raise PolicyError(
                f"blacklist {path}: {BLACKLIST_KEY}[{index}] {name!r} has "
                f"leading/trailing whitespace"
            )

    return Blacklist(blocked_tools=frozenset(tools), source=path)


# --------------------------------------------------------------------------
# JSON-RPC inspection
# --------------------------------------------------------------------------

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


@dataclass(frozen=True)
class ToolCallDecision:
    tool: str | None
    request_id: Any
    is_notification: bool  # no "id" member: the server sends no response
    blocked: bool
    reason: str  # allowed | blacklisted | invalid_tool_name | policy_unavailable

    def error_response(self) -> dict[str, Any]:
        if self.reason == "invalid_tool_name":
            return jsonrpc_error(
                self.request_id, INVALID_PARAMS,
                "Invalid tools/call params: 'name' must be a non-empty string",
                {"reason": self.reason},
            )
        if self.reason == "policy_unavailable":
            return jsonrpc_error(
                self.request_id, POLICY_UNAVAILABLE,
                "MCP Firewall policy unavailable; tool calls are blocked",
                {"reason": self.reason},
            )
        return jsonrpc_error(
            self.request_id, TOOL_BLOCKED,
            "Tool call blocked by MCP Firewall policy",
            {"tool": self.tool, "reason": self.reason},
        )


def jsonrpc_error(request_id: Any, code: int, message: str,
                  data: dict[str, Any] | None = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def evaluate_message(message: Any,
                     blacklist: Blacklist | None) -> ToolCallDecision | None:
    """
    Decide whether one JSON-RPC message may be forwarded.

    Returns None for anything that is not a tools/call (initialize,
    tools/list, notifications, responses, junk): those are not touched.
    Any object whose "method" is "tools/call" is checked, even if its
    "jsonrpc" member is missing or wrong, so a sloppy message cannot
    bypass the blacklist.
    """
    if not isinstance(message, dict) or message.get("method") != "tools/call":
        return None

    request_id = message.get("id")
    is_notification = "id" not in message
    params = message.get("params")
    name = params.get("name") if isinstance(params, dict) else None

    if not isinstance(name, str) or not name:
        return ToolCallDecision(None, request_id, is_notification,
                                True, "invalid_tool_name")
    if blacklist is None:
        return ToolCallDecision(name, request_id, is_notification,
                                True, "policy_unavailable")
    if blacklist.blocks(name):
        return ToolCallDecision(name, request_id, is_notification,
                                True, "blacklisted")
    return ToolCallDecision(name, request_id, is_notification,
                            False, "allowed")


def _is_json_content_type(content_type: str) -> bool:
    mime = content_type.split(";", 1)[0].strip().lower()
    return mime == "application/json" or mime.endswith("+json")


def _looks_like_json(content_type: str, raw: bytes | None) -> bool:
    if _is_json_content_type(content_type):
        return True
    if not raw:
        return False
    body = raw.lstrip()
    if body.startswith(b"\xef\xbb\xbf"):
        body = body[3:].lstrip()
    return body[:1] in (b"{", b"[")


def _json_response(status: int, body: Any) -> http.Response:
    return http.Response.make(
        status,
        json.dumps(body).encode("utf-8"),
        {"Content-Type": "application/json"},
    )


# --------------------------------------------------------------------------
# Addon
# --------------------------------------------------------------------------

class MCPFirewall:
    def __init__(self) -> None:
        self.blacklist: Blacklist | None = None
        self.policy_error: str | None = "blacklist not loaded yet"
        self.log_handler: logging.FileHandler | None = None

    # ---- mitmproxy lifecycle ---------------------------------------------

    def load(self, loader) -> None:
        loader.add_option(
            OPTION_BLACKLIST, str, "",
            "Path to the MCP tool blacklist JSON file. Empty means "
            "blacklist.json next to mcp_logger.py; relative paths are "
            "resolved against the script directory.",
        )
        loader.add_option(
            OPTION_LOG_FILE, str, DEFAULT_LOG_FILE,
            "Path to the JSONL tool-call audit log.",
        )

    def configure(self, updated) -> None:
        if OPTION_LOG_FILE in updated:
            self.setup_audit_log(resolve_config_path(
                ctx.options.mcpfirewall_log_file, DEFAULT_LOG_FILE))
        if OPTION_BLACKLIST in updated:
            self.reload_policy(resolve_config_path(
                ctx.options.mcpfirewall_blacklist, DEFAULT_BLACKLIST_FILE))
        if "stream_large_bodies" in updated and getattr(
                ctx.options, "stream_large_bodies", None):
            status_log.error(
                "MCPFirewall: stream_large_bodies is set; chunked request "
                "bodies above that size are streamed upstream before they "
                "can be inspected. Unset it to enforce the blacklist on "
                "all requests.")

    def done(self) -> None:
        detach_audit_handlers()
        self.log_handler = None

    # ---- setup helpers (also used directly by tests) ---------------------

    def setup_audit_log(self, log_file: Path) -> None:
        try:
            self.log_handler = attach_audit_handler(log_file)
        except OSError as exc:
            # Keep enforcing the blacklist even if auditing is broken.
            self.log_handler = None
            status_log.error("MCPFirewall: cannot open audit log %s: %s",
                             log_file, exc)

    def reload_policy(self, path: Path) -> None:
        try:
            self.blacklist = load_blacklist(path)
        except PolicyError as exc:
            # Fail closed: no blacklist means every tools/call is blocked.
            self.blacklist = None
            self.policy_error = str(exc)
            status_log.error(
                "MCPFirewall: %s -- ALL tools/call requests will be blocked "
                "until the blacklist is fixed", exc)
            return
        self.policy_error = None
        if not self.blacklist.blocked_tools:
            status_log.warning("MCPFirewall: blacklist %s is empty; no tools "
                               "are blocked", path)
        status_log.info("MCPFirewall: loaded %d blocked tool(s) from %s",
                        len(self.blacklist.blocked_tools), path)

    # ---- traffic hooks ---------------------------------------------------

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        # A streamed request body would reach the server before request()
        # can inspect it, so never stream POST bodies.
        if flow.request.method == "POST":
            flow.request.stream = False

    def request(self, flow: http.HTTPFlow):
        request = flow.request

        if request.method != "POST":
            return

        if request.stream:
            # Only possible with stream_large_bodies; the body has already
            # gone upstream, so it can be neither inspected nor blocked.
            status_log.error("MCPFirewall: request body to %s was streamed "
                             "and NOT inspected", request.pretty_host)
            return

        content_type = request.headers.get("content-type", "")
        try:
            text = request.get_text(strict=True)
            payload = parse_json_strict(text) if text is not None else None
            parsed = text is not None
        except ValueError:  # undecodable body, bad JSON or duplicate keys
            parsed = False

        if not parsed:
            if _looks_like_json(content_type,
                                request.get_content(strict=False)):
                self._reject_malformed(flow)
            return

        if isinstance(payload, list):
            self._handle_batch(flow, payload)
        else:
            self._handle_single(flow, payload)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        # Errors still have to be merged into this response body.
        if PENDING_ERRORS_KEY in flow.metadata and flow.response is not None:
            flow.response.stream = False

    def response(self, flow: http.HTTPFlow) -> None:
        errors = flow.metadata.pop(PENDING_ERRORS_KEY, None)
        if errors:
            self._merge_errors_into_response(flow, errors)

    # ---- internals -------------------------------------------------------

    def _handle_single(self, flow: http.HTTPFlow, message: Any) -> None:
        decision = evaluate_message(message, self.blacklist)
        if decision is None:
            return
        self._log_decision(flow, decision)
        if not decision.blocked:
            return
        if decision.is_notification:
            # JSON-RPC forbids responding to notifications.
            flow.response = http.Response.make(202, b"")
        else:
            flow.response = _json_response(200, decision.error_response())

    def _handle_batch(self, flow: http.HTTPFlow, batch: list[Any]) -> None:
        forwarded: list[Any] = []
        errors: list[dict[str, Any]] = []
        any_blocked = False

        for message in batch:
            decision = evaluate_message(message, self.blacklist)
            if decision is not None:
                self._log_decision(flow, decision)
            if decision is not None and decision.blocked:
                any_blocked = True
                if not decision.is_notification:
                    errors.append(decision.error_response())
            else:
                forwarded.append(message)

        if not any_blocked:
            return  # forward the original bytes untouched

        if not forwarded:
            # Nothing left for the server: answer locally.
            if errors:
                flow.response = _json_response(200, errors)
            else:
                flow.response = http.Response.make(202, b"")
            return

        # Forward only the allowed entries; blocked ones never go upstream.
        flow.request.text = json.dumps(forwarded)
        if errors:
            flow.metadata[PENDING_ERRORS_KEY] = errors

    def _merge_errors_into_response(self, flow: http.HTTPFlow,
                                    errors: list[dict[str, Any]]) -> None:
        response = flow.response
        if response is None or response.content is None:
            status_log.warning(
                "MCPFirewall: upstream response body unavailable; %d "
                "blocked-call error(s) not delivered", len(errors))
            return
        content_type = response.headers.get("content-type", "")
        mime = content_type.split(";", 1)[0].strip().lower()
        body = response.get_text(strict=False) or ""

        if 200 <= response.status_code < 300 and not body.strip():
            # e.g. 202 Accepted because only notifications were forwarded.
            flow.response = _json_response(200, errors)
            return

        if _is_json_content_type(content_type):
            try:
                upstream = parse_json_strict(body)
            except ValueError:
                upstream = None
            if isinstance(upstream, list):
                response.text = json.dumps(upstream + errors)
                return
            if isinstance(upstream, dict):
                response.text = json.dumps([upstream] + errors)
                return
        elif mime == "text/event-stream":
            events = "".join(
                f"event: message\ndata: {json.dumps(e)}\n\n" for e in errors)
            if not body or body.endswith("\n\n"):
                separator = ""
            elif body.endswith("\n"):
                separator = "\n"
            else:
                separator = "\n\n"
            response.text = body + separator + events
            return

        # The blocked calls were still not forwarded; the client just does
        # not receive their error objects.
        status_log.warning(
            "MCPFirewall: could not merge %d blocked-call error(s) into "
            "upstream response (status %s, content-type %r)",
            len(errors), response.status_code, content_type)

    def _reject_malformed(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        emit({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "mcp_malformed_request",
            "decision": "blocked",
            "reason": "malformed_json",
            "host": request.pretty_host,
            "port": request.port,
            "path": request.path,
            "method": request.method,
            "client": flow.client_conn.peername,
        })
        print(f"[MCPFirewall] BLOCKED malformed JSON -> {request.pretty_host}",
              flush=True)
        flow.response = _json_response(
            400, jsonrpc_error(None, PARSE_ERROR, "Parse error"))

    def _log_decision(self, flow: http.HTTPFlow,
                      decision: ToolCallDecision) -> None:
        request = flow.request
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "mcp_tool_call",
            "host": request.pretty_host,
            "port": request.port,
            "path": request.path,
            "method": request.method,
            "tool": decision.tool,
            "request_id": decision.request_id,
            "client": flow.client_conn.peername,
            "decision": "blocked" if decision.blocked else "allowed",
            "reason": decision.reason,
        }

        emit(event)

        print(
            f"[MCPFirewall] TOOL CALL "
            f"{'BLOCKED' if decision.blocked else 'ALLOWED'}: "
            f"{decision.tool} -> {request.pretty_host}",
            flush=True
        )


addons = [MCPFirewall()]
