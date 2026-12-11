"""
Test fixtures for the MCP Firewall addon.

If mitmproxy can be imported, the real mitmproxy.http types are used.
Otherwise (e.g. a machine where mitmproxy's native extension cannot load)
a minimal stand-in exposing only the API surface mcp_logger.py uses is
installed, so the policy and lifecycle logic can still be tested.
"""

from __future__ import annotations

import importlib
import json
import logging
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

try:
    from mitmproxy import http as _real_http  # noqa: F401
    from mitmproxy.test import tflow as _tflow

    REAL_MITMPROXY = True
except ImportError:
    REAL_MITMPROXY = False


# --------------------------------------------------------------------------
# Stand-in for mitmproxy (only used when the real one is unavailable)
# --------------------------------------------------------------------------

class _Headers(dict):
    def __init__(self, data=None):
        super().__init__()
        for key, value in (data or {}).items():
            self[key] = value

    def __setitem__(self, key, value):
        super().__setitem__(key.lower(), value)

    def __getitem__(self, key):
        return super().__getitem__(key.lower())

    def get(self, key, default=None):
        return super().get(key.lower(), default)

    def __contains__(self, key):
        return super().__contains__(key.lower())


class _Message:
    def __init__(self, content: bytes | None, headers: dict):
        self.headers = _Headers(headers)
        self.content = content
        self.stream = False

    def get_content(self, strict: bool = True):
        return self.content

    def get_text(self, strict: bool = True):
        if self.content is None:
            return None
        try:
            return self.content.decode("utf-8")
        except UnicodeDecodeError:
            if strict:
                raise
            return self.content.decode("utf-8", "surrogateescape")

    @property
    def text(self):
        return self.get_text()

    @text.setter
    def text(self, value: str):
        self.content = value.encode("utf-8")
        self.headers["content-length"] = str(len(self.content))


class _Request(_Message):
    def __init__(self, method, content, headers):
        super().__init__(content, headers)
        self.method = method
        self.pretty_host = "mcp.example.test"
        self.port = 443
        self.path = "/mcp"


class _Response(_Message):
    def __init__(self, status_code, content, headers):
        super().__init__(content, headers)
        self.status_code = status_code

    @classmethod
    def make(cls, status_code=200, content=b"", headers=()):
        if isinstance(content, str):
            content = content.encode("utf-8")
        return cls(status_code, content, dict(headers))


class _Flow:
    def __init__(self, request):
        self.request = request
        self.response = None
        self.metadata = {}
        self.client_conn = SimpleNamespace(peername=("10.0.0.5", 50123))


def _install_stub():
    mitm = types.ModuleType("mitmproxy")
    http_mod = types.ModuleType("mitmproxy.http")
    http_mod.Response = _Response
    http_mod.HTTPFlow = _Flow
    ctx_mod = types.ModuleType("mitmproxy.ctx")
    ctx_mod.options = SimpleNamespace()
    mitm.http = http_mod
    mitm.ctx = ctx_mod
    sys.modules["mitmproxy"] = mitm
    sys.modules["mitmproxy.http"] = http_mod
    sys.modules["mitmproxy.ctx"] = ctx_mod


if not REAL_MITMPROXY:
    _install_stub()


# --------------------------------------------------------------------------
# Helpers shared by tests
# --------------------------------------------------------------------------

def make_flow(body: bytes | str | object, *, method: str = "POST",
              content_type: str = "application/json"):
    """Build a client->proxy flow. Non-bytes/str bodies are JSON-encoded."""
    if isinstance(body, str):
        raw = body.encode("utf-8")
    elif isinstance(body, bytes):
        raw = body
    else:
        raw = json.dumps(body).encode("utf-8")
    headers = {"content-type": content_type} if content_type else {}

    if REAL_MITMPROXY:
        flow = _tflow.tflow()
        flow.request.method = method
        flow.request.headers.clear()
        for key, value in headers.items():
            flow.request.headers[key] = value
        flow.request.content = raw
        return flow
    return _Flow(_Request(method, raw, headers))


def make_response(status: int, body: bytes | str | object,
                  content_type: str = "application/json"):
    from mitmproxy import http

    if not isinstance(body, (bytes, str)):
        body = json.dumps(body)
    headers = {"Content-Type": content_type} if content_type else {}
    return http.Response.make(status, body, headers)


def forwarded_payload(flow):
    """What the upstream server would receive, or None if not forwarded."""
    if flow.response is not None:
        return None
    return json.loads(flow.request.get_text())


def response_json(flow):
    return json.loads(flow.response.get_text())


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------

@pytest.fixture
def mcp():
    """A freshly imported mcp_logger module with a clean audit logger."""
    logging.getLogger("mcpfirewall").handlers.clear()
    sys.modules.pop("mcp_logger", None)
    module = importlib.import_module("mcp_logger")
    yield module
    module.detach_audit_handlers()


@pytest.fixture
def blacklist_file(tmp_path):
    path = tmp_path / "blacklist.json"
    path.write_text(json.dumps({
        "blocked_tools": ["delete_file", "drop_table", "delete_branch",
                          "force_merge"]
    }), encoding="utf-8")
    return path


@pytest.fixture
def log_file(tmp_path):
    return tmp_path / "logs" / "tool_calls.jsonl"


@pytest.fixture
def firewall(mcp, blacklist_file, log_file):
    addon = mcp.MCPFirewall()
    addon.setup_audit_log(log_file)
    addon.reload_policy(blacklist_file)
    yield addon
    addon.done()


def read_log(path: Path) -> list[dict]:
    for handler in logging.getLogger("mcpfirewall").handlers:
        handler.flush()
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line]
