"""
Integration tests against the real mitmproxy addon machinery.

Skipped automatically when mitmproxy cannot be imported. Run these on the
Linux host where mitmdump is deployed.
"""

import json

import pytest

from conftest import REAL_MITMPROXY, REPO_ROOT, make_flow, read_log

pytestmark = pytest.mark.skipif(not REAL_MITMPROXY,
                                reason="mitmproxy is not importable here")


def test_script_loads_and_blocks_through_mitmproxy(blacklist_file, log_file):
    from mitmproxy.test import taddons

    with taddons.context() as tctx:
        addon = tctx.script(str(REPO_ROOT / "mcp_logger.py"))
        assert addon is not None
        tctx.configure(addon,
                       mcpfirewall_blacklist=str(blacklist_file),
                       mcpfirewall_log_file=str(log_file))

        blocked = make_flow({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                             "params": {"name": "delete_file"}})
        addon.request(blocked)
        assert blocked.response is not None
        assert json.loads(blocked.response.get_text())["id"] == 5

        allowed = make_flow({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                             "params": {"name": "read_file"}})
        addon.request(allowed)
        assert allowed.response is None

        assert [e["decision"] for e in read_log(log_file)] == ["blocked",
                                                               "allowed"]
        addon.done()


def test_batch_rewrite_updates_content_length(firewall):
    flow = make_flow([
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "read_file"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "delete_file"}},
    ])
    flow.request.headers["content-length"] = str(len(flow.request.content))
    firewall.request(flow)
    assert flow.response is None
    assert int(flow.request.headers["content-length"]) == \
        len(flow.request.raw_content)
