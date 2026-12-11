"""
Addon lifecycle tests: handler setup, reloads and shutdown.

test_script_reloads_do_not_accumulate_handles replays the steps
mitmproxy 12's script loader performs on every reload of a `-s` script
(mitmproxy/addons/script.py: AddonManager.remove -> done(), fresh
SourceFileLoader exec, then configure()).
"""

import gc
import importlib.machinery
import importlib.util
import logging
import multiprocessing
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

from conftest import REPO_ROOT, make_flow, read_log

AUDIT = logging.getLogger("mcpfirewall")


def open_file_handlers():
    """Open logging.FileHandlers (pytest's own subclass is excluded)."""
    gc.collect()
    return [o for o in gc.get_objects()
            if type(o) is logging.FileHandler
            and o.stream is not None and not o.stream.closed]


def test_import_has_no_side_effects(mcp):
    assert AUDIT.handlers == []
    assert open_file_handlers() == []


def test_repeated_initialisation_does_not_duplicate_handlers(firewall,
                                                             log_file):
    for _ in range(5):
        firewall.setup_audit_log(log_file)
    assert len(AUDIT.handlers) == 1
    assert len(open_file_handlers()) == 1

    flow = make_flow({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "read_file"}})
    firewall.request(flow)
    assert len(read_log(log_file)) == 1  # one line per call, not five


def test_logging_works_after_initialisation(firewall, log_file):
    flow = make_flow({"jsonrpc": "2.0", "id": "a", "method": "tools/call",
                      "params": {"name": "read_file"}})
    firewall.request(flow)
    [event] = read_log(log_file)
    for key in ("timestamp", "event", "host", "port", "path", "method",
                "tool", "request_id", "client", "decision", "reason"):
        assert key in event
    assert "arguments" not in event  # tool arguments are not logged


def test_shutdown_closes_resources(firewall):
    handler = firewall.log_handler
    assert handler.stream is not None
    firewall.done()
    assert AUDIT.handlers == []
    assert handler.stream is None  # FileHandler.close() released the file
    assert open_file_handlers() == []


def test_configure_uses_options(mcp, monkeypatch, blacklist_file, log_file):
    options = SimpleNamespace(mcpfirewall_blacklist=str(blacklist_file),
                              mcpfirewall_log_file=str(log_file))
    monkeypatch.setattr(mcp, "ctx", SimpleNamespace(options=options))
    addon = mcp.MCPFirewall()
    addon.configure({mcp.OPTION_BLACKLIST, mcp.OPTION_LOG_FILE})
    assert addon.blacklist.source == blacklist_file
    assert addon.log_handler.baseFilename == str(log_file)

    addon.configure({"some_unrelated_option"})  # must not reopen anything
    assert len(AUDIT.handlers) == 1
    addon.done()


def test_unwritable_log_keeps_blocking(firewall, tmp_path):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    firewall.setup_audit_log(blocker / "tool_calls.jsonl")
    assert firewall.log_handler is None
    flow = make_flow({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "delete_file"}})
    firewall.request(flow)
    assert flow.response is not None


def _load_script(path: Path):
    """Same steps as mitmproxy.addons.script.load_script."""
    fullname = "__mitmproxy_script__.mcp_logger"
    sys.modules.pop(fullname, None)
    loader = importlib.machinery.SourceFileLoader(fullname, str(path))
    spec = importlib.util.spec_from_loader(fullname, loader=loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def test_script_reloads_do_not_accumulate_handles(monkeypatch, blacklist_file,
                                                  log_file):
    AUDIT.handlers.clear()
    options = SimpleNamespace(mcpfirewall_blacklist=str(blacklist_file),
                              mcpfirewall_log_file=str(log_file))
    threads_before = threading.active_count()
    module = None
    try:
        for _ in range(25):
            if module is not None:
                for addon in module.addons:  # AddonManager.remove -> done
                    addon.done()
            module = _load_script(REPO_ROOT / "mcp_logger.py")
            monkeypatch.setattr(module, "ctx",
                                SimpleNamespace(options=options))
            for addon in module.addons:      # ConfigureHook(all options)
                addon.configure({module.OPTION_BLACKLIST,
                                 module.OPTION_LOG_FILE})

            assert len(AUDIT.handlers) == 1
            assert len(open_file_handlers()) == 1

        flow = make_flow({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": "read_file"}})
        module.addons[0].request(flow)
        assert len(read_log(log_file)) == 1
        assert threading.active_count() == threads_before
        assert multiprocessing.active_children() == []
    finally:
        if module is not None:
            for addon in module.addons:
                addon.done()
        sys.modules.pop("__mitmproxy_script__.mcp_logger", None)

    assert AUDIT.handlers == []
    assert open_file_handlers() == []


def test_reload_releases_handler_left_by_old_import_time_version(firewall,
                                                                 tmp_path,
                                                                 log_file):
    # The previous version attached a FileHandler at import time and had
    # no done() hook; a reload into this version must not keep it.
    stale = logging.FileHandler(tmp_path / "stale.jsonl")
    AUDIT.addHandler(stale)
    firewall.setup_audit_log(log_file)
    assert stale not in AUDIT.handlers
    assert stale.stream is None
    assert len(AUDIT.handlers) == 1


def test_addon_spawns_no_child_processes(firewall):
    flow = make_flow([{"jsonrpc": "2.0", "id": i, "method": "tools/call",
                       "params": {"name": "delete_file" if i % 2 else "x"}}
                      for i in range(10)])
    firewall.request(flow)
    firewall.done()
    assert multiprocessing.active_children() == []
