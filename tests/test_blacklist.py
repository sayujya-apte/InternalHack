"""Blacklist enforcement tests for mcp_logger.MCPFirewall."""

import json

import pytest

from conftest import (forwarded_payload, make_flow, make_response,
                      read_log, response_json)


def tool_call(name, request_id=1, **extra):
    message = {"jsonrpc": "2.0", "method": "tools/call",
               "params": {"name": name, "arguments": {"path": "/tmp/x"}}}
    if request_id is not ...:
        message["id"] = request_id
    message.update(extra)
    return message


# ---- single messages -------------------------------------------------------

def test_allowed_tool_passes_through_unchanged(firewall, log_file):
    flow = make_flow(tool_call("read_file", 7))
    original = flow.request.content

    firewall.request(flow)

    assert flow.response is None
    assert flow.request.content == original
    [event] = read_log(log_file)
    assert event["event"] == "mcp_tool_call"
    assert event["tool"] == "read_file"
    assert event["request_id"] == 7
    assert event["decision"] == "allowed"


def test_blacklisted_tool_is_blocked_with_jsonrpc_error(firewall, log_file):
    flow = make_flow(tool_call("delete_file", "req-42"))

    firewall.request(flow)

    assert forwarded_payload(flow) is None  # never reaches the server
    assert flow.response.status_code == 200
    body = response_json(flow)
    assert body["jsonrpc"] == "2.0"
    assert body["id"] == "req-42"
    assert body["error"]["code"] == -32001
    assert body["error"]["data"] == {"tool": "delete_file",
                                     "reason": "blacklisted"}
    [event] = read_log(log_file)
    assert event["decision"] == "blocked"
    assert event["reason"] == "blacklisted"


@pytest.mark.parametrize("request_id", [0, "abc", 12345678901, None])
def test_request_id_is_preserved(firewall, request_id):
    flow = make_flow(tool_call("drop_table", request_id))
    firewall.request(flow)
    body = response_json(flow)
    assert "id" in body and body["id"] == request_id


def test_tool_name_match_is_exact(firewall):
    flow = make_flow(tool_call("Delete_File", 1))
    firewall.request(flow)
    assert flow.response is None  # MCP tool names are case-sensitive


def test_missing_jsonrpc_version_does_not_bypass(firewall):
    message = tool_call("delete_file", 3)
    del message["jsonrpc"]
    flow = make_flow(message)
    firewall.request(flow)
    assert forwarded_payload(flow) is None
    assert response_json(flow)["id"] == 3


@pytest.mark.parametrize("params", [None, [], {"name": ""}, {"name": 5},
                                    {"arguments": {}}])
def test_tools_call_without_valid_name_is_blocked(firewall, params):
    flow = make_flow({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                      "params": params})
    firewall.request(flow)
    assert forwarded_payload(flow) is None
    assert response_json(flow)["error"]["code"] == -32602


def test_duplicate_name_keys_are_rejected(firewall):
    # Python would keep the last "name", other parsers may keep the first.
    raw = ('{"jsonrpc":"2.0","id":1,"method":"tools/call",'
           '"params":{"name":"delete_file","name":"read_file"}}')
    flow = make_flow(raw)
    firewall.request(flow)
    assert forwarded_payload(flow) is None
    assert flow.response.status_code == 400
    assert response_json(flow)["error"]["code"] == -32700


# ---- non tools/call traffic ------------------------------------------------

@pytest.mark.parametrize("message", [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 4, "result": {}},
])
def test_other_mcp_messages_are_untouched(firewall, log_file, message):
    flow = make_flow(message)
    original = flow.request.content
    firewall.request(flow)
    assert flow.response is None
    assert flow.request.content == original
    assert read_log(log_file) == []


def test_non_post_requests_are_ignored(firewall):
    flow = make_flow(tool_call("delete_file"), method="GET")
    firewall.request(flow)
    assert flow.response is None


def test_non_json_post_is_passed_through(firewall):
    flow = make_flow("a=1&b=2", content_type="application/x-www-form-urlencoded")
    firewall.request(flow)
    assert flow.response is None


# ---- notifications ---------------------------------------------------------

def test_blocked_tools_call_notification_gets_no_jsonrpc_response(firewall,
                                                                  log_file):
    flow = make_flow(tool_call("delete_file", ...))
    firewall.request(flow)
    assert forwarded_payload(flow) is None
    assert flow.response.status_code == 202
    assert flow.response.content == b""
    [event] = read_log(log_file)
    assert event["decision"] == "blocked"


def test_allowed_tools_call_notification_is_forwarded(firewall):
    flow = make_flow(tool_call("read_file", ...))
    firewall.request(flow)
    assert flow.response is None


# ---- batches ---------------------------------------------------------------

def test_batch_of_allowed_calls_is_forwarded_unchanged(firewall, log_file):
    batch = [tool_call("read_file", 1), tool_call("list_dir", 2),
             {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}]
    flow = make_flow(batch)
    original = flow.request.content

    firewall.request(flow)

    assert flow.response is None
    assert flow.request.content == original
    assert [e["tool"] for e in read_log(log_file)] == ["read_file", "list_dir"]


def test_blocked_call_in_batch_never_reaches_server(firewall, log_file):
    batch = [tool_call("read_file", 1), tool_call("delete_file", 2),
             tool_call("list_dir", 3), tool_call("force_merge", 4)]
    flow = make_flow(batch)

    firewall.request(flow)

    upstream = forwarded_payload(flow)
    assert upstream == [tool_call("read_file", 1), tool_call("list_dir", 3)]
    assert "delete_file" not in flow.request.get_text()
    assert "force_merge" not in flow.request.get_text()
    decisions = {e["tool"]: e["decision"] for e in read_log(log_file)}
    assert decisions == {"read_file": "allowed", "delete_file": "blocked",
                         "list_dir": "allowed", "force_merge": "blocked"}


def test_batch_errors_are_merged_into_upstream_json_response(firewall):
    flow = make_flow([tool_call("read_file", 1), tool_call("delete_file", 2)])
    firewall.request(flow)

    flow.response = make_response(200, [
        {"jsonrpc": "2.0", "id": 1, "result": {"content": []}}])
    firewall.responseheaders(flow)
    firewall.response(flow)

    body = response_json(flow)
    assert {item["id"] for item in body} == {1, 2}
    by_id = {item["id"]: item for item in body}
    assert by_id[1]["result"] == {"content": []}  # allowed result preserved
    assert by_id[2]["error"]["code"] == -32001


def test_batch_errors_are_appended_to_sse_response(firewall):
    flow = make_flow([tool_call("read_file", 1), tool_call("delete_file", 2)])
    firewall.request(flow)
    upstream_sse = ('event: message\ndata: '
                    '{"jsonrpc": "2.0", "id": 1, "result": {}}\n\n')
    flow.response = make_response(200, upstream_sse, "text/event-stream")
    firewall.response(flow)

    text = flow.response.get_text()
    assert text.startswith(upstream_sse)
    events = [json.loads(line[len("data: "):])
              for line in text.splitlines() if line.startswith("data: ")]
    assert [e["id"] for e in events] == [1, 2]
    assert events[1]["error"]["code"] == -32001


def test_batch_with_only_blocked_calls_is_answered_locally(firewall):
    flow = make_flow([tool_call("delete_file", 1), tool_call("drop_table", 2)])
    firewall.request(flow)
    assert forwarded_payload(flow) is None
    body = response_json(flow)
    assert [item["id"] for item in body] == [1, 2]
    assert all(item["error"]["code"] == -32001 for item in body)


def test_batch_with_blocked_call_and_notification_gets_errors(firewall):
    # Only a notification is forwarded; the server answers 202 with no body.
    flow = make_flow([tool_call("delete_file", 1),
                      {"jsonrpc": "2.0", "method": "notifications/progress"}])
    firewall.request(flow)
    assert forwarded_payload(flow) == [
        {"jsonrpc": "2.0", "method": "notifications/progress"}]

    flow.response = make_response(202, b"", content_type="")
    firewall.response(flow)
    assert flow.response.status_code == 200
    assert [item["id"] for item in response_json(flow)] == [1]


def test_blocked_notifications_in_batch_produce_no_errors(firewall):
    flow = make_flow([tool_call("delete_file", ...),
                      tool_call("drop_table", ...)])
    firewall.request(flow)
    assert forwarded_payload(flow) is None
    assert flow.response.status_code == 202


def test_local_response_is_not_merged_twice(firewall):
    flow = make_flow([tool_call("delete_file", 1)])
    firewall.request(flow)
    before = flow.response.get_text()
    firewall.responseheaders(flow)  # mitmproxy also runs these hooks
    firewall.response(flow)         # for responses set by an addon
    assert flow.response.get_text() == before


def test_non_tool_entries_in_mixed_batch_are_preserved(firewall):
    batch = [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
             tool_call("delete_branch", 2), "junk", 17]
    flow = make_flow(batch)
    firewall.request(flow)
    assert forwarded_payload(flow) == [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, "junk", 17]


# ---- malformed input -------------------------------------------------------

@pytest.mark.parametrize("raw", [
    '{"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "delete',
    "[{]",
    "   {not json}",
    b"\xff\xfe{",
])
def test_malformed_json_is_blocked_not_forwarded(firewall, log_file, raw):
    flow = make_flow(raw)
    firewall.request(flow)
    assert forwarded_payload(flow) is None
    assert flow.response.status_code == 400
    assert response_json(flow)["error"]["code"] == -32700
    [event] = read_log(log_file)
    assert event["event"] == "mcp_malformed_request"


def test_json_looking_body_with_wrong_content_type_is_still_checked(firewall):
    flow = make_flow(tool_call("delete_file", 1), content_type="text/plain")
    firewall.request(flow)
    assert forwarded_payload(flow) is None
    assert response_json(flow)["id"] == 1


def test_malformed_json_with_wrong_content_type_is_blocked(firewall):
    flow = make_flow('{"method": "tools/call", ', content_type="text/plain")
    firewall.request(flow)
    assert flow.response.status_code == 400


@pytest.mark.parametrize("payload", ["just a string", 42, None, []])
def test_unexpected_json_shapes_do_not_crash(firewall, payload):
    flow = make_flow(json.dumps(payload))
    firewall.request(flow)
    assert flow.response is None


# ---- configuration ---------------------------------------------------------

def test_missing_blacklist_blocks_all_tool_calls(mcp, tmp_path, log_file):
    addon = mcp.MCPFirewall()
    addon.setup_audit_log(log_file)
    addon.reload_policy(tmp_path / "does-not-exist.json")

    assert addon.blacklist is None
    for name in ("read_file", "delete_file"):
        flow = make_flow(tool_call(name, 1))
        addon.request(flow)
        assert forwarded_payload(flow) is None
        assert response_json(flow)["error"]["code"] == -32002

    # Unrelated MCP methods keep working.
    flow = make_flow({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    addon.request(flow)
    assert flow.response is None
    addon.done()


def test_addon_without_configure_fails_closed(mcp):
    addon = mcp.MCPFirewall()
    flow = make_flow(tool_call("read_file", 1))
    addon.request(flow)
    assert forwarded_payload(flow) is None


@pytest.mark.parametrize("content", [
    "{not json",
    "[]",
    '{"blocked_tools": "delete_file"}',
    '{"blocked_tools": ["ok", 3]}',
    '{"blocked_tools": [""]}',
    '{"blocked_tools": [" delete_file"]}',
    '{"blocked_tool": ["delete_file"]}',
    '{"blocked_tools": [], "blocked_tools": ["x"]}',
    '{}',
])
def test_malformed_blacklist_fails_closed(mcp, tmp_path, content):
    path = tmp_path / "blacklist.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(mcp.PolicyError):
        mcp.load_blacklist(path)

    addon = mcp.MCPFirewall()
    addon.reload_policy(path)
    flow = make_flow(tool_call("read_file", 1))
    addon.request(flow)
    assert forwarded_payload(flow) is None


def test_explicit_empty_blacklist_allows_tools(mcp, tmp_path):
    path = tmp_path / "blacklist.json"
    path.write_text('{"blocked_tools": []}', encoding="utf-8")
    addon = mcp.MCPFirewall()
    addon.reload_policy(path)
    flow = make_flow(tool_call("delete_file", 1))
    addon.request(flow)
    assert flow.response is None


def test_reload_picks_up_new_blacklist(mcp, tmp_path):
    path = tmp_path / "blacklist.json"
    path.write_text('{"blocked_tools": ["a"]}', encoding="utf-8")
    addon = mcp.MCPFirewall()
    addon.reload_policy(path)
    path.write_text('{"blocked_tools": ["b"]}', encoding="utf-8")
    addon.reload_policy(path)
    assert addon.blacklist.blocked_tools == frozenset({"b"})


def test_bad_reload_fails_closed(mcp, tmp_path):
    path = tmp_path / "blacklist.json"
    path.write_text('{"blocked_tools": ["a"]}', encoding="utf-8")
    addon = mcp.MCPFirewall()
    addon.reload_policy(path)
    path.write_text("{broken", encoding="utf-8")
    addon.reload_policy(path)
    assert addon.blacklist is None


def test_blacklist_is_not_reread_per_request(firewall, blacklist_file):
    blacklist_file.unlink()
    flow = make_flow(tool_call("read_file", 1))
    firewall.request(flow)
    assert flow.response is None  # still using the policy loaded at startup


def test_shipped_blacklist_json_is_valid(mcp):
    blacklist = mcp.load_blacklist(mcp.SCRIPT_DIR / "blacklist.json")
    assert {"delete_file", "drop_table", "delete_branch",
            "force_merge"} <= blacklist.blocked_tools


def test_relative_paths_resolve_against_script_dir(mcp):
    assert mcp.resolve_config_path("", "blacklist.json") == \
        mcp.SCRIPT_DIR / "blacklist.json"
    assert mcp.resolve_config_path("conf/b.json", "x") == \
        mcp.SCRIPT_DIR / "conf" / "b.json"


# ---- requests are never streamed past the check ---------------------------

def test_post_request_bodies_are_not_streamed(firewall):
    flow = make_flow(tool_call("delete_file", 1))
    flow.request.stream = True
    firewall.requestheaders(flow)
    assert flow.request.stream is False


def test_already_streamed_request_is_reported_not_faked(firewall, caplog):
    # Late streaming (stream_large_bodies + chunked body): the body already
    # went upstream, so the addon must say so instead of faking a block.
    flow = make_flow(tool_call("delete_file", 1))
    flow.request.stream = True
    with caplog.at_level("ERROR"):
        firewall.request(flow)
    assert flow.response is None
    assert "NOT inspected" in caplog.text


# ---- legacy helper kept for compatibility ---------------------------------

def test_extract_tool_calls_behaviour_unchanged(mcp):
    payload = [tool_call("a", 1), {"jsonrpc": "1.0", "method": "tools/call",
                                   "params": {"name": "b"}}, "x"]
    assert mcp.extract_tool_calls(payload) == [{"tool": "a", "request_id": 1}]
    assert mcp.extract_tool_calls("nope") == []
