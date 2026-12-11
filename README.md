# InternalHack — MCP Firewall

MCP Firewall is a transparent proxy that inspects MCP (Model Context
Protocol) tool calls. It is a [mitmproxy](https://mitmproxy.org) addon
(`mcp_logger.py`) that:

- detects JSON-RPC 2.0 `tools/call` requests in HTTP POST bodies,
- logs every tool call (allowed or blocked) to a JSONL audit log,
- **blocks** calls to tools listed in `blacklist.json`, so they never
  reach the MCP server.

## Running

```bash
pip install -r requirements.txt
mitmdump --mode transparent --listen-host 0.0.0.0 --listen-port 8080 \
    -s /opt/mcpfirewall/mcp_logger.py
```

`mcpfirewall.service` runs exactly this under systemd as the
`mcpfirewall` user. Copy `mcp_logger.py` **and** `blacklist.json` to
`/opt/mcpfirewall/`.

Options (pass with `--set name=value`):

| Option | Default | Meaning |
|---|---|---|
| `mcpfirewall_blacklist` | `blacklist.json` next to `mcp_logger.py` | Blacklist file. Relative paths are resolved against the script's directory. |
| `mcpfirewall_log_file` | `/var/log/mcpfirewall/tool_calls.jsonl` | JSONL audit log (the service's `LogsDirectory=` creates the directory). |

## Blacklist

`blacklist.json`:

```json
{
  "blocked_tools": [
    "delete_file",
    "drop_table",
    "delete_branch",
    "force_merge"
  ]
}
```

Rules:

- The file must be a JSON object with exactly one key, `blocked_tools`,
  whose value is a list of non-empty strings without leading or trailing
  whitespace. Unknown keys (e.g. a typo like `blocked_tool`) and duplicate
  keys are rejected.
- Matching is exact and case-sensitive, like MCP tool names.
- An explicit empty list (`"blocked_tools": []`) is allowed and blocks
  nothing; a warning is logged.

**To add or remove a blocked tool**, edit the list and restart the proxy:

```bash
sudo systemctl restart mcpfirewall
```

The file is read once when the addon is configured (start-up, script
reload, or a change to `mcpfirewall_blacklist`), not on every request.

### If the blacklist cannot be loaded (fail closed)

If the file is missing, unreadable, not valid JSON or fails validation,
the addon logs an error and **blocks every `tools/call`** with JSON-RPC
error `-32002` ("MCP Firewall policy unavailable") until the file is
fixed. It never falls back to an empty blacklist. Other MCP methods keep
working.

## How requests are handled

Only HTTP `POST` bodies are inspected. The addon turns off request-body
streaming for POSTs, so a body is fully inspected before anything is sent
upstream. **Do not set mitmproxy's `stream_large_bodies` option**: with
it, chunked bodies above that size can be streamed upstream mid-transfer
before the addon sees them. The addon logs an error if the option is set,
and one for every such streamed request.

| Request | Behaviour |
|---|---|
| `tools/call` for a tool not on the blacklist | Forwarded unchanged; logged with `"decision": "allowed"`. |
| `tools/call` for a blacklisted tool | Not forwarded. The proxy answers `200` with a JSON-RPC error `-32001`, using the request's original `id`. Logged as `"blocked"`. |
| `tools/call` with a missing/empty/non-string `params.name` | Not forwarded; JSON-RPC error `-32602`. |
| `tools/call` with a missing or wrong `"jsonrpc"` field | Still checked against the blacklist, so a sloppy message cannot bypass it. |
| Blacklisted `tools/call` **notification** (no `id`) | Not forwarded; answered `202 Accepted` with no body (JSON-RPC never answers notifications). |
| Other methods (`initialize`, `tools/list`, `resources/list`, notifications, responses) | Untouched and not logged. |
| Body that is JSON-like (JSON content type, or starts with `{`/`[`) but malformed, not decodable, or containing duplicate keys | Not forwarded; `400` with JSON-RPC parse error `-32700`, id `null`. Logged as `mcp_malformed_request`. |
| Non-JSON POST bodies (forms, uploads, …) | Untouched. |

### Batches (JSON arrays)

Every element is evaluated individually:

- If nothing is blocked, the original bytes are forwarded unchanged.
- If some calls are blocked, **only the allowed elements** are forwarded.
  Blocked elements are removed from the body. When the server responds,
  the error objects for the blocked calls are merged into its response (a
  JSON array, or extra `message` events for an SSE response). If the
  server returns `202` with no body (only notifications were forwarded),
  the proxy replaces it with a `200` JSON array of the errors.
- If every element is blocked, nothing is sent upstream and the proxy
  answers directly.

If the server's response cannot be merged into (an error status with a
non-JSON body, for example), a warning is logged. The blocked calls were
still never forwarded.

### Audit log format

One JSON object per line:

```json
{"timestamp": "2026-12-11T10:00:00+00:00", "event": "mcp_tool_call",
 "host": "mcp.example.com", "port": 443, "path": "/mcp", "method": "POST",
 "tool": "delete_file", "request_id": 7, "client": ["10.0.0.5", 50123],
 "decision": "blocked", "reason": "blacklisted"}
```

`reason` is one of `allowed`, `blacklisted`, `invalid_tool_name`,
`policy_unavailable`. Tool arguments are not logged.

## Known transport limitations

- **HTTPS**: the proxy can only inspect TLS traffic if clients trust the
  mitmproxy CA. Traffic it cannot decrypt passes through uninspected.
- **WebSocket and stdio transports** are not inspected. Only HTTP POST
  bodies are (MCP Streamable HTTP and the POST half of the legacy
  HTTP+SSE transport).
- **Legacy HTTP+SSE transport**: the client expects responses on the SSE
  stream, but a blocked call is answered directly on the POST. The call
  is still blocked, but the client may not see the error object.
- **Script load failures fail open**: if `mcp_logger.py` itself cannot be
  imported, mitmproxy logs the error and keeps proxying without the addon.
  The module does no I/O at import time to keep this risk small. Check
  `journalctl -u mcpfirewall` after deploying.
- Changing `mcp_logger.py` while mitmdump is running triggers an automatic
  reload of the addon (mitmproxy watches `-s` scripts).

## Lifecycle and the reported PID leak

Investigation (mitmproxy 12.3.1 source and the code in this repository):

- **Nothing in this repository starts a process.** The addon has no
  `subprocess`, `os.fork` or `multiprocessing` calls. mitmdump runs as a
  single process, and systemd (`Type=simple`, default
  `KillMode=control-group`) kills the whole cgroup on stop or restart, so
  the unit file cannot leave orphaned mitmdump processes behind. A
  *process* leak could not be traced to this code or reproduced. If more
  mitmdump PIDs are observed, check for instances started by hand outside
  systemd (`ps -ef | grep mitmdump`, `systemctl status mcpfirewall`).
- **Confirmed leak: open log-file handles on every script reload.** The
  original code opened the log directory and a new `FileHandler` at
  *import time*, before checking `logger.handlers`. mitmproxy re-executes
  `-s` scripts whenever their modification time changes (e.g. on every
  deploy). Each reload therefore opened another file descriptor on
  `tool_calls.jsonl` that was never attached or closed, while the handler
  from the first load stayed attached forever, since there was no
  `done()` hook. Replaying mitmproxy's reload sequence 20 times against
  the original script left 21 open handles to the log (20 orphaned) until
  Python's garbage collector finalized them, with
  `ResourceWarning: unclosed file`.
- **Fix:** importing the module has no side effects. The audit handler is
  created in `configure()`, any existing handlers on the `mcpfirewall`
  logger are removed and closed first (including one left by the old
  import-time version), and `done()`, which mitmproxy calls on shutdown and
  before each reload, closes it. Tests replay 25 reloads and assert there
  is exactly one handler and one open log handle throughout, and none
  after shutdown.

## Tests

```bash
pip install -r requirements.txt pytest
python -m pytest tests
```

`tests/test_mitmproxy_integration.py` uses the real mitmproxy test
helpers and is skipped automatically when mitmproxy cannot be imported.
The other tests fall back to a minimal stand-in for `mitmproxy.http` in
that case.
