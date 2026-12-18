MCP Firewall

MCP Firewall is a proxy-based security layer for MCP (Model Context Protocol) tool calls. It checks supported HTTP requests against a blacklist before they reach the MCP server.
The project uses mitmproxy with a Python addon. The addon identifies JSON-RPC `tools/call` requests, checks the requested tool name, and either forwards the request or blocks it.
How it works
The MCP client sends a request through mitmproxy.
The addon inspects the HTTP POST body and parses the JSON-RPC message.
For `tools/call`, it reads `params.name`.
It checks the name against `blacklist.json`.
Allowed calls are forwarded to the MCP server.
Blocked calls receive a JSON-RPC error from the proxy. They are not sent upstream.
The decision is written to the JSONL audit log.
Request flow
```mermaid
flowchart TD
    A[AI Agent / MCP Client] --> B[HTTP Request]
    B --> C[mitmproxy]
    C --> D[Python Addon]
    D --> E[Parse JSON-RPC Request]
    E --> F{Is this a tools/call?}
    F -->|No| G[Pass Through]
    F -->|Yes| H[Read params.name]
    H --> I[Check blacklist.json]
    I --> J{Tool blocked?}
    J -->|No| K[Forward Request]
    J -->|Yes| L[Return JSON-RPC Error]
    K --> M[Upstream MCP Server]
    M --> N[Tool Result]
    G --> M
    L --> O[MCP Client]
    N --> O
    D --> P[JSONL Audit Log]
```
Repository layout
The repository currently has three branches: `main`, `devesh` and `temp`. The structure below shows only the default `main` branch. The other branches are used for development and work in progress.
```text
InternalHack/
├── .gitignore
├── LICENSE
├── Makefile
├── README.md
├── blacklist.json
├── mcp_firewall.py
├── mcpfirewall.service
└── requirements.txt
```
Changes are developed on separate branches and can be merged into `main` after review and testing.
Blacklist configuration
`blacklist.json` contains the tool names that should be blocked:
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
Tool names are matched exactly and are case-sensitive. Use the names exposed by the MCP server you are running. The list above is an example, not a complete list of GitHub MCP tools.
If the blacklist is missing or invalid, the addon fails closed for `tools/call` requests and returns JSON-RPC error `-32002` ("MCP Firewall policy unavailable"). It does not silently treat a broken policy file as an empty blacklist.
To change the list, edit `blacklist.json` and restart the proxy so the addon reloads the policy.
Run the proxy
Install the Python dependencies:
```bash
pip install -r requirements.txt
```
Run mitmdump with the addon (adjust the path to match your checkout):
```bash
mitmdump --mode transparent --listen-host 0.0.0.0 --listen-port 8080 \
  -s ./mcp_logger.py
```
The `devesh` branch uses `mcp_logger.py`. The `main` branch currently contains `mcp_firewall.py`; use the matching filename for the branch you checked out.
For HTTPS inspection, the MCP client must trust the mitmproxy CA certificate. Configure the MCP client to use the proxy using the setup appropriate for that client and environment.
Request handling
Request	Behaviour
Allowed `tools/call`	Forwarded to the upstream MCP server.
Blocked `tools/call`	Not forwarded; proxy returns JSON-RPC error `-32001` with the original request ID.
Invalid tool name	Rejected with JSON-RPC error `-32602`.
Policy missing or invalid	Tool calls are blocked with error `-32002`.
Other MCP methods	Passed through.
JSON-RPC batch	Each element is evaluated; allowed calls are forwarded and blocked-call errors are combined with the upstream response where supported.
Malformed JSON-like body or duplicate JSON keys	Rejected with HTTP 400 and a JSON-RPC parse error.
The addon inspects HTTP POST bodies. It avoids forwarding a request body before the policy check has completed. Do not enable mitmproxy's `stream_large_bodies` option for this addon, because streaming a large request body can send data upstream before it has been inspected.
Audit log
The addon writes one JSON object per line to its audit log. Events include the tool name, request ID, decision and reason. Tool arguments are not logged.
Example:
```json
{
  "event": "mcp_tool_call",
  "tool": "delete_branch",
  "request_id": 7,
  "decision": "blocked",
  "reason": "blacklisted"
}
```
The log handler is created during addon configuration and closed during addon shutdown/reload. This avoids accumulating open log-file handles when mitmproxy reloads the script.
Run tests
```bash
pip install -r requirements.txt
python -m pytest tests
```
The test suite covers blacklist behaviour, addon lifecycle and mitmproxy integration paths. Run the integration tests with mitmproxy installed in the target environment as well.
Current limitations
Only supported HTTP POST request bodies are inspected.
HTTPS traffic can be inspected only when the client trusts the mitmproxy CA.
stdio and WebSocket transports are not inspected by this addon.
The current policy is a blacklist of tool names; argument-aware rules and a full allow/deny policy engine are future work.
Test the exact MCP client, server and mitmproxy versions you plan to deploy.
Before release
Run the proxy on Linux with a real MCP client and a sandbox MCP server. Confirm that blocked calls do not reach the upstream server, allowed calls still work, and audit events are written correctly. Also check the systemd service paths and addon filename against the branch being released.
