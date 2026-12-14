# Tenable.sc MCP Server

[![CI](https://github.com/sparksbenjamin/tenable.sc-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/sparksbenjamin/tenable.sc-mcp/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13-blue)](pyproject.toml)
[![MCP](https://img.shields.io/badge/MCP-2.x-purple)](https://modelcontextprotocol.io)
[![Docker](https://img.shields.io/badge/docker-ghcr.io-blue)](https://github.com/sparksbenjamin/tenable.sc-mcp/pkgs/container/tenable.sc-mcp)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-green)](LICENSE)

A Model Context Protocol server that gives an AI agent the **whole Tenable.sc
(SecurityCenter) REST API** — and treats the agent as a real API consumer: clean
normalised results, structured errors that tell the model exactly how to fix the
call, and a discovery surface so it never has to guess an endpoint.

```
398 catalogued REST operations · 35 focused tools · 49 CRUD resource families
```

---

## Why this one

Most MCP servers wrap a handful of endpoints and return raw JSON. That works
until the model picks a tool that does not exist, or sends `scan_id` where the
server expects `resource`, and the session dies on a pydantic stack trace. This
server is built around those failure modes:

| Problem | What this server does |
| --- | --- |
| Model invents a tool name | Returns **every real tool** with a one-line purpose, plus close matches |
| Model calls a real tool with wrong arguments | Returns the **input schema**, the exact missing / unexpected / mistyped parameters, and a **copy-pasteable example** |
| Model invents an endpoint | `tsc_catalog` search + `tsc_help` (full contract) + did-you-mean suggestions |
| Endpoint has no dedicated tool | `tsc_call(operation=...)` reaches **all 398** catalogued operations |
| Raw SC envelopes, stringy ids, epoch timestamps | Normalised: `data.items`, ISO-8601 times, empty values dropped, pagination cursors |
| SC reports failures as HTTP 200 | Every envelope is inspected for `error_code != 0` and raised with a hint |

Read-only mode, `confirm=True` on destructive calls, and `dry_run` on every write
are built in — the agent can inspect a request before it is sent.

---

## Quick start

### 1. Get credentials

```bash
# Preferred: API keys (SC 5.13+). No session, so no concurrent-session cap.
# SecurityCenter → Users → your service account → API Key
export SC_HOST=https://securitycenter.example.com
export SC_ACCESS_KEY=...
export SC_SECRET_KEY=...

# Or username/password (creates a session token)
export SC_USERNAME=svc_mcp
export SC_PASSWORD=...
```

### 2. Run it

```bash
# stdio, on demand (Claude Desktop, Cursor, VS Code, Zed)
uvx --from tenable-sc-mcp tenable-sc-mcp --transport stdio

# or from a checkout
pip install -e .
python -m tenable_sc_mcp --transport stdio
```

### 3. Point your client at it

```json
{
  "mcpServers": {
    "tenable-sc": {
      "command": "uvx",
      "args": ["--from", "tenable-sc-mcp", "tenable-sc-mcp", "--transport", "stdio"],
      "env": {
        "SC_HOST": "https://securitycenter.example.com",
        "SC_ACCESS_KEY": "accesskey",
        "SC_SECRET_KEY": "secretkey"
      }
    }
  }
}
```

### Docker (remote / shared)

```bash
cp .env.example .env      # fill in SC_HOST and credentials
docker compose up -d
curl -fsS http://localhost:8080/health
```

MCP endpoint: `http://localhost:8080/mcp` (streamable HTTP). For a proxy-fronted
deployment set `MCP_ALLOWED_HOSTS` to the hostnames clients actually send.

---

## The tool surface

35 tools, grouped. Everything else lives behind `tsc_call`, which is what makes
the coverage complete without dumping 398 tool definitions into the model's
context.

| Group | Tools |
| --- | --- |
| **Discovery** | `tsc_catalog` · `tsc_help` · `tsc_call` · `tsc_request` |
| **Objects** | `tsc_list` · `tsc_get` · `tsc_create` · `tsc_update` · `tsc_delete` · `tsc_list_resources` |
| **Analysis** | `tsc_analyze` · `tsc_analysis_download` · `tsc_analysis_filters` |
| **Scans** | `tsc_scan_launch` · `tsc_scan_copy` · `tsc_job_kill` · `tsc_result_action` |
| **Results** | `tsc_result_download` · `tsc_result_import` · `tsc_file_upload` |
| **Reports** | `tsc_report_launch` · `tsc_report_download` · `tsc_report_email` · `tsc_report_stop` · `tsc_export` |
| **Platform** | `tsc_feed_update` · `tsc_system_task` · `tsc_bulk` · `tsc_risk_rule_apply` |
| **Assets** | `tsc_asset_tag` · `tsc_hosts_criticality` |
| **Identity** | `tsc_current_user` · `tsc_status` · `tsc_license` · `tsc_server_info` |

### Typical session

```
tsc_catalog(search="launch")                     → scan.launch, agent_scan.launch, ...
tsc_help(operation="scan.launch")                → contract + example
tsc_scan_launch(scan_id=12, dry_run=True)        → the exact request, nothing sent
tsc_scan_launch(scan_id=12)                      → {"scanResult": {"id": "90"}, "job": {"id": "11"}}
tsc_list(resource="scan_result", params={"startTime": 0}, limit=20)
tsc_analyze(filters="severity=4; lastSeen~lt~604800", tool="sumip", sort="score:desc")
tsc_result_download(result_id=88, export_format="v2")
```

### The answer to a bad call

Unknown tool — the model gets the catalogue back instead of a dead end:

```json
{
  "ok": false,
  "error": {
    "code": "unknown_tool",
    "message": "There is no tool named 'tsc_scan_lauch' on this server.",
    "did_you_mean": ["tsc_scan_launch", "tsc_scan_copy"],
    "tool_count": 35,
    "tools": [{"name": "tsc_scan_launch", "purpose": "Launch a scan definition now ..."}]
  },
  "hint": "Pick one of `tools`. If you wanted a Tenable.sc REST endpoint that has no dedicated tool, call tsc_catalog(search=...) then tsc_call(operation=...)."
}
```

Wrong arguments — the model gets the schema and a working example:

```json
{
  "ok": false,
  "error": {
    "code": "invalid_argument",
    "message": "The arguments for tool 'tsc_list' are not valid.",
    "missing_required": ["resource"],
    "unexpected": ["resource_name"],
    "type_mismatch": [{"parameter": "limit", "expected": "integer", "received": "str"}]
  },
  "input_schema": {"properties": {"resource": {"type": "string"}}, "required": ["resource"]},
  "example": {"tool": "tsc_list", "arguments": {"resource": "scan", "limit": 50}}
}
```

Unknown operation inside `tsc_call`, refused destruction, and SC-side failures
follow the same contract:

```json
{"ok": false, "error": {"code": "unknown_operation", "message": "Unknown operation 'scan.lauch'",
  "did_you_mean": ["scan.launch", "was_scan.launch", "agent_scan.launch"], "family_count": 81}}

{"ok": false, "error": {"code": "confirmation_required",
  "message": "Refusing to delete query 3 without confirm=True",
  "would_send": {"method": "DELETE", "endpoint": "/rest/query/3"},
  "example": {"tool": "tsc_delete", "arguments": {"resource": "query", "object_id": 3, "confirm": true}}}}

{"ok": false, "error": {"code": "api_error", "sc_error_code": 146,
  "message": "Tenable.sc POST /rest/analysis failed: error_code=146 (… valid filters: severity, port, …)",
  "hint": "SC rejected a filter (error 146). The message lists the valid filters for this data type and tool — copy them from there."}}
```

**Error codes**: `unknown_tool` · `unknown_operation` · `unknown_resource` ·
`invalid_argument` · `confirmation_required` · `read_only` · `api_error` ·
`http_error` · `transport_error` · `config_error`.

### The answer to a good call

```json
{
  "ok": true,
  "operation": "scan.list",
  "data": {
    "items": [{"id": "1", "name": "Weekly External", "createdTime": "2023-11-14T22:13:20Z"}],
    "count": 1,
    "total": 2,
    "next_offset": 1,
    "truncated": true,
    "note": "showing 1 of 2; pass offset=1 for the next page"
  },
  "meta": {"method": "GET", "path": "/rest/scan", "status": 200, "elapsed_ms": 41}
}
```

Downloads return `encoding: base64` with `size_bytes` and `sha256`; textual
exports (XML policies, CSV analyses) come back inline as `encoding: utf-8`.

---

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `SC_HOST` | — (required) | `https://securitycenter.example.com` |
| `SC_PORT` | `443` | API port |
| `SC_ACCESS_KEY` / `SC_SECRET_KEY` | — | API-key auth (preferred) |
| `SC_USERNAME` / `SC_PASSWORD` | — | Session auth |
| `SC_VERIFY_SSL` | `true` | Verify TLS |
| `SC_CA_BUNDLE` | — | Extra CA for an internal PKI |
| `SC_TIMEOUT` | `60` | Per-request seconds |
| `SC_DOWNLOAD_TIMEOUT` | `300` | Downloads/exports seconds |
| `SC_MAX_RETRIES` | `2` | Retries for idempotent requests |
| `SC_READ_ONLY` | `false` | Refuse every mutating request |
| `MCP_TRANSPORT` | `stdio` | `stdio` \| `streamable-http` \| `sse` |
| `MCP_HOST` / `MCP_PORT` | `0.0.0.0` / `8080` | HTTP bind |
| `MCP_ALLOWED_HOSTS` | loopback | Host-header allowlist (DNS-rebinding protection) |
| `MCP_STATELESS` | `false` | Stateless streamable HTTP |
| `LOG_LEVEL` | `INFO` | `DEBUG` … `ERROR` |

CLI flags (`--transport`, `--host`, `--port`, `--read-only`, `--log-level`) win
over environment variables.

---

## Tenable.sc quirks this server already handles

Collected from production SC builds and pyTenable's source; each one silently
breaks naive clients:

- **Auth header** is `X-SecurityCenter: <token>`, not `X-SecurityCenter-Token`.
- Newer builds (behind an F5 BIG-IP pool) also need the **last** `TNS_SESSIONID`
  from the login's `Set-Cookie` (it is set twice with different values) — replayed
  both as a cookie and as a header.
- SC reports most failures as **HTTP 200 with `error_code != 0`**; every response
  is inspected.
- `GET /rest/scanResult` returns `{"usable": [...], "manageable": [...]}`, not a
  list, and defaults to a **30-day window** (`startTime=0` for history).
- Analysis offsets belong **inside `query`** (`query.startOffset`), while
  `/analysis/download` also documents them at the root — both are sent there.
- There are **two incompatible filter dialects**: analysis
  (`query.filters[{filterName, operator, value}]`) and hosts
  (`filters: {and: [{property, operator, value}]}`). Crossing them fails
  silently. `tsc_analyze` and `tsc_hosts_criticality` each build the right one.
- File imports are two-step: `POST /rest/file/upload` returns a **filename
  token**, which is what the import call needs (never a local path).
- `POST /rest/scanResult/import` is **not idempotent** — this client never retries
  a non-idempotent POST on 5xx/timeout (only on 429, where nothing ran).
- `/tes/*` endpoints are Tenable Enclave Security and `/mgmt/*` are Tenable
  Director; both are catalogued and tagged by `product` so you can filter them.
- The `ticket` family is undocumented in current SC docs but still implemented by
  pyTenable; it is catalogued and marked as such.
- `error_code 146` lists the valid filters for a data type/tool —
  `tsc_analysis_filters` turns that error into a discovery tool.
- Never delete scan definitions in an audit-trail estate: deleting destroys scan
  history. `tsc_delete` warns about this and requires `confirm=True`.

---

## Architecture

```
tenable_sc_mcp/
  catalog.py     398 operations, generated from Tenable's API reference
  client.py      auth (API key + session), retries, envelope checking, downloads
  render.py      response normalisation, pagination, truncation, ISO timestamps
  dispatch.py    operation resolution, path building, filter dialects, examples
  guidance.py    unknown-tool / bad-argument answers used by server middleware
  errors.py      the error contract
  server.py      MCPServer, middleware, /health, transports
  tools/         the 35 tools, grouped by domain
data/api-surface.json   committed snapshot of the scraped docs surface
scripts/                regenerate the catalog from Tenable's docs
```

### Updating the API surface

```bash
python scripts/build_surface_data.py   # re-scrape docs → data/api-surface.json
python scripts/generate_catalog.py     # → tenable_sc_mcp/catalog.py
pytest -q tests/test_catalog.py        # integrity + drift checks
```

CI fails if `catalog.py` drifts from the committed surface.

---

## Testing

```bash
pip install -e ".[test]"
pytest -q            # unit + integration against a fake SC served over real TLS
pytest -q -m slow    # end-to-end: real MCP stdio protocol, real subprocess server
```

The fake SecurityCenter (`tests/fake_sc.py`) serves real TLS with a generated
certificate, so the client performs real logins, real cookie handling, real TLS
verification and real envelope parsing. Nothing is mocked in the code under test.
The end-to-end suite asserts — through the MCP protocol, not in-process — that an
unknown tool returns the tool list and that bad arguments return schema + example.

---

## Security notes

> **The server inherits the permissions of the Tenable.sc account you configure.**
> Use a dedicated least-privilege service account, prefer API keys, and set
> `SC_READ_ONLY=true` for read-only deployments.

- Remote transports have no built-in authentication: put them behind a VPN, an
  authenticating reverse proxy, or an SSH tunnel, and set `MCP_ALLOWED_HOSTS`.
- Credentials are read from the environment only; nothing is written to disk or
  included in tool output (`tsc_server_info` reports the auth *mode*, never a secret).
- Query output can contain sensitive host and vulnerability data. Treat MCP client
  logs accordingly.

---

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
