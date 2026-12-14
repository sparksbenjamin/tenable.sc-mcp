# Changelog

All notable changes to this project. Dates are ISO-8601.

## 2.0.0

The server is rewritten around three ideas: complete API coverage, results a
model can read, and failures a model can act on.

### Coverage
- Catalog of **398 Tenable.sc REST operations** (394 scraped from Tenable's API
  reference plus the undocumented-but-live `ticket` family), generated and
  committed as `tenable_sc_mcp/catalog.py`, with a drift check in CI.
- `tsc_call(operation=...)` executes **any** catalogued operation, so coverage
  is complete without advertising 398 tools.
- 35 focused tools across discovery, CRUD, analysis, scans, results, reports,
  platform administration, assets and identity.
- 49 resource families addressable by name through the CRUD tools, including
  aliases (`assets`, `scan_results`, ...).
- Request-body schemas parsed from the docs' pseudo-schema and surfaced by
  `tsc_help`; examples are generated from those schemas.
- Director (`/mgmt/*`) and Enclave (`/tes/*`) endpoints are catalogued and tagged
  by `product`.

### Model-facing results
- One response contract: `ok` / `operation` / `data` / `meta`.
- SC envelopes unwrapped; `usable`+`manageable` merged and de-duplicated;
  analysis `results`/`totalRecords` handled.
- Epoch strings converted to ISO-8601 UTC; empty values dropped.
- Pagination with `next_offset`, item-boundary truncation (never a mid-JSON cut),
  and a key ledger for oversized single objects.
- Downloads return base64 + `size_bytes` + `sha256`; textual exports inline.

### Actionable failures
- Server middleware reshapes SDK-level failures: an unknown tool returns every
  tool with its purpose and `did_you_mean`; invalid arguments return the input
  schema, the missing/unexpected/mistyped parameters and a working example.
- Error codes: `unknown_tool`, `unknown_operation`, `unknown_resource`,
  `invalid_argument`, `confirmation_required`, `read_only`, `api_error`,
  `http_error`, `transport_error`, `config_error`.
- SC error codes carry hints (10 unsupported, 12 invalid token, 74 login denied,
  146 invalid filter), and `tsc_analysis_filters` turns error 146 into a
  discovery tool.

### Correctness and safety
- API-key auth (`X-APIKey`, SC 5.13+) and username/password sessions.
- Session auth sends `X-SecurityCenter` (not `X-SecurityCenter-Token`) plus the
  last `TNS_SESSIONID` both as a cookie and a header.
- Every response is checked for `error_code != 0`, because SC reports most
  failures with HTTP 200.
- Non-idempotent POSTs are never retried on 5xx/timeout (429 only).
- `SC_READ_ONLY`, `confirm=True` on destructive calls, `dry_run` on writes.
- Fixed a deadlock in the session-auth login path.

### Packaging and tests
- Installable package (`pip`/`uvx`), console script, `python -m tenable_sc_mcp`,
  and a `main.py` shim for older entry points.
- Docker image with non-root user, healthcheck and `/health` endpoint;
  hardened compose file.
- 106 tests, including end-to-end tests that drive the server over the real MCP
  stdio protocol against a fake SecurityCenter served over real TLS.
- CI: ruff, pytest on Python 3.11/3.12/3.13, catalog drift check, Docker build
  and `/health` smoke test.

### Breaking changes from 1.x
- Requires `mcp>=2.0`.
- Tool surface renamed and reorganised (`tsc_download` → `tsc_result_download` /
  `tsc_report_download` / `tsc_export`; `tsc_upload_file` → `tsc_file_upload`).
- Tool results are JSON contracts instead of raw SC payloads.
