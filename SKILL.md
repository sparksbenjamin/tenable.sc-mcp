---
name: tenable-sc-mcp
description: Use the Tenable.sc MCP server for vulnerability, asset, scan, analysis and report work through its discovery-first tool surface.
tags:
- mcp
- tenable
- security
related_skills:
- native-mcp
title: SKILL
last_updated: '2026-12-14'
---

# Tenable.sc MCP

Use this skill when the user wants to query or operate Tenable.sc (SecurityCenter)
through the `tenable-sc` MCP server. The server exposes 35 tools that cover 398
REST operations; the design assumption is that the model discovers before it
guesses, and that a wrong call returns guidance rather than a dead end.

## The surface in one table

| Need | Tool |
| --- | --- |
| What can this server do? | `tsc_catalog(search=..., family=...)` |
| Exact contract for one endpoint | `tsc_help(operation="scan.launch")` |
| Anything not covered by a tool | `tsc_call(operation=..., path_params=..., query=..., body=...)` |
| Undocumented endpoint | `tsc_request(method, path)` |
| Objects (scans, assets, users, policies, repos...) | `tsc_list` / `tsc_get` / `tsc_create` / `tsc_update` / `tsc_delete` |
| Vulnerability & event queries | `tsc_analyze`, `tsc_analysis_download`, `tsc_analysis_filters` |
| Scans | `tsc_scan_launch`, `tsc_scan_copy`, `tsc_result_action`, `tsc_job_kill` |
| Results & files | `tsc_result_download`, `tsc_result_import`, `tsc_file_upload` |
| Reports & exports | `tsc_report_launch`, `tsc_report_download`, `tsc_report_email`, `tsc_report_stop`, `tsc_export` |
| Platform | `tsc_feed_update`, `tsc_system_task`, `tsc_bulk`, `tsc_risk_rule_apply` |
| Assets | `tsc_asset_tag`, `tsc_hosts_criticality` |
| Identity & health | `tsc_current_user`, `tsc_status`, `tsc_license`, `tsc_server_info` |

Resource names for the CRUD tools come from `tsc_list_resources()` (49 families:
`scan`, `scan_result`, `asset`, `policy`, `repository`, `zone`, `scanner`,
`credential`, `query`, `alert`, `dashboard`, `user`, `group`, `role`,
`organization`, `report`, `report_definition`, `audit_file`, `ticket`, ...).
Aliases such as `assets`, `scans` and `scan_results` are accepted.

## Reading tool results

Every result is one JSON object:

- `ok` — success flag.
- `operation` — catalog id, e.g. `scan.list`.
- `data.items` + `data.count` + `data.total` — lists. `data.next_offset` means
  the page was truncated; re-call with `offset=` (or the tool's own `offset`).
- `data` object — single object responses.
- `meta` — method, `/rest` path, HTTP status, elapsed ms.
- Downloads: `encoding: "base64" | "utf-8"`, plus `size_bytes` and `sha256`.

EPOCH timestamps already arrive as ISO-8601 UTC. Empty strings and nulls are
dropped, so a missing key usually means "no value", not "not collected".

## Reading tool errors

Errors are JSON with `error.code`:

- `unknown_tool` — the tool name does not exist. The payload contains `tools`
  (every real tool with a one-line purpose) and `did_you_mean`.
- `invalid_argument` — includes `missing_required`, `unexpected`,
  `type_mismatch`, the tool's `input_schema`, and an `example` call.
- `unknown_operation` — bad catalog id; use `did_you_mean` or `tsc_catalog`.
- `confirmation_required` — a destructive call without `confirm=True`; the
  payload shows exactly what `would_send`.
- `read_only` — the server is running with `SC_READ_ONLY=true`.
- `api_error` — Tenable.sc answered `error_code != 0`; `sc_error_code` and a
  `hint` explain it (146 = invalid filter, lists the valid ones).
- `http_error`, `transport_error`, `config_error` — transport/config problems.

**Rule: read the error payload and follow it.** It always contains either the
valid alternatives or an example that will work. Never retry a write blindly.

## Workflow

1. **Orient.** `tsc_status()` when connectivity or version matters;
   `tsc_current_user()` before writes so permission failures are explainable.
2. **Resolve ids, never guess them.** `tsc_list(resource="scan", fields="id,name")`
   first; names beat hardcoded ids across rebuilds.
3. **Query narrowly.** Use `fields`, tight filters, and a small `limit`. For
   historical scan results pass `params={"startTime": 0}` — SC otherwise only
   looks back 30 days.
4. **Analysis specifics.** `tsc_analyze(data_type=..., tool=...)` — `vulndetails`
   is per-finding, `sumip` aggregates by host, `sumseverity` by severity. Filters:
   `"severity=4; lastSeen~lt~604800"`. If a filter is rejected, call
   `tsc_analysis_filters(data_type=..., tool=...)` to get the authoritative list.
5. **Review before mutation.** Every write tool accepts `dry_run=True`; use it to
   show the exact request when the user has not explicitly asked for the change.
   Destructive tools (`tsc_delete`, `tsc_job_kill`, `tsc_result_action` stop,
   `tsc_report_stop`) require `confirm=True`.
6. **Verify after mutation.** Re-read the object (`tsc_get`) or check the scan
   result / report status; report what actually happened, including partial
   failures and `warnings`.

## Safety and data handling

- The server inherits its Tenable.sc service-account permissions. Tool
  availability is not user intent.
- Read-only phrasing ("look into", "help with") authorises investigation, not
  scan launches or configuration changes.
- Before a scan launch confirm the scan id/name and scope; never broaden scope or
  relaunch repeatedly to work around an error.
- Importing a scan result is **not idempotent** — if a call times out, check
  whether the result already landed before retrying.
- Vulnerability data, reports and .nessus exports are sensitive. Fetch only what
  was asked for and do not paste host identifiers or findings beyond need.
- Never reveal passwords, API keys or session tokens; never disable TLS
  verification as a troubleshooting shortcut (use `SC_CA_BUNDLE` instead).

## Troubleshooting

- **No tools listed:** the MCP client has not loaded the server. Check the client
  configuration and restart it; see the `native-mcp` skill for Hermes wiring.
- **`config_error` on start:** `SC_HOST` plus either `SC_ACCESS_KEY`/`SC_SECRET_KEY`
  or `SC_USERNAME`/`SC_PASSWORD` must be set. Messages name the variable.
- **`api_error` 74 (Login denied):** account locked, password rotated, or the
  org's LDAP backend is rejecting binds. Stop retrying — repeats lock the account.
- **`api_error` 10 (unsupported):** the endpoint does not exist on that build, or
  the path is doubled (`/rest/rest/...`). Verify with `tsc_help`.
- **Empty scanner/zone lists:** an account without scanner-admin rights gets
  `[]` rather than an error. Not evidence the estate is empty.
- **TLS errors:** check `SC_CA_BUNDLE` / `SC_VERIFY_SSL` and the port.

## Source

- [Tenable.sc MCP repository](https://github.com/sparksbenjamin/tenable.sc-mcp)
- Tenable REST reference: <https://docs.tenable.com/security-center/api/index.htm>
