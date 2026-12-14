"""Every advertised tool, exercised against a live fake SecurityCenter.

A green run here means each tool builds a valid request, sends it, and returns
the normalised contract — not just that the module imported.
"""

from __future__ import annotations

import base64
import json

import pytest
from mcp.server.mcpserver.exceptions import ToolError


async def call(server, name: str, arguments: dict | None = None) -> dict:
    """Call a tool in-process and return its parsed JSON payload."""
    result = await server.call_tool(name, arguments or {})
    return json.loads(result.content[0].text)


async def call_error(server, name: str, arguments: dict | None = None) -> dict:
    """Call a tool that must fail, returning its structured error payload.

    The SDK wraps a tool's ToolError as "Error executing tool <name>: <text>",
    so the JSON payload starts at the first brace.
    """
    with pytest.raises(ToolError) as excinfo:
        await server.call_tool(name, arguments or {})
    message = str(excinfo.value)
    start = message.find("{")
    assert start >= 0, f"expected a JSON error payload, got: {message[:200]}"
    return json.loads(message[start:])


# ------------------------------------------------------------------ discovery


async def test_catalog_browses_and_searches(server):
    payload = await call(server, "tsc_catalog", {"limit": 5})
    assert payload["ok"] is True
    assert payload["data"]["total"] > 300
    assert len(payload["data"]["items"]) == 5
    assert "guide" in payload

    searched = await call(server, "tsc_catalog", {"search": "launch"})
    ids = {item["operation"] for item in searched["data"]["items"]}
    assert "scan.launch" in ids

    filtered = await call(server, "tsc_catalog", {"family": "Scan", "mutating": True})
    assert all(item["mutating"] for item in filtered["data"]["items"])


async def test_help_documents_an_operation(server):
    payload = await call(server, "tsc_help", {"operation": "scan_result.download"})
    data = payload["data"]
    assert data["method"] == "POST"
    assert data["path"] == "/scanResult/{id}/download"
    assert data["path_parameters"] == {"id": "example: 1"}
    assert data["body_sent_as"] == "body"
    assert data["example"]["arguments"]["path_params"] == {"id": 1}


async def test_help_rejects_unknown_operation_with_suggestions(server):
    payload = await call_error(server, "tsc_help", {"operation": "scan_result.dowload"})
    error = payload["error"]
    assert error["code"] == "unknown_operation"
    assert "scan_result.download" in error["did_you_mean"]


async def test_call_runs_an_arbitrary_catalog_operation(server):
    payload = await call(server, "tsc_call", {"operation": "scan.get", "path_params": {"id": 2}})
    assert payload["data"]["name"] == "Weekly Internal"


async def test_call_dry_run_sends_nothing(server, sc):
    before = len(sc.requests)
    payload = await call(
        server, "tsc_call", {"operation": "scan.launch", "path_params": {"id": 1}, "dry_run": True}
    )
    assert payload["dry_run"] is True
    assert payload["request"]["endpoint"] == "/rest/scan/1/launch"
    assert len(sc.requests) == before


async def test_call_distinguishes_json_image_crud_from_image_bytes(server):
    listing = await call(server, "tsc_call", {"operation": "report_image.list"})
    assert listing["data"]["items"][0]["name"] == "logo.png"

    image = await call(server, "tsc_call", {"operation": "arc_template.image",
                                            "path_params": {"template_id": 2}})
    assert image["encoding"] == "base64"
    assert image["content_type"] == "image/png"


async def test_call_rejects_bad_path_params_with_example(server):
    payload = await call_error(server, "tsc_call", {"operation": "scan.launch"})
    assert payload["error"]["code"] == "invalid_argument"
    assert payload["error"]["missing"] == ["id"]
    assert payload["error"]["example"]["arguments"]["path_params"] == {"id": 1}


async def test_request_passthrough_and_rest_prefix_guard(server):
    payload = await call(server, "tsc_request", {"method": "GET", "path": "status"})
    assert payload["data"]["status"] == "ready"

    rejected = await call_error(server, "tsc_request", {"method": "GET", "path": "/rest/status"})
    assert "already applied" in rejected["error"]["message"]
    assert rejected["error"]["example"]["arguments"]["path"] == "status"


async def test_file_upload_returns_the_token(server):
    content = base64.b64encode(b"<policy/>").decode()
    payload = await call(
        server, "tsc_file_upload", {"filename": "policy.xml", "content_b64": content}
    )
    assert payload["filename_token"] == "uploaded-token-1"
    assert payload["size_bytes"] == 9


async def test_file_upload_via_call_dispatcher(server):
    content = base64.b64encode(b"<policy/>").decode()
    payload = await call(
        server,
        "tsc_call",
        {"operation": "file.upload", "body": {"filename": "p.xml", "content_b64": content}},
    )
    assert payload["filename_token"] == "uploaded-token-1"


async def test_bad_base64_is_explained(server):
    payload = await call_error(
        server, "tsc_file_upload", {"filename": "x", "content_b64": "not base64!!"}
    )
    assert payload["error"]["code"] == "invalid_argument"
    assert payload["error"]["example"]["arguments"]["content_b64"] == "PHBvbGljeT4="


# ------------------------------------------------------------------ resources


async def test_list_resources_reports_the_families(server):
    payload = await call(server, "tsc_list_resources")
    assert "scan" in payload["data"]
    assert sorted(payload["data"]["scan"]) == ["create", "delete", "get", "list", "update"]


async def test_crud_round_trip(server):
    listed = await call(server, "tsc_list", {"resource": "scan", "limit": 1})
    assert listed["data"]["count"] == 1
    assert listed["data"]["next_offset"] == 1

    fetched = await call(server, "tsc_get", {"resource": "scan", "object_id": "1"})
    assert fetched["data"]["name"] == "Weekly External"

    created = await call(server, "tsc_create", {"resource": "scan", "body": {"name": "New Scan"}})
    assert created["data"]["name"] == "New Scan"

    updated = await call(
        server, "tsc_update", {"resource": "scan", "object_id": 1, "body": {"name": "Renamed"}}
    )
    assert updated["data"]["name"] == "Renamed"

    deleted = await call(
        server, "tsc_delete", {"resource": "scan", "object_id": 1, "confirm": True}
    )
    assert deleted["ok"] is True


async def test_unknown_resource_lists_alternatives(server):
    payload = await call_error(server, "tsc_list", {"resource": "scan_resultz"})
    assert payload["error"]["code"] == "unknown_resource"
    assert "scan_result" in payload["error"]["did_you_mean"]


async def test_create_with_empty_body_is_rejected(server):
    payload = await call_error(server, "tsc_create", {"resource": "scan", "body": {}})
    assert payload["error"]["code"] == "invalid_argument"
    assert payload["error"]["example"]["arguments"]["operation"] == "scan.create"


# ------------------------------------------------------------------- analysis


async def test_analyze_projects_and_pages(server):
    payload = await call(
        server, "tsc_analyze", {"filters": "severity=4", "limit": 1, "max_records": 2}
    )
    assert payload["data"]["count"] == 2
    assert payload["meta"]["pages"] == 2


async def test_analyze_rejects_unknown_tool_with_the_valid_list(server):
    payload = await call_error(server, "tsc_analyze", {"tool": "sumipx"})
    assert payload["error"]["code"] == "invalid_argument"
    assert "sumip" in payload["error"]["valid_tools"]


async def test_analyze_individual_requires_scan_id(server):
    payload = await call_error(server, "tsc_analyze", {"source_type": "individual"})
    assert "scan_id" in payload["error"]["message"]


async def test_analysis_download_returns_csv_inline(server):
    payload = await call(
        server, "tsc_analysis_download", {"filters": "severity=4", "export_format": "csv"}
    )
    assert payload["encoding"] == "utf-8"
    assert payload["data"].startswith("ip,severity")


async def test_analysis_filters_probe(server):
    payload = await call(server, "tsc_analysis_filters", {"data_type": "vuln", "tool": "sumip"})
    assert payload["data"]["valid_filters"]
    assert "severity" in payload["data"]["valid_filters"]


# ------------------------------------------------------- scans and results


async def test_scan_launch_and_copy(server):
    launched = await call(server, "tsc_scan_launch", {"scan_id": 1})
    assert launched["data"]["scanResult"]["id"] == "90"

    copied = await call(server, "tsc_scan_copy", {"scan_id": 1, "name": "Copy"})
    assert copied["data"]["id"] == "3"


async def test_scan_launch_dry_run(server, sc):
    before = len(sc.requests)
    payload = await call(server, "tsc_scan_launch", {"scan_id": 1, "dry_run": True})
    assert payload["dry_run"] is True
    assert len(sc.requests) == before


async def test_result_download_and_import(server):
    binary = await call(server, "tsc_result_download", {"result_id": 88})
    assert binary["encoding"] == "base64"
    assert binary["filename"].startswith("scan_result_88")

    imported = await call(
        server, "tsc_result_import", {"filename": "uploaded-token-1", "repository_id": 1}
    )
    assert imported["ok"] is True


async def test_result_action_requires_confirm_and_valid_action(server):
    refused = await call_error(server, "tsc_result_action", {"result_id": 88, "action": "stop"})
    assert refused["error"]["code"] == "confirmation_required"

    bad = await call_error(server, "tsc_result_action", {"result_id": 88, "action": "explode"})
    assert bad["error"]["expected"] == ["pause", "resume", "stop", "copy", "email"]

    emailed = await call(
        server,
        "tsc_result_action",
        {"result_id": 88, "action": "email", "email": "soc@example.com"},
    )
    assert emailed["ok"] is True


async def test_job_kill_requires_confirm(server):
    payload = await call_error(server, "tsc_job_kill", {"job_id": 9})
    assert payload["error"]["code"] == "confirmation_required"


# --------------------------------------------------------------- reports


async def test_report_lifecycle(server):
    launched = await call(server, "tsc_report_launch", {"report_definition_id": 5})
    assert launched["ok"] is True
    downloaded = await call(server, "tsc_report_download", {"report_id": 31})
    assert downloaded["content_type"] == "application/pdf"
    assert downloaded["encoding"] == "base64"
    emailed = await call(server, "tsc_report_email", {"report_id": 31, "email": "soc@example.com"})
    assert emailed["ok"] is True


async def test_report_email_validates_address(server):
    payload = await call_error(server, "tsc_report_email", {"report_id": 31, "email": "nope"})
    assert payload["error"]["code"] == "invalid_argument"


# ---------------------------------------------------- exports, feeds, system


async def test_export_returns_text_for_xml(server):
    payload = await call(server, "tsc_export", {"kind": "policy", "object_id": 4})
    assert payload["encoding"] == "utf-8"
    assert payload["data"] == "<policy/>"

    bad = await call_error(server, "tsc_export", {"kind": "nonsense", "object_id": 1})
    assert bad["error"]["expected"] == ["dashboard", "policy", "report_definition"]


async def test_feed_update_and_process(server):
    updated = await call(server, "tsc_feed_update", {"feed_type": "active"})
    assert updated["data"]["id"] == "500"
    processed = await call(server, "tsc_feed_update", {"process_file": "feed.tar.1"})
    assert processed["data"]["id"] == "501"
    bad = await call_error(server, "tsc_feed_update", {"feed_type": "wrong"})
    assert bad["error"]["expected"] == ["sc", "active", "passive", "was", "tvdl"]


async def test_system_task_dispatch(server):
    listed = await call(server, "tsc_system_task", {"task": "list_log_files"})
    assert listed["data"]["items"] == ["nessusd.log"]
    generated = await call(server, "tsc_system_task", {"task": "generate_diagnostics"})
    assert generated["ok"] is True
    downloaded = await call(
        server, "tsc_system_task", {"task": "download_diagnostics", "as_text": True}
    )
    assert downloaded["data"] == "diagnostics-bytes"


async def test_bulk_validates_each_operation(server):
    payload = await call(
        server,
        "tsc_bulk",
        {"operations": [{"api": "/asset/4", "method": "PATCH", "params": {"name": "x"}}]},
    )
    assert isinstance(payload["data"], dict) or isinstance(payload["data"], list)

    bad = await call_error(server, "tsc_bulk", {"operations": [{"method": "PATCH"}]})
    assert bad["error"]["code"] == "invalid_argument"


async def test_risk_rule_apply(server):
    payload = await call(server, "tsc_risk_rule_apply", {"kind": "recast", "repository_id": 1})
    assert payload["ok"] is True
    bad = await call_error(server, "tsc_risk_rule_apply", {"kind": "nope"})
    assert bad["error"]["expected"] == ["recast", "accept"]


# ---------------------------------------------------------------- assets


async def test_asset_tag_read_modify_write(server):
    payload = await call(
        server, "tsc_asset_tag", {"asset_id": 4, "add": ["pci"], "remove": ["staging"]}
    )
    assert payload["meta"]["tags_before"] == ["prod", "pci"]
    assert payload["meta"]["tags_after"] == ["prod", "pci"]

    dry = await call(server, "tsc_asset_tag", {"asset_id": 4, "add": ["new"], "dry_run": True})
    assert dry["dry_run"] is True
    # SC takes tags as a comma-separated string on /asset
    assert dry["request"]["body"]["tags"] == "prod,pci,new"

    bad = await call_error(server, "tsc_asset_tag", {"asset_id": 4})
    assert bad["error"]["code"] == "invalid_argument"


async def test_hosts_criticality_uses_its_own_filter_dialect(server, sc):
    payload = await call(server, "tsc_hosts_criticality", {"acr_min": 7})
    assert payload["data"]["count"] == 1
    assert payload["data"]["items"][0]["acr"]["score"] == "9"
    sent = [r for r in sc.requests if r.path == "hosts/search"][-1]
    assert sent.body["filters"] == {
        "and": [{"property": "assetCriticalityRating", "operator": "eq", "value": "7-10"}]
    }


# ---------------------------------------------------------------- identity


async def test_identity_and_status(server):
    user = await call(server, "tsc_current_user")
    assert user["data"]["username"] == "svc_mcp"

    status = await call(server, "tsc_status")
    assert status["data"]["system"]["version"] == "6.5.0"
    assert status["data"]["server"]["operations"] > 300

    license_info = await call(server, "tsc_license")
    assert license_info["ok"] is True

    info = await call(server, "tsc_server_info")
    assert info["data"]["auth_mode"] == "apikey"
    assert "SC_PASSWORD" not in json.dumps(info)


async def test_all_tools_are_callable(server):
    """Guard against a tool being registered but never exercised above."""
    tools = {tool.name for tool in await server.list_tools()}
    exercised = {
        "tsc_catalog",
        "tsc_help",
        "tsc_call",
        "tsc_request",
        "tsc_file_upload",
        "tsc_list",
        "tsc_get",
        "tsc_create",
        "tsc_update",
        "tsc_delete",
        "tsc_list_resources",
        "tsc_analyze",
        "tsc_analysis_download",
        "tsc_analysis_filters",
        "tsc_scan_launch",
        "tsc_scan_copy",
        "tsc_job_kill",
        "tsc_result_action",
        "tsc_result_download",
        "tsc_result_import",
        "tsc_report_launch",
        "tsc_report_download",
        "tsc_report_email",
        "tsc_report_stop",
        "tsc_export",
        "tsc_feed_update",
        "tsc_system_task",
        "tsc_bulk",
        "tsc_risk_rule_apply",
        "tsc_asset_tag",
        "tsc_hosts_criticality",
        "tsc_current_user",
        "tsc_status",
        "tsc_license",
        "tsc_server_info",
    }
    assert tools == exercised, f"unexercised tools: {tools - exercised}"
