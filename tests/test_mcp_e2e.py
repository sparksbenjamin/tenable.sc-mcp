"""End-to-end tests over the real MCP protocol (stdio, subprocess server).

These are the tests that prove the two behaviours the server exists for:

  * a wrong tool name comes back with the list of real tools
  * a wrongly-shaped call comes back with the schema and a working example

Everything runs against FakeSecurityCenter over TLS, so the client really
authenticates, really parses SC envelopes and really downloads bytes.
"""

from __future__ import annotations

import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

REPO = Path(__file__).resolve().parent.parent


def _env(sc, **overrides):
    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        "SC_HOST": sc.base_url,
        "SC_CA_BUNDLE": str(sc.ca_bundle),
        "SC_ACCESS_KEY": "accesskey-test",
        "SC_SECRET_KEY": "secretkey-test",
        "MCP_TRANSPORT": "stdio",
        "LOG_LEVEL": "WARNING",
        "PYTHONPATH": str(REPO),
    }
    env.update(overrides)
    return env


@asynccontextmanager
async def _client(sc, **overrides):
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "tenable_sc_mcp", "--transport", "stdio"],
        env=_env(sc, **overrides),
        cwd=str(REPO),
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            yield session


def _payload(result) -> dict:
    text = result.content[0].text
    return json.loads(text)


@pytest.mark.slow
async def test_lists_tools_with_descriptions(sc):
    async with _client(sc) as session:
        tools = (await session.list_tools()).tools
    names = {tool.name for tool in tools}
    assert len(tools) >= 30
    assert {
        "tsc_catalog",
        "tsc_help",
        "tsc_call",
        "tsc_list",
        "tsc_analyze",
        "tsc_scan_launch",
        "tsc_result_download",
    } <= names
    core = next(tool for tool in tools if tool.name == "tsc_analyze")
    assert core.description and "analysis" in core.description.lower()
    assert core.input_schema["properties"]["data_type"]["default"] == "vuln"


@pytest.mark.slow
async def test_list_and_get_return_normalised_records(sc):
    async with _client(sc) as session:
        listed = await session.call_tool("tsc_list", {"resource": "scan", "fields": "id,name"})
        payload = _payload(listed)
        assert payload["ok"] is True
        assert payload["data"]["count"] == 2
        assert payload["data"]["items"][0]["name"] == "Weekly External"
        assert payload["meta"]["path"] == "/rest/scan"

        got = await session.call_tool("tsc_get", {"resource": "asset_list", "object_id": 4})
        asset = _payload(got)["data"]
        # epoch strings become ISO timestamps
        assert asset["createdTime"] == "2023-11-14T22:13:20Z"


@pytest.mark.slow
async def test_unknown_tool_returns_the_tool_list(sc):
    async with _client(sc) as session:
        result = await session.call_tool("tsc_scan_lauch", {"scan_id": 1})
    assert result.is_error is True
    payload = _payload(result)
    assert payload["error"]["code"] == "unknown_tool"
    assert "tsc_scan_launch" in payload["error"]["did_you_mean"]
    listed = {entry["name"] for entry in payload["error"]["tools"]}
    assert "tsc_scan_launch" in listed
    assert payload["error"]["tool_count"] == len(payload["error"]["tools"])


@pytest.mark.slow
async def test_bad_arguments_return_schema_and_example(sc):
    async with _client(sc) as session:
        # tsc_list takes `resource`, not `resource_name`
        result = await session.call_tool("tsc_list", {"resource_name": "scan"})
    assert result.is_error is True
    payload = _payload(result)
    error = payload["error"]
    assert error["code"] == "invalid_argument"
    assert "resource" in error["missing_required"]
    assert "resource_name" in error["unexpected"]
    assert payload["example"]["tool"] == "tsc_list"
    assert payload["example"]["arguments"]["resource"] == "scan"
    assert payload["input_schema"]["required"] == ["resource"]


@pytest.mark.slow
async def test_wrong_argument_type_is_explained(sc):
    async with _client(sc) as session:
        result = await session.call_tool("tsc_list", {"resource": "scan", "limit": "many"})
    payload = _payload(result)
    assert result.is_error is True
    assert payload["error"]["code"] == "invalid_argument"
    mismatch = payload["error"]["type_mismatch"]
    assert any(item["parameter"] == "limit" for item in mismatch)


@pytest.mark.slow
async def test_unknown_operation_suggests_real_ones(sc):
    async with _client(sc) as session:
        result = await session.call_tool("tsc_call", {"operation": "scan.lauch"})
    payload = _payload(result)
    assert result.is_error is True
    assert payload["error"]["code"] == "unknown_operation"
    assert payload["error"]["did_you_mean"][0] == "scan.launch"


@pytest.mark.slow
async def test_sc_api_error_is_surfaced_with_hint(sc):
    async with _client(sc) as session:
        result = await session.call_tool("tsc_request", {"method": "GET", "path": "error/146"})
    payload = _payload(result)
    assert result.is_error is True
    assert payload["error"]["code"] == "api_error"
    assert payload["error"]["sc_error_code"] == 146
    assert "146" in (payload["error"].get("hint") or "")


@pytest.mark.slow
async def test_analysis_filter_probe_and_filters(sc):
    async with _client(sc) as session:
        probe = await session.call_tool(
            "tsc_analysis_filters", {"data_type": "vuln", "tool": "sumip"}
        )
        payload = _payload(probe)
        assert payload["ok"] is True
        assert "severity" in payload["data"]["valid_filters"]

        analysed = await session.call_tool("tsc_analyze", {"filters": "severity=4", "limit": 10})
        data = _payload(analysed)["data"]
        assert data["count"] == 2
        assert {row["severity"] for row in data["items"]} == {"4"}


@pytest.mark.slow
async def test_delete_requires_confirmation(sc):
    async with _client(sc) as session:
        result = await session.call_tool("tsc_delete", {"resource": "query", "object_id": 3})
    payload = _payload(result)
    assert payload["error"]["code"] == "confirmation_required"
    assert payload["error"]["example"]["arguments"]["confirm"] is True
    assert payload["error"]["would_send"]["endpoint"] == "/rest/query/3"


@pytest.mark.slow
async def test_download_returns_bytes_and_hash(sc):
    async with _client(sc) as session:
        result = await session.call_tool(
            "tsc_result_download", {"result_id": 88, "export_format": "v2"}
        )
    payload = _payload(result)
    assert payload["ok"] is True
    assert payload["encoding"] == "base64"
    assert payload["size_bytes"] > 0
    assert len(payload["sha256"]) == 64


@pytest.mark.slow
async def test_session_auth_mode_works(sc):
    env = _env(sc)
    env.pop("SC_ACCESS_KEY")
    env.pop("SC_SECRET_KEY")
    env["SC_USERNAME"] = "sc_user"
    env["SC_PASSWORD"] = "sc_pass"
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "tenable_sc_mcp", "--transport", "stdio"],
        env=env,
        cwd=str(REPO),
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool("tsc_current_user", {})
    payload = _payload(result)
    assert payload["ok"] is True
    assert payload["data"]["username"] == "svc_mcp"
    # the session token really was replayed as a header
    assert any(r.headers.get("x-securitycenter") for r in sc.requests)


@pytest.mark.slow
async def test_read_only_mode_blocks_writes(sc):
    async with _client(sc, SC_READ_ONLY="1") as session:
        result = await session.call_tool("tsc_scan_launch", {"scan_id": 1})
    payload = _payload(result)
    assert result.is_error is True
    assert payload["error"]["code"] == "read_only"
