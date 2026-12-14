"""Guidance layer: how a failed call is explained back to the model."""

from __future__ import annotations

import json

from tenable_sc_mcp.guidance import (
    bad_arguments_result,
    diagnose,
    passthrough_error_result,
    schema_example,
    unknown_tool_result,
)

SCHEMA = {
    "properties": {
        "resource": {"type": "string", "description": "family name"},
        "limit": {"type": "integer", "default": 50},
        "verbose": {"type": "boolean"},
    },
    "required": ["resource"],
}


def _json(result) -> dict:
    return json.loads(result.content[0].text)


def test_schema_example_uses_required_fields_and_defaults():
    example = schema_example(SCHEMA)
    assert example == {"resource": "scan", "limit": 50}


def test_diagnose_names_missing_unexpected_and_mistyped_arguments():
    detail = diagnose(SCHEMA, {"resourcez": "scan", "limit": "many"})
    assert detail["missing_required"] == ["resource"]
    assert detail["unexpected"] == ["resourcez"]
    assert detail["type_mismatch"][0]["parameter"] == "limit"
    assert detail["type_mismatch"][0]["received"] == "str"


def test_unknown_tool_lists_every_tool_with_a_purpose():
    class Tool:
        def __init__(self, name, description):
            self.name = name
            self.description = description

    tools = [Tool("tsc_list", "List objects of one family."), Tool("tsc_get", "Fetch one object.")]
    result = unknown_tool_result("tsc_lst", tools, ["tsc_list", "tsc_get"])
    payload = _json(result)
    assert result.is_error is True
    assert payload["error"]["code"] == "unknown_tool"
    assert payload["error"]["did_you_mean"][0] == "tsc_list"
    assert payload["error"]["tool_count"] == 2
    assert payload["error"]["tools"][1] == {"name": "tsc_get", "purpose": "Fetch one object."}


def test_bad_arguments_returns_schema_and_example():
    result = bad_arguments_result(
        "tsc_list", {"limit": "many"}, SCHEMA, "1 validation error for ToolArguments"
    )
    payload = _json(result)
    assert result.is_error is True
    assert payload["error"]["code"] == "invalid_argument"
    assert payload["example"] == {
        "tool": "tsc_list",
        "arguments": {"resource": "scan", "limit": 50},
    }
    assert payload["input_schema"]["required"] == ["resource"]
    assert "validation error" in payload["error"]["sdk_error"]


def test_formatted_errors_pass_through_unchanged():
    original = json.dumps(
        {"ok": False, "error": {"code": "api_error", "message": "boom"}}, indent=2
    )
    result = passthrough_error_result("Error executing tool tsc_list: " + original)
    assert result is not None
    assert _json(result)["error"]["code"] == "api_error"


def test_default_allowed_hosts_cover_loopback_on_any_port():
    from tenable_sc_mcp.server import _default_allowed_hosts

    allowed = _default_allowed_hosts("0.0.0.0", 8080)
    assert "127.0.0.1:*" in allowed
    assert "localhost:*" in allowed
    # an explicit bind host keeps its own wildcard
    assert _default_allowed_hosts("mcp.example.com", 8080) == [
        "mcp.example.com",
        "mcp.example.com:*",
    ]


def test_prose_errors_are_not_mistaken_for_payloads():
    assert passthrough_error_result("something broke {not json}") is None
    assert passthrough_error_result("") is None
