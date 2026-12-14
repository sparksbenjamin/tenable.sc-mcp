"""Turn tool-call failures into answers the model can act on.

The MCP SDK rejects an unknown tool name and a schema-invalid argument list
before any tool code runs, and its message is a pydantic dump ("2 validation
errors for ToolArguments"). That is a dead end for a model. This module
replaces those two failures with:

  * unknown tool      -> every available tool, grouped, plus close matches
  * bad arguments     -> missing/unexpected/typed-wrong parameters spelled out,
                         the tool's input schema, and a copy-pasteable example

It is wired in as server middleware, so it also catches failures raised inside
tool bodies that were not already formatted by sc_tool().
"""

from __future__ import annotations

import difflib
import json
import logging
import re
from collections.abc import Iterable
from typing import Any

from mcp_types import CallToolResult, TextContent

logger = logging.getLogger(__name__)


def dumps(payload: Any) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def tool_listing(tools: Iterable[Any]) -> list[dict[str, str]]:
    """Compact [{name, purpose}] for the advertised tools."""
    out = []
    for tool in tools:
        description = (tool.description or "").strip().split("\n", 1)[0]
        out.append({"name": tool.name, "purpose": description[:150]})
    return out


def schema_example(schema: dict[str, Any]) -> dict[str, Any]:
    """Build a minimal valid argument object from a JSON schema."""
    example: dict[str, Any] = {}
    properties = (schema or {}).get("properties") or {}
    required = set((schema or {}).get("required") or [])
    for name, spec in properties.items():
        # required fields, plus optional fields that carry a default (they show
        # the model what the server will assume when omitted)
        if name in required or spec.get("default") is not None:
            example[name] = _value_for(spec, name)
    # Always present the keys the tools document most often, even if optional
    for name in ("resource", "operation", "method", "path"):
        if name in properties and name not in example:
            example[name] = _value_for(properties[name], name)
    return example


def _value_for(spec: dict[str, Any], name: str) -> Any:
    if "default" in spec and spec["default"] is not None:
        return spec["default"]
    if spec.get("enum"):
        return spec["enum"][0]
    if spec.get("anyOf") or spec.get("oneOf"):
        for option in spec.get("anyOf", spec.get("oneOf", [])):
            if option.get("type") not in (None, "null"):
                return _value_for(option, name)
        return None
    kind = spec.get("type")
    if kind == "integer":
        return 1
    if kind == "number":
        return 1
    if kind == "boolean":
        return False
    if kind == "array":
        return []
    if kind == "object":
        return {}
    hints = {
        "resource": "scan",
        "operation": "scan.list",
        "method": "GET",
        "path": "status",
        "kind": "policy",
        "action": "stop",
        "task": "list_log_files",
        "feed_type": "sc",
        "data_type": "vuln",
        "tool": "vulndetails",
        "filters": "severity=4",
        "email": "soc@example.com",
        "search": "scan",
    }
    return hints.get(name, "<string>")


def diagnose(schema: dict[str, Any], arguments: dict[str, Any]) -> dict[str, Any]:
    """Explain what is wrong with an argument object."""
    properties = (schema or {}).get("properties") or {}
    required = list((schema or {}).get("required") or [])
    provided = set(arguments or {})
    missing = [name for name in required if name not in provided]
    unknown = sorted(provided - set(properties))
    wrong_type = []
    for name, value in (arguments or {}).items():
        spec = properties.get(name)
        if not spec:
            continue
        expected = _expected_type(spec)
        if expected and not _type_ok(value, expected):
            wrong_type.append(
                {"parameter": name, "expected": expected, "received": type(value).__name__}
            )
    return {"missing_required": missing, "unexpected": unknown, "type_mismatch": wrong_type}


def _expected_type(spec: dict[str, Any]) -> str | None:
    if spec.get("anyOf"):
        return " or ".join(filter(None, (_expected_type(o) for o in spec["anyOf"])))
    return spec.get("type")


def _type_ok(value: Any, expected: str) -> bool:
    mapping = {
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "array": list,
        "object": dict,
        "null": type(None),
    }
    for kind in [token.strip() for token in expected.split(" or ")]:
        pytype = mapping.get(kind)
        if pytype is None:
            return True
        if isinstance(value, pytype) and not (
            kind in ("integer", "number") and isinstance(value, bool)
        ):
            return True
    return False


def unknown_tool_result(
    name: str, tools: Iterable[Any], available_names: list[str]
) -> CallToolResult:
    """Answer an unknown tool call with the catalogue of real tools."""
    listing = tool_listing(tools)
    close = difflib.get_close_matches(name or "", available_names, n=5, cutoff=0.45)
    payload = {
        "ok": False,
        "error": {
            "code": "unknown_tool",
            "message": f"There is no tool named {name!r} on this server.",
            "did_you_mean": close,
            "tool_count": len(listing),
            "tools": listing,
        },
        "hint": (
            "Pick one of `tools`. If you wanted a Tenable.sc REST endpoint that has "
            "no dedicated tool, call tsc_catalog(search=...) then "
            "tsc_call(operation=...)."
        ),
    }
    return CallToolResult(content=[TextContent(type="text", text=dumps(payload))], is_error=True)


def bad_arguments_result(
    name: str,
    arguments: dict[str, Any],
    schema: dict[str, Any],
    error_text: str,
) -> CallToolResult:
    """Answer a schema-invalid call with the schema and a working example."""
    detail = diagnose(schema, arguments)
    payload = {
        "ok": False,
        "error": {
            "code": "invalid_argument",
            "message": f"The arguments for tool {name!r} are not valid.",
            **{k: v for k, v in detail.items() if v},
            "sdk_error": error_text.strip().splitlines()[0][:300] if error_text else None,
        },
        "tool": name,
        "input_schema": schema,
        "example": {"tool": name, "arguments": schema_example(schema)},
        "hint": (
            "Copy `example.arguments`, then set the values you need. "
            "Use tsc_help(operation=...) for Tenable.sc operations."
        ),
    }
    return CallToolResult(content=[TextContent(type="text", text=dumps(payload))], is_error=True)


_SDK_PREFIX = re.compile(r"^Error executing tool [\w.-]+:\s*")


def passthrough_error_result(error_text: str) -> CallToolResult | None:
    """Leave already-formatted JSON errors alone.

    The SDK prefixes tool failures with "Error executing tool <name>: "; the
    sc_tool() wrapper's payload is already the right answer, so the prefix is
    stripped and the JSON returned unchanged.
    """
    text = (error_text or "").strip()
    start = text.find("{")
    if start < 0:
        return None
    prefix = text[:start]
    if prefix and not _SDK_PREFIX.match(prefix):
        return None
    candidate = text[start:]
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        return None
    if isinstance(parsed, dict) and "ok" in parsed:
        return CallToolResult(
            content=[
                TextContent(type="text", text=json.dumps(parsed, indent=2, ensure_ascii=False))
            ],
            is_error=True,
        )
    return None
