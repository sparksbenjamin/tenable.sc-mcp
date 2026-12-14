"""Operation resolution, argument validation, and invocation.

This module is the single place that turns a *name* into an HTTP call, so every
misuse produces the same kind of answer:

  * an unknown operation id      -> did-you-mean list + the families that exist
  * an unknown resource family   -> the resource names that do exist
  * a missing/blank path param   -> the exact call that would have worked

The example returned on failure is generated from the catalog, not from prose,
so it always matches the real signature the server accepts.
"""

from __future__ import annotations

import difflib
import re
import urllib.parse
from collections.abc import Iterable, Mapping
from typing import Any

from tenable_sc_mcp.catalog import OPERATIONS, OPERATIONS_BY_ID
from tenable_sc_mcp.errors import (
    InvalidArgumentError,
    UnknownOperationError,
    UnknownResourceError,
)

# Placeholder name -> value used in generated examples.
EXAMPLE_PATH_VALUES: dict[str, Any] = {
    "id": 1,
    "org_id": 1,
    "dashboard_id": 1,
    "component_id": 1,
    "attachment_id": 1,
    "sequence_id": 1,
    "template_id": 1,
    "agent_scanner_id": 1,
    "plugin_id": 19506,
    "ticket_id": 1,
    "type": "vuln",
}

# Resource families exposed by the generic CRUD tools, mapped from the catalog's
# collection paths so the list cannot drift from what SC actually serves.
RESOURCE_ALIASES: dict[str, str] = {
    "assets": "asset",
    "asset_lists": "asset",
    "asset_list": "asset",
    "scans": "scan",
    "scan_definitions": "scan",
    "scan_results": "scan_result",
    "results": "scan_result",
    "policies": "policy",
    "repos": "repository",
    "repositories": "repository",
    "zones": "zone",
    "scan_zones": "zone",
    "users": "user",
    "groups": "group",
    "roles": "role",
    "orgs": "organization",
    "organizations": "organization",
    "credentials": "credential",
    "queries": "query",
    "alerts": "alert",
    "dashboards": "dashboard",
    "tickets": "ticket",
    "freeze_windows": "freeze_window",
    "scanners": "scanner",
    "agentscans": "agent_scan",
    "agent_scans": "agent_scan",
    "was_scans": "was_scan",
    "audit_files": "audit_file",
    "report_definitions": "report_definition",
    "reports": "report",
    "pub_sites": "publishing_site",
    "publishing_sites": "publishing_site",
    "ldaps": "ldap",
    "attribute_sets": "attribute_set",
    "recast_risk_rules": "recast_risk_rule",
    "accept_risk_rules": "accept_risk_rule",
}


def _family_slug(op: dict) -> str:
    return op["id"].split(".")[0]


def resources() -> dict[str, dict[str, Any]]:
    """Map resource name -> {collection, member, verbs} derived from the catalog."""
    out: dict[str, dict[str, Any]] = {}
    for op in OPERATIONS:
        if op["product"] != "sc":
            continue
        oid = op["id"]
        if oid.rsplit(".", 1)[-1] not in ("list", "create", "get", "update", "delete"):
            continue
        slug = _family_slug(op)
        # only whole-family CRUD (not nested sub-resources like dashboard_component)
        entry = out.setdefault(slug, {"collection": None, "member": None, "verbs": set()})
        tail = oid.rsplit(".", 1)[-1]
        if tail in ("list", "create"):
            entry["collection"] = op["path"]
            entry["verbs"].add(tail)
        else:
            entry["member"] = op["path"]
            entry["verbs"].add(tail)
    # Nested sub-resources (e.g. /dashboard/{id}/component) need path parameters,
    # so they are not addressable by resource name; tsc_call covers them.
    return {
        name: spec
        for name, spec in out.items()
        if spec["collection"]
        and spec["member"]
        and "{" not in spec["collection"]  # not a nested sub-resource
        and spec["member"].count("{") == 1  # exactly one object id
    }


def resource_names() -> list[str]:
    return sorted(resources())


def resolve_resource(name: str) -> tuple[str, dict[str, Any]]:
    table = resources()
    key = (name or "").strip().lower().replace("-", "_").replace(" ", "_")
    key = RESOURCE_ALIASES.get(key, key)
    if key in table:
        return key, table[key]
    candidates = difflib.get_close_matches(key, list(table), n=3, cutoff=0.6)
    raise UnknownResourceError(
        f"Unknown resource {name!r}",
        did_you_mean=candidates,
        available=resource_names(),
        hint="tsc_list(resource=...) accepts any name in `available`.",
    )


def all_families() -> list[str]:
    return sorted({op["family"] for op in OPERATIONS})


def _op_payload(op: dict) -> dict[str, Any]:
    return {
        "operation": op["id"],
        "method": op["method"],
        "path": op["path"],
        "family": op["family"],
        "summary": op["summary"],
        "mutating": op["mutating"],
    }


PLACEHOLDER_VALUES = {
    "name": "Example",
    "description": "",
    "email": "user@example.com",
    "filename": "<token from tsc_file_upload>",
    "id": 1,
    "password": "<password>",
    "scanningVirtualHosts": "false",
}


def example_body(op: dict) -> dict[str, Any]:
    """Build a plausible request body from the docs' parsed schema.

    Defaults are used where the docs declare them; otherwise a type-driven
    placeholder is produced. Nested objects become empty objects (the model can
    fill them from `request_body`), which keeps the example honest and small.
    """
    body: dict[str, Any] = {}
    for field in op.get("body", [])[:10]:
        name = field["name"]
        if "." in name:
            continue
        default = field.get("default")
        if default is not None:
            body[name] = (
                int(default)
                if str(default).lstrip("-").isdigit() and field["type"] == "number"
                else default
            )
            continue
        ftype = field["type"]
        options = field.get("options") or []
        if options and ftype == "string":
            body[name] = options[0]
        elif ftype == "number":
            body[name] = PLACEHOLDER_VALUES.get(name, 1)
        elif ftype == "string":
            body[name] = PLACEHOLDER_VALUES.get(name, "<string>")
        elif ftype == "boolean":
            body[name] = "false"
        elif ftype == "array":
            body[name] = []
        elif ftype == "object":
            body[name] = {}
    return body


def example_call(op: dict) -> dict[str, Any]:
    """A ready-to-send tsc_call invocation for this operation."""
    args: dict[str, Any] = {"operation": op["id"]}
    if op["path_params"]:
        args["path_params"] = {name: EXAMPLE_PATH_VALUES.get(name, 1) for name in op["path_params"]}
    if op["method"] in ("POST", "PATCH", "PUT"):
        args["body"] = example_body(op)
    if op.get("body_location") == "query" and op.get("body"):
        args.pop("body", None)
        args["query"] = example_body(op)
    return {"tool": "tsc_call", "arguments": args}


def help_for(op: dict) -> dict[str, Any]:
    detail = _op_payload(op)
    detail["path_parameters"] = {
        name: f"example: {EXAMPLE_PATH_VALUES.get(name, 1)}" for name in op["path_params"]
    }
    if op["params"]:
        detail["request_parameters"] = op["params"]
    if op.get("body"):
        detail["request_body"] = [
            {k: v for k, v in field.items() if v not in (None, [], "")} for field in op["body"]
        ]
        detail["body_sent_as"] = op.get("body_location", "body")
    if op["fields"]:
        detail["response_fields"] = op["fields"][:60]
    detail["example"] = example_call(op)
    return detail


def search(query: str, limit: int = 40) -> list[dict]:
    """Substring search across id, path, family and summary."""
    needle = (query or "").strip().lower()
    if not needle:
        return OPERATIONS[:limit]
    compact = re.sub(r"[\s_.\-/]", "", needle)
    hits = []
    for op in OPERATIONS:
        haystack = f"{op['id']} {op['path']} {op['family']} {op['summary']}".lower()
        if needle in haystack or (compact and compact in re.sub(r"[\s_.\-/]", "", haystack)):
            hits.append(op)
    # prefer id matches
    hits.sort(key=lambda o: (needle not in o["id"].lower(), o["id"]))
    return hits[:limit]


def resolve_operation(name: str) -> dict:
    """Resolve an operation id, a path, or a 'VERB /path' string to a catalog op."""
    raw = (name or "").strip()
    if not raw:
        raise InvalidArgumentError(
            "operation is required",
            example={"tool": "tsc_call", "arguments": {"operation": "scan.list"}},
            hint="Call tsc_catalog() to browse every operation id.",
        )

    if raw in OPERATIONS_BY_ID:
        return OPERATIONS_BY_ID[raw]

    lowered = raw.lower()

    # tolerate a pasted REST URL:  POST /rest/scan/1/launch
    if "/rest/" in raw.lower():
        raw = re.sub(r"(?i)/rest/", "/", raw)
        lowered = raw.lower()

    # exact id, case-insensitive
    for oid, op in OPERATIONS_BY_ID.items():
        if oid.lower() == lowered:
            return op

    # "VERB /path" or "/path" (verb defaults to GET)
    match = re.match(r"^(?:(get|post|patch|delete|put)\s+)?/?(.+)$", raw, re.I)
    if match:
        verb = (match.group(1) or "get").upper()
        path = "/" + match.group(2).strip("/")
        for op in OPERATIONS:
            if op["method"] == verb and op["path"].lower() == path.lower():
                return op
        # tolerate concrete ids in a path: /scan/17/launch -> /scan/{id}/launch
        template = re.sub(r"/\d+(?=/|$)", "/{id}", path)
        if template != path:
            for op in OPERATIONS:
                if op["method"] == verb and op["path"].lower() == template.lower():
                    return op
        path_matches = [op for op in OPERATIONS if op["path"].lower() == path.lower()]
        if len(path_matches) == 1:
            return path_matches[0]
        if path_matches:
            raise UnknownOperationError(
                f"Path {path!r} exists for several methods; specify the verb",
                operations=[_op_payload(op) for op in path_matches],
                example={"tool": "tsc_call", "arguments": {"operation": path_matches[0]["id"]}},
            )

    close = difflib.get_close_matches(raw, list(OPERATIONS_BY_ID), n=5, cutoff=0.55)
    suffix = [op["id"] for op in OPERATIONS if op["id"].lower().endswith("." + lowered)][:8]
    suggestions = list(dict.fromkeys(close + suffix))
    # Ops that mention the caller's word are more useful than a family dump.
    needle = lowered.split(".")[0]
    related = [op["id"] for op in OPERATIONS if needle and needle in op["id"].lower()][:8]
    raise UnknownOperationError(
        f"Unknown operation {name!r}",
        did_you_mean=suggestions or related,
        related_operations=related if suggestions else None,
        family_count=len(all_families()),
        hint=(
            "Operation ids look like 'scan.list' or 'scan_result.download'. "
            "Use tsc_catalog(search=...) to find one, or tsc_request() for an "
            "endpoint that is not in the catalog."
        ),
    )


def build_path(op: dict, path_params: Mapping[str, Any] | None) -> str:
    """Expand {placeholders} with validated values."""
    provided = {k: v for k, v in (path_params or {}).items() if v not in (None, "")}
    needed = op["path_params"]

    missing = [p for p in needed if p not in provided]
    if missing:
        raise InvalidArgumentError(
            f"{op['id']} needs path parameter(s): {', '.join(missing)}",
            missing=missing,
            expected_path=op["path"],
            example=example_call(op),
        )

    extra = [k for k in provided if k not in needed]
    if extra:
        raise InvalidArgumentError(
            f"{op['id']} does not take path parameter(s): {', '.join(extra)}",
            unexpected=extra,
            expected=list(needed),
            example=example_call(op),
        )

    values = {k: urllib.parse.quote(str(v), safe="") for k, v in provided.items()}
    path = op["path"]
    for key, value in values.items():
        path = re.sub(r"\{\s*" + re.escape(key) + r"\s*\}", value, path)
    # remaining placeholders would mean the catalog and args disagree
    leftover = re.findall(r"\{[^}]+\}", path)
    if leftover:
        raise InvalidArgumentError(
            f"Unresolved path placeholder(s) {leftover} in {op['path']}",
            example=example_call(op),
        )
    return path


async def invoke(
    client,
    op: dict,
    *,
    path_params: Mapping[str, Any] | None = None,
    query: Mapping[str, Any] | None = None,
    body: Any = None,
) -> Any:
    """Execute one catalog operation and return the SCResponse."""
    path = build_path(op, path_params)
    params = {k: v for k, v in (query or {}).items() if v is not None}
    mutate = bool(op["mutating"])
    if op["method"] in ("GET", "HEAD"):
        return await client.request("GET", path, params=params or None, mutate=False)
    return await client.request(
        op["method"],
        path,
        params=params or None,
        json=body if body is not None else None,
        mutate=mutate,
    )


def filter_dialect(op: dict) -> str:
    """Which filter shape this endpoint expects.

    SC has two incompatible dialects and crossing them fails silently:
      analysis-style  {"filterName","operator","value"} inside query.filters
      hosts-style     {"and":[{"property","operator","value"}]} at body top level
    """
    if op["path"].startswith("/hosts"):
        return "hosts"
    if op["path"].startswith("/analysis"):
        return "analysis"
    return "none"


def normalize_filters(raw: Any, dialect: str) -> Any:
    """Accept the friendly 'name=op~value; name2=value' string or JSON and emit
    the shape the endpoint's dialect requires."""
    pairs = parse_filter_pairs(raw)
    if not pairs:
        return None
    if dialect == "hosts":
        return {
            "and": [{"property": name, "operator": op, "value": value} for name, op, value in pairs]
        }
    if dialect == "analysis":
        return [{"filterName": name, "operator": op, "value": value} for name, op, value in pairs]
    return pairs


OP_ALIASES = {
    "=": "=",
    "eq": "=",
    "==": "=",
    "!=": "!=",
    "neq": "!=",
    ">": ">",
    "gt": ">",
    ">=": ">=",
    "gte": ">=",
    "<": "<",
    "lt": "<",
    "<=": "<=",
    "lte": "<=",
    "contains": "contains",
    "~": "~",
}


def parse_filter_pairs(raw: Any) -> list[tuple[str, str, str]]:
    """Parse filters into (name, operator, value) triples.

    Accepted:
      "severity=4; exploitAvailable=true"          name=value
      "severity~gte~3; lastSeen~lt~30"             name~op~value
      [{"filterName":"severity","operator":"=","value":"4"}]   analysis JSON
      [{"property":"severity","operator":"=","value":"4"}]     hosts JSON
      {"severity": "4"}                            simple mapping
    """
    if raw in (None, "", [], {}):
        return []
    pairs: list[tuple[str, str, str]] = []

    if isinstance(raw, dict):
        if any(k in raw for k in ("and", "or")):
            for clause in raw.get("and") or raw.get("or") or []:
                if isinstance(clause, dict):
                    pairs.append(_triple_from_dict(clause))
            return [p for p in pairs if p[0]]
        return [(_str(k), "=", _str(v)) for k, v in raw.items()]

    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                pairs.append(_triple_from_dict(item))
            elif isinstance(item, (list, tuple)) and len(item) == 3:
                pairs.append((_str(item[0]), _norm_op(_str(item[1])), _str(item[2])))
        return [p for p in pairs if p[0]]

    text = _str(raw).strip()
    if not text:
        return []
    if text.startswith("[") or text.startswith("{"):
        import json

        try:
            return parse_filter_pairs(json.loads(text))
        except json.JSONDecodeError as exc:
            raise InvalidArgumentError(
                f"filters is not valid JSON: {exc}",
                example={"filters": [{"filterName": "severity", "operator": "=", "value": "4"}]},
            ) from exc
    for chunk in text.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "~" in chunk:
            parts = [p.strip() for p in chunk.split("~")]
            if len(parts) == 3:
                name, op, value = parts
            elif len(parts) == 2:
                name, value = parts
                op = "="
            else:
                raise InvalidArgumentError(
                    f"Invalid filter {chunk!r}",
                    example={"filters": "severity~gte~3; lastSeen~lt~30"},
                )
        elif "=" in chunk:
            name, _, value = chunk.partition("=")
            name, value = name.strip(), value.strip()
            op = "="
        else:
            raise InvalidArgumentError(
                f"Invalid filter {chunk!r}: use name=value, name~op~value, or JSON",
                example={"filters": "severity=4; exploitAvailable=true"},
            )
        if not name:
            raise InvalidArgumentError(
                f"Invalid filter {chunk!r}: missing filter name",
                example={"filters": "severity=4"},
            )
        pairs.append((name, _norm_op(op), value))
    return pairs


def _triple_from_dict(item: dict) -> tuple[str, str, str]:
    name = item.get("filterName") or item.get("property") or item.get("name") or ""
    operator = item.get("operator") or "="
    value = item.get("value", "")
    if isinstance(value, (list, tuple)):
        value = ",".join(_str(v) for v in value)
    return (_str(name), _norm_op(_str(operator)), _str(value))


def _norm_op(op: str) -> str:
    key = op.strip().lower()
    return OP_ALIASES.get(key, op.strip())


def _str(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def operations_for_tool_listing(op_names: Iterable[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name in op_names:
        op = OPERATIONS_BY_ID.get(name)
        if op:
            out.setdefault(op["family"], []).append(op["id"])
    return out
