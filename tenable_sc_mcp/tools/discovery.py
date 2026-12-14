"""Discovery and generic escape hatches.

These four tools make the server self-describing. They exist so that a model
that guesses wrong never has to guess twice:

  tsc_catalog  browse or search all 397 catalogued operations
  tsc_help     full detail for one operation, including a ready-to-send example
  tsc_call     execute ANY catalogued operation by id (this is what makes the
               coverage complete even though only ~30 tools are advertised)
  tsc_request  raw REST passthrough for endpoints outside the catalog
"""

from __future__ import annotations

import base64
import json
from typing import Any

from tenable_sc_mcp.catalog import OPERATIONS
from tenable_sc_mcp.dispatch import (
    all_families,
    build_path,
    help_for,
    invoke,
    resolve_operation,
)
from tenable_sc_mcp.dispatch import search as search_operations
from tenable_sc_mcp.errors import InvalidArgumentError
from tenable_sc_mcp.render import render, render_binary
from tenable_sc_mcp.tools._base import AppContext, dry_run_payload, dumps, op_dry_run, sc_tool

# Endpoints that return file bytes. Note /report/image is JSON CRUD, while the
# template image endpoints serve PNG bytes — so plain "/image" is not enough.
BINARY_PREFIXES = ("/arcTemplate/", "/dashboardTemplate/", "/reportTemplate/")


def _op_summary(op: dict) -> dict:
    return {
        "operation": op["id"],
        "method": op["method"],
        "path": op["path"],
        "mutating": op["mutating"],
        "summary": op["summary"][:160],
    }


def register(mcp, ctx: AppContext) -> None:

    @sc_tool(mcp, "tsc_catalog", read_only=True)
    async def tsc_catalog(
        search: str | None = None,
        family: str | None = None,
        mutating: bool | None = None,
        product: str = "sc",
        limit: int = 40,
        offset: int = 0,
    ) -> str:
        """Browse or search every Tenable.sc REST operation this server can execute.

        Use this first when you do not know the exact operation id. Every result
        can be executed with tsc_call(operation=...) or inspected with tsc_help().

        Args:
            search: substring over operation id, path, family and summary
                (e.g. "launch", "recast", "scan_result").
            family: restrict to one documented family (see `families` in the result).
            mutating: True = only state-changing operations, False = only reads.
            product: "sc" (SecurityCenter, default), "director", or "enclave".
            limit: page size (1-200, default 40).
            offset: pagination offset.

        Example:
            tsc_catalog(search="launch") ->
                scan.launch, agent_scan.launch, was_scan.launch, report_definition.launch
        """
        limit = max(1, min(int(limit), 200))
        ops = search_operations(search or "", limit=len(OPERATIONS))
        if family:
            wanted = family.strip().lower()
            ops = [
                op
                for op in ops
                if op["family"].lower() == wanted or op["id"].split(".")[0] == wanted
            ]
            if not ops:
                raise InvalidArgumentError(
                    f"No operations in family {family!r}",
                    families=all_families(),
                    example={"tool": "tsc_catalog", "arguments": {"search": "scan"}},
                )
        if mutating is not None:
            ops = [op for op in ops if op["mutating"] is bool(mutating)]
        if product:
            ops = [op for op in ops if op["product"] == product.strip().lower()]
        page = ops[offset : offset + limit]
        payload = {
            "ok": True,
            "data": {
                "items": [_op_summary(op) for op in page],
                "count": len(page),
                "total": len(ops),
            },
            "guide": {
                "execute": "tsc_call(operation=<id>, path_params={...}, query={...}, body={...})",
                "details": "tsc_help(operation=<id>)",
                "families": all_families(),
            },
        }
        if offset + limit < len(ops):
            payload["data"]["next_offset"] = offset + limit
        return dumps(payload)

    @sc_tool(mcp, "tsc_help", read_only=True)
    async def tsc_help(operation: str) -> str:
        """Show the exact contract for one operation, including a working example.

        Args:
            operation: an operation id ("scan.launch"), a path
                ("/scan/{id}/launch"), or "VERB /path" ("POST /scan/1/launch").
                An unknown name returns close matches and the family list.

        Returns path parameters, documented request parameters, selectable
        response fields, whether the call mutates state, and an `example` object
        you can paste straight into tsc_call.
        """
        op = resolve_operation(operation)
        return dumps({"ok": True, "data": help_for(op)})

    @sc_tool(mcp, "tsc_call")
    async def tsc_call(
        operation: str,
        path_params: dict | str | None = None,
        query: dict | str | None = None,
        body: dict | str | None = None,
        dry_run: bool = False,
        max_items: int = 50,
        as_text: bool = False,
    ) -> str:
        """Execute any catalogued Tenable.sc operation by id.

        This is the complete-API escape hatch: every documented endpoint is
        reachable here even when no dedicated tool wraps it.

        Args:
            operation: operation id ("scan.launch"), path ("/scan/{id}"), or
                "VERB /path". Unknown ids return close matches.
            path_params: values for the {placeholders}, e.g. {"id": 12}.
            query: query-string parameters, e.g. {"fields": "id,name", "startTime": 0}.
            body: JSON body for POST/PATCH. A JSON string is accepted too.
            dry_run: show the request that would be sent without sending it.
            max_items: page size for list responses (default 50).
            as_text: force text decoding for downloads (default: by content type).

        Examples:
            tsc_call(operation="scan.list", query={"fields": "id,name"})
            tsc_call(operation="scan.launch", path_params={"id": 12})
            tsc_call(operation="recast_risk_rule.apply", body={"ruleIds": [3]})
        """
        op = resolve_operation(operation)
        path_params = _as_dict(path_params, "path_params")
        query = _as_dict(query, "query")
        body = _as_json(body, "body")

        if dry_run:
            return op_dry_run(op, path_params, query, body)

        # file.upload needs multipart/form-data, not JSON
        if op["id"] == "file.upload":
            return await _upload_via_body(ctx, body)

        if _is_binary(op):
            resp = await ctx.client.download(
                op["method"], build_path(op, path_params), json=body, params=query or None
            )
            return render_binary(
                operation=op["id"],
                content=resp.content or b"",
                content_type=resp.content_type,
                filename=_filename_for(op, path_params),
                method=op["method"],
                path=resp.path,
                elapsed_ms=resp.elapsed_ms,
                as_text=as_text,
            )

        resp = await invoke(ctx.client, op, path_params=path_params, query=query, body=body)
        return render(
            operation=op["id"],
            body=resp.payload,
            method=resp.method,
            path=resp.path,
            status=resp.status,
            elapsed_ms=resp.elapsed_ms,
            max_items=max_items,
        )

    @sc_tool(mcp, "tsc_request")
    async def tsc_request(
        method: str,
        path: str,
        query: dict | str | None = None,
        body: dict | str | None = None,
        dry_run: bool = False,
        max_items: int = 50,
        as_text: bool = False,
    ) -> str:
        """Raw REST passthrough under /rest for endpoints missing from the catalog.

        Prefer tsc_call(): it validates parameters and returns the same clean
        shape. Use this only for undocumented or vendor-specific endpoints.

        Args:
            method: GET, POST, PATCH or DELETE.
            path: path under /rest, e.g. "ticket", "scan/12/launch".
            query: query-string parameters.
            body: JSON body (object or JSON string).
            dry_run: show the request without sending it.

        Example:
            tsc_request(method="GET", path="ticket", query={"fields": "id,name"})
        """
        verb = (method or "").upper()
        if verb not in ("GET", "POST", "PATCH", "DELETE"):
            raise InvalidArgumentError(
                f"Unsupported method {method!r}",
                expected=["GET", "POST", "PATCH", "DELETE"],
                example={"tool": "tsc_request", "arguments": {"method": "GET", "path": "status"}},
            )
        clean = (path or "").strip()
        if not clean:
            raise InvalidArgumentError(
                "path is required",
                example={"tool": "tsc_request", "arguments": {"method": "GET", "path": "status"}},
            )
        if clean.lower().startswith("/rest/"):
            raise InvalidArgumentError(
                "path must not start with /rest — it is already applied",
                example={"tool": "tsc_request", "arguments": {"method": "GET", "path": clean[6:]}},
            )
        clean = clean.lstrip("/")
        query = _as_dict(query, "query")
        body = _as_json(body, "body")

        if dry_run:
            return dry_run_payload(operation=None, method=verb, path=clean, query=query, body=body)

        if verb == "GET":
            resp = await ctx.client.request("GET", clean, params=query or None, mutate=False)
        else:
            resp = await ctx.client.request(verb, clean, params=query or None, json=body)

        if _looks_binary_path(clean):
            resp = await ctx.client.download(verb, clean, json=body, params=query or None)
            return render_binary(
                operation=None,
                content=resp.content or b"",
                content_type=resp.content_type,
                filename=clean.replace("/", "_"),
                method=verb,
                path=resp.path,
                elapsed_ms=resp.elapsed_ms,
                as_text=as_text,
            )
        return render(
            operation=None,
            body=resp.payload,
            method=resp.method,
            path=resp.path,
            status=resp.status,
            elapsed_ms=resp.elapsed_ms,
            max_items=max_items,
        )

    @sc_tool(mcp, "tsc_file_upload")
    async def tsc_file_upload(filename: str, content_b64: str) -> str:
        """Upload a file to Tenable.sc and get back the token the API expects.

        SC never accepts a local path: upload first, then pass the returned
        `filename` token to policy.import, report_definition.import,
        dashboard.import, scan_result.import_file or feed.process.

        Args:
            filename: name to register with SC (e.g. "scan.nessus").
            content_b64: base64 of the file bytes.

        Example:
            tsc_file_upload(filename="policy.xml", content_b64="PHBvbGljeT4=")
        """
        return await _upload(ctx, filename, content_b64)


# ---------------------------------------------------------------- internals


async def _upload(ctx: AppContext, filename: str, content_b64: str) -> str:
    try:
        raw = base64.b64decode(content_b64, validate=True)
    except Exception as exc:  # noqa: BLE001 - any decode failure is the caller's input
        raise InvalidArgumentError(
            f"content_b64 is not valid base64: {exc}",
            example={
                "tool": "tsc_file_upload",
                "arguments": {"filename": "policy.xml", "content_b64": "PHBvbGljeT4="},
            },
        ) from exc
    resp = await ctx.client.multipart("file/upload", {"file": (filename, raw)})
    body = (resp.payload or {}).get("response", resp.payload)
    token = body.get("filename") if isinstance(body, dict) else None
    return dumps(
        {
            "ok": True,
            "operation": "file.upload",
            "filename_token": token,
            "size_bytes": len(raw),
            "next": "pass this token as the `filename` field of the import call",
            "data": body,
        }
    )


async def _upload_via_body(ctx: AppContext, body: Any) -> str:
    if not isinstance(body, dict) or "content_b64" not in body:
        raise InvalidArgumentError(
            "file.upload through tsc_call needs body={'filename':..., 'content_b64':...}",
            example={
                "tool": "tsc_call",
                "arguments": {
                    "operation": "file.upload",
                    "body": {"filename": "policy.xml", "content_b64": "PHBvbGljeT4="},
                },
            },
        )
    return await _upload(ctx, str(body.get("filename") or "upload.bin"), str(body["content_b64"]))


def _is_binary(op: dict) -> bool:
    """True when this catalogued operation returns file bytes, not JSON."""
    path = op["path"]
    if "/attachment/" in path:
        return True
    if path.endswith("/download") or path.endswith("/export"):
        return True
    return any(path.startswith(prefix) for prefix in BINARY_PREFIXES) and "/image" in path


def _looks_binary_path(path: str) -> bool:
    """Raw-passthrough equivalent of _is_binary (no catalog entry available)."""
    lowered = path.lower()
    if lowered.endswith("/download") or lowered.endswith("/export"):
        return True
    if "/attachment/" in lowered:
        return True
    return any(lowered.startswith(prefix.lower()) for prefix in BINARY_PREFIXES) and (
        "/image" in lowered
    )


def _filename_for(op: dict, path_params: dict) -> str:
    ident = "_".join(str(v) for v in (path_params or {}).values()) or "output"
    return f"{op['id'].replace('.', '_').replace('{', '').replace('}', '')}_{ident}"


def _as_dict(value: Any, name: str) -> dict:
    if value in (None, ""):
        return {}
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            raise InvalidArgumentError(
                f"{name} is not valid JSON: {exc}",
                example={
                    "tool": "tsc_call",
                    "arguments": {"operation": "scan.get", "path_params": {"id": 1}},
                },
            ) from exc
        if isinstance(parsed, dict):
            return parsed
    raise InvalidArgumentError(
        f"{name} must be an object",
        example={"tool": "tsc_call", "arguments": {name: {"id": 1}}},
    )


def _as_json(value: Any, name: str) -> Any:
    if value in (None, ""):
        return None
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError as exc:
            raise InvalidArgumentError(
                f"{name} is not valid JSON: {exc}",
                example={
                    "tool": "tsc_call",
                    "arguments": {
                        "operation": "scan.update",
                        "path_params": {"id": 1},
                        "body": {"name": "x"},
                    },
                },
            ) from exc
    raise InvalidArgumentError(f"{name} must be a JSON object or array")
