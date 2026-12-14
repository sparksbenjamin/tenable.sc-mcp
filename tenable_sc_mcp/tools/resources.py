"""Generic CRUD over Tenable.sc resource families.

Every family the catalog exposes as a collection + member pair is reachable
through these five tools, using the resource names returned by
`tsc_list_resources()`. Dedicated tools exist for workflows that need more than
CRUD (scan launch, report download, asset tagging, analysis...).
"""

from __future__ import annotations

import json
from typing import Any

from tenable_sc_mcp.catalog import OPERATIONS_BY_ID
from tenable_sc_mcp.dispatch import (
    build_path,
    example_call,
    resolve_resource,
    resources,
)
from tenable_sc_mcp.errors import ConfirmationRequiredError, InvalidArgumentError
from tenable_sc_mcp.render import render
from tenable_sc_mcp.tools._base import AppContext, dry_run_payload, dumps, sc_tool

RESOURCE_HELP = (
    "scan, scan_result, asset, policy, repository, zone, scanner, credential, "
    "query, alert, dashboard, user, group, role, organization, report, "
    "report_definition, audit_file, ticket, freeze_window, agent_scan, was_scan, "
    "attribute_set, ldap, publishing_site, recast_risk_rule, accept_risk_rule, ..."
)


def _crud_op(resource: str, verb: str) -> tuple[dict, dict]:
    name, spec = resolve_resource(resource)
    op_id = f"{name}.{verb}"
    op = OPERATIONS_BY_ID.get(op_id)
    if op is None:
        raise InvalidArgumentError(
            f"resource {name!r} does not support {verb}",
            supported=sorted(spec["verbs"]),
            example={"tool": "tsc_list", "arguments": {"resource": name}},
        )
    return op, spec


def register(mcp, ctx: AppContext) -> None:

    @sc_tool(mcp, "tsc_list", read_only=True)
    async def tsc_list(
        resource: str,
        fields: str | None = None,
        limit: int = 50,
        offset: int = 0,
        params: dict | str | None = None,
    ) -> str:
        """List objects of one Tenable.sc resource family.

        Args:
            resource: family name, e.g. "scan", "scan_result", "asset", "policy",
                "repository", "user", "query", "credential", "zone", "ticket".
                Call tsc_list_resources() for the complete list.
            fields: comma-separated response fields to return
                (e.g. "id,name,status"). Fewer fields = faster, smaller results.
            limit: page size (default 50, max 1000).
            offset: pagination offset.
            params: extra query parameters as an object, e.g.
                {"startTime": 0} to see scan results older than the default
                30-day window, or {"running": "true"}.

        Examples:
            tsc_list(resource="scan", fields="id,name,status,schedule")
            tsc_list(resource="scan_result", params={"startTime": 0}, limit=20)
        """
        op, spec = _crud_op(resource, "list")
        query: dict[str, Any] = {}
        if params:
            query.update(params if isinstance(params, dict) else json.loads(params))
        if fields:
            query["fields"] = fields
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))

        server_paged = op["path"].startswith("/hosts") or "startOffset" in op["params"]
        if server_paged:
            query.setdefault("startOffset", offset)
            query.setdefault("endOffset", offset + limit)

        resp = await ctx.client.request("GET", op["path"], params=query or None, mutate=False)
        return render(
            operation=op["id"],
            body=resp.payload,
            method=resp.method,
            path=resp.path,
            status=resp.status,
            elapsed_ms=resp.elapsed_ms,
            max_items=limit,
            offset=0 if server_paged else offset,
        )

    @sc_tool(mcp, "tsc_get", read_only=True)
    async def tsc_get(
        resource: str,
        object_id: int | str,
        fields: str | None = None,
    ) -> str:
        """Fetch one object by id from a Tenable.sc resource family.

        Args:
            resource: family name (see tsc_list_resources()).
            object_id: the numeric id (an int or a numeric string).
            fields: comma-separated response fields to limit the payload.

        Example:
            tsc_get(resource="scan", object_id=12)
        """
        op, _ = _crud_op(resource, "get")
        path_params = _path_values(op, object_id)
        query = {"fields": fields} if fields else None
        resp = await ctx.client.request(
            "GET", build_path(op, path_params), params=query, mutate=False
        )
        return render(
            operation=op["id"],
            body=resp.payload,
            method=resp.method,
            path=resp.path,
            status=resp.status,
            elapsed_ms=resp.elapsed_ms,
        )

    @sc_tool(mcp, "tsc_create")
    async def tsc_create(
        resource: str,
        body: dict | str,
        dry_run: bool = False,
    ) -> str:
        """Create an object in a Tenable.sc resource family.

        Args:
            resource: family name (see tsc_list_resources()).
            body: creation fields as an object (or JSON string). Use
                tsc_help(operation="<resource>.create") for the documented
                parameter names of that family.
            dry_run: show the request without creating anything.

        Example:
            tsc_create(resource="scan", body={"name": "Weekly DMZ", "type": "policy",
                       "repository": {"id": 1}, "schedule": {"id": 1}})
        """
        op, _ = _crud_op(resource, "create")
        payload = _body(body, op)
        if dry_run:
            return dry_run_payload(
                operation=op["id"], method=op["method"], path=op["path"], body=payload
            )
        resp = await ctx.client.request(op["method"], op["path"], json=payload)
        return render(
            operation=op["id"],
            body=resp.payload,
            method=resp.method,
            path=resp.path,
            status=resp.status,
            elapsed_ms=resp.elapsed_ms,
        )

    @sc_tool(mcp, "tsc_update", idempotent=True)
    async def tsc_update(
        resource: str,
        object_id: int | str,
        body: dict | str,
        dry_run: bool = False,
    ) -> str:
        """Update an object (PATCH) in a Tenable.sc resource family.

        Args:
            resource: family name (see tsc_list_resources()).
            object_id: numeric id of the object.
            body: fields to change. SC expects the full edited object for most
                families, so read it with tsc_get first and send it back amended.
            dry_run: show the request without sending it.

        Example:
            tsc_update(resource="scan", object_id=12, body={"name": "Weekly DMZ v2"})
        """
        op, _ = _crud_op(resource, "update")
        payload = _body(body, op)
        path_params = _path_values(op, object_id)
        if dry_run:
            return dry_run_payload(
                operation=op["id"],
                method=op["method"],
                path=build_path(op, path_params),
                body=payload,
            )
        resp = await ctx.client.request(op["method"], build_path(op, path_params), json=payload)
        return render(
            operation=op["id"],
            body=resp.payload,
            method=resp.method,
            path=resp.path,
            status=resp.status,
            elapsed_ms=resp.elapsed_ms,
        )

    @sc_tool(mcp, "tsc_delete", destructive=True)
    async def tsc_delete(
        resource: str,
        object_id: int | str,
        confirm: bool = False,
    ) -> str:
        """Delete an object. Irreversible — requires confirm=True.

        Deleting a scan definition also deletes its history. In audit-trail or
        compliance environments prefer disabling (update with
        {"schedule": {"id": 0}}) so the record can be re-enabled.

        Args:
            resource: family name (see tsc_list_resources()).
            object_id: numeric id of the object.
            confirm: must be True; without it the call is a dry run that shows
                exactly what would be deleted.

        Example:
            tsc_delete(resource="query", object_id=44, confirm=True)
        """
        op, _ = _crud_op(resource, "delete")
        path_params = _path_values(op, object_id)
        path = build_path(op, path_params)
        if not confirm:
            raise ConfirmationRequiredError(
                f"Refusing to delete {resource} {object_id} without confirm=True",
                would_send={"method": op["method"], "endpoint": f"/rest/{path.lstrip('/')}"},
                example={
                    "tool": "tsc_delete",
                    "arguments": {"resource": resource, "object_id": object_id, "confirm": True},
                },
            )
        resp = await ctx.client.request(op["method"], path)
        return render(
            operation=op["id"],
            body=resp.payload,
            method=resp.method,
            path=resp.path,
            status=resp.status,
            elapsed_ms=resp.elapsed_ms,
        )

    @sc_tool(mcp, "tsc_list_resources", read_only=True)
    async def tsc_list_resources(verbose: bool = False) -> str:
        """List the resource families the CRUD tools accept, with their verbs.

        Use the returned names as `resource=` in tsc_list/tsc_get/tsc_create/
        tsc_update/tsc_delete. Operations outside CRUD (launch, download,
        export, import, apply...) live in tsc_catalog().

        Example:
            tsc_list_resources() -> {"scan": {"verbs": ["create","delete","get","list","update"], ...}}
        """
        table = resources()
        if verbose:
            data = {
                name: {
                    "collection": spec["collection"],
                    "member": spec["member"],
                    "verbs": sorted(spec["verbs"]),
                }
                for name, spec in sorted(table.items())
            }
        else:
            data = {name: sorted(spec["verbs"]) for name, spec in sorted(table.items())}
        return dumps({"ok": True, "count": len(table), "data": data})


def _path_values(op: dict, object_id: Any) -> dict[str, Any]:
    if object_id in (None, ""):
        raise InvalidArgumentError(
            "object_id is required",
            example=example_call(op),
        )
    names = op["path_params"]
    if not names:
        raise InvalidArgumentError(f"{op['id']} takes no object id", example=example_call(op))
    return {name: object_id for name in names}


def _body(body: Any, op: dict) -> dict:
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except json.JSONDecodeError as exc:
            raise InvalidArgumentError(
                f"body is not valid JSON: {exc}",
                example=example_call(op),
            ) from exc
    if not isinstance(body, dict):
        raise InvalidArgumentError("body must be an object", example=example_call(op))
    if not body:
        raise InvalidArgumentError(
            "body is empty",
            documented_parameters=op["params"] or None,
            example=example_call(op),
        )
    return body
