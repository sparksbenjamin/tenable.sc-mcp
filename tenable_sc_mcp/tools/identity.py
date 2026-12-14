"""Identity, licensing and health: the "is this thing on?" tools."""

from __future__ import annotations

from typing import Any

from tenable_sc_mcp import __version__
from tenable_sc_mcp.catalog import OPERATIONS
from tenable_sc_mcp.dispatch import resource_names
from tenable_sc_mcp.errors import APIError, HTTPError
from tenable_sc_mcp.render import render
from tenable_sc_mcp.tools._base import AppContext, dumps, sc_tool


def register(mcp, ctx: AppContext) -> None:

    @sc_tool(mcp, "tsc_current_user", read_only=True)
    async def tsc_current_user() -> str:
        """Identify the Tenable.sc account these tools authenticate as.

        Use it before write operations and when explaining permission failures:
        every tool inherits this account's role and organization scope.

        Example:
            tsc_current_user() -> {"username": "svc_mcp", "role": {...}}
        """
        resp = await ctx.client.request(
            "GET",
            "currentUser",
            params={
                "fields": "id,username,firstname,lastname,email,role,organizations,"
                "fingerprints,lastLogin,managedUsers"
            },
            mutate=False,
        )
        return render(
            operation="current_user.get",
            body=resp.payload,
            method="GET",
            path=resp.path,
            status=resp.status,
            elapsed_ms=resp.elapsed_ms,
        )

    @sc_tool(mcp, "tsc_status", read_only=True)
    async def tsc_status() -> str:
        """Report Tenable.sc version, plugin feed state, license status and API health.

        Combines GET /rest/status and GET /rest/system. Call this first when a
        tool fails: it separates "wrong credentials" from "appliance is mid-upgrade"
        or "feed is stale".

        Example:
            tsc_status() -> {"status": "ready", "pluginSet": "202612140000", ...}
        """
        health = await ctx.client.request("GET", "status", mutate=False)
        version: dict[str, Any] = {}
        version_error: str | None = None
        try:
            system = await ctx.client.request("GET", "system", mutate=False)
            body = (system.payload or {}).get("response") or {}
            keep = (
                "version",
                "buildID",
                "releaseID",
                "pluginSet",
                "licenseStatus",
                "apiVersion",
                "uuid",
                "licensedIPs",
                "licensedHosts",
                "status",
            )
            version = {k: body.get(k) for k in keep if body.get(k) is not None}
        except (APIError, HTTPError) as exc:
            version_error = exc.message
        payload = {
            "ok": True,
            "data": {
                "status": (health.payload or {}).get("response"),
                "system": version or None,
                "system_error": version_error,
                "server": {
                    "version": __version__,
                    "operations": len(OPERATIONS),
                    "resource_families": len(resource_names()),
                },
            },
            "meta": {"method": "GET", "path": "/rest/status", "elapsed_ms": health.elapsed_ms},
        }
        return dumps(payload)

    @sc_tool(mcp, "tsc_license", read_only=True)
    async def tsc_license() -> str:
        """Read license and license-utilisation information.

        Tries GET /rest/v1/license then falls back to /rest/all/licenseInfo, so it
        works across SC builds where only one of the two exists.
        """
        attempts = []
        for path in ("v1/license", "all/licenseInfo"):
            try:
                resp = await ctx.client.request("GET", path, mutate=False)
                label = "license.get" if path.startswith("v1/") else "license_info.get"
                return render(
                    operation=label,
                    body=resp.payload,
                    method="GET",
                    path=resp.path,
                    status=resp.status,
                    elapsed_ms=resp.elapsed_ms,
                )
            except (APIError, HTTPError) as exc:
                attempts.append({"path": f"/rest/{path}", "error": exc.message})
        return dumps(
            {
                "ok": False,
                "error": {
                    "code": "api_error",
                    "message": "Neither license endpoint answered on this build",
                    "attempts": attempts,
                },
                "hint": "Older builds may report licensing only through the UI "
                "(Administration > Licensing).",
            }
        )

    @sc_tool(mcp, "tsc_server_info", read_only=True)
    async def tsc_server_info() -> str:
        """Describe this MCP server: version, SC target, auth mode, operation coverage.

        Never returns credentials. Useful for "why don't I see a tool?" and for
        confirming which SC host the server is pointed at.
        """
        settings = ctx.settings
        return dumps(
            {
                "ok": True,
                "data": {
                    "server_version": __version__,
                    "tenable_target": f"https://{settings.display_host}/rest",
                    "auth_mode": settings.auth_mode,
                    "verify_ssl": settings.verify_ssl,
                    "read_only": settings.read_only,
                    "timeout_seconds": settings.timeout,
                    "operations_catalogued": len(OPERATIONS),
                    "resource_families": resource_names(),
                    "transports": ["stdio", "streamable-http", "sse"],
                },
            }
        )
