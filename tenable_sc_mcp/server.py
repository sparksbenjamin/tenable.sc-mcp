"""MCP server assembly: transport, middleware, health endpoint, lifecycle."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp_types import CallToolResult

from tenable_sc_mcp import __version__
from tenable_sc_mcp.catalog import OPERATIONS
from tenable_sc_mcp.client import SCClient
from tenable_sc_mcp.config import Settings
from tenable_sc_mcp.guidance import (
    bad_arguments_result,
    passthrough_error_result,
    unknown_tool_result,
)
from tenable_sc_mcp.tools import register_all
from tenable_sc_mcp.tools._base import AppContext

logger = logging.getLogger(__name__)

INSTRUCTIONS = """\
Tenable.sc (Tenable SecurityCenter) is a vulnerability-management platform. This \
server exposes its REST API: {ops} catalogued operations plus typed helpers.

How to work with it:
1. Discover before you guess. tsc_catalog(search=...) lists operation ids and \
tsc_help(operation=...) returns a full contract with a working example.
2. Prefer the dedicated tools for common work: tsc_list/tsc_get/tsc_create/\
tsc_update/tsc_delete for objects, tsc_analyze for vulnerability and event \
queries, tsc_scan_launch and tsc_result_* for scans, tsc_report_* for reports.
3. Use tsc_call(operation=...) for anything without a dedicated tool — it covers \
the whole API. tsc_request is the raw passthrough for undocumented endpoints.
4. Reads are safe. Writes need explicit intent: destructive tools ask for \
confirm=True, and every write tool supports dry_run=True to show the request first.
5. Results are normalised: "data.items" holds records, "data.total" the full \
count, "meta" carries the endpoint and timing. Truncated pages tell you the \
offset to request next.
6. Errors are structured: "error.code" is one of unknown_tool, \
unknown_operation, unknown_resource, invalid_argument, api_error, http_error, \
transport_error, read_only, config_error — and they include an example that \
works. Read the example instead of retrying blindly.
"""


class GuidanceMiddleware:
    """Reshape SDK-level tool failures into actionable answers.

    Runs outermost, so it sees both the SDK's own rejections (unknown tool,
    schema-invalid arguments) and anything a tool body raised.
    """

    def __init__(self, server: MCPServer) -> None:
        self._server = server
        self._tools: list[Any] | None = None

    async def _tool_index(self) -> tuple[list[Any], dict[str, Any]]:
        if self._tools is None:
            self._tools = await self._server.list_tools()
        return self._tools, {tool.name: tool for tool in self._tools}

    async def __call__(self, ctx, call_next):
        if getattr(ctx, "method", None) != "tools/call":
            return await call_next(ctx)
        params = ctx.params if isinstance(ctx.params, dict) else {}
        name = params.get("name") or ""
        arguments = params.get("arguments") or {}
        try:
            result = await call_next(ctx)
        except Exception as exc:  # noqa: BLE001 - the point is to shape any failure
            logger.warning("tools/call %r raised %s: %s", name, type(exc).__name__, exc)
            tools, index = await self._tool_index()
            if name not in index:
                return unknown_tool_result(name, tools, list(index))
            tool = index[name]
            return bad_arguments_result(
                name, arguments, tool.input_schema or {}, f"{type(exc).__name__}: {exc}"
            )

        is_error, text = _tool_result_error(result)
        if not is_error:
            return result
        return await self._reshape(name, arguments, text)

    async def _reshape(self, name: str, arguments: dict[str, Any], text: str) -> CallToolResult:
        already = passthrough_error_result(text)
        if already is not None:
            return already

        tools, index = await self._tool_index()
        if name not in index:
            return unknown_tool_result(name, tools, list(index))
        tool = index[name]
        return bad_arguments_result(name, arguments, tool.input_schema or {}, text)


def _tool_result_error(result: Any) -> tuple[bool, str]:
    """Read (is_error, text) from either a CallToolResult or its wire dict.

    The middleware chain runs inside the runner, which has already serialised
    the handler's result to a dict, so both shapes must be understood.
    """
    if isinstance(result, CallToolResult):
        text = ""
        for block in result.content or []:
            candidate = getattr(block, "text", None)
            if candidate is not None:
                text = candidate
                break
        return bool(result.is_error), text
    if isinstance(result, dict):
        is_error = bool(result.get("isError") or result.get("is_error"))
        content = result.get("content") or []
        text = ""
        if content and isinstance(content[0], dict):
            text = content[0].get("text") or ""
        return is_error, text
    return False, ""


def _default_allowed_hosts(host: str, port: int) -> list[str]:
    """Host-header allowlist for DNS-rebinding protection.

    A wildcard bind address never appears in a Host header, so binding 0.0.0.0
    must fall back to loopback names, with a port wildcard so a container
    published on any host port still works.
    """
    if host in ("0.0.0.0", "::", ""):
        # Port wildcards matter: a container published on a host port other than
        # MCP_PORT would otherwise be rejected with 421 Misdirected Request.
        return [
            "localhost",
            "localhost:*",
            "127.0.0.1",
            "127.0.0.1:*",
            "[::1]",
            "[::1]:*",
        ]
    return [host, f"{host}:*"]


def build_server(settings: Settings, client: SCClient | None = None) -> MCPServer:
    ctx = AppContext(settings=settings, client=client or SCClient(settings))

    @asynccontextmanager
    async def lifespan(_server):
        logger.info("starting tenable-sc-mcp %s against %s", __version__, settings.describe())
        try:
            yield {"ctx": ctx}
        finally:
            await ctx.aclose()
            logger.info("tenable-sc-mcp stopped")

    mcp = MCPServer(
        name="tenable-sc",
        version=__version__,
        instructions=INSTRUCTIONS.format(ops=len(OPERATIONS)),
        lifespan=lifespan,
    )
    register_all(mcp, ctx)
    mcp.middleware.insert(0, GuidanceMiddleware(mcp))

    try:
        from starlette.requests import Request
        from starlette.responses import JSONResponse

        @mcp.custom_route("/health", methods=["GET"])
        async def health(_request: Request) -> JSONResponse:
            return JSONResponse(
                {
                    "status": "ok",
                    "version": __version__,
                    "operations": len(OPERATIONS),
                    "tenable_target": settings.display_host,
                }
            )
    except Exception:  # pragma: no cover - custom_route needs the HTTP transport
        logger.debug("custom_route unavailable; /health not registered")

    return mcp


async def run(settings: Settings) -> None:
    """Run the server with the configured transport."""
    from tenable_sc_mcp.config import load_settings  # noqa: F401 - typing only

    mcp = build_server(settings)
    transport = settings.transport

    if transport == "stdio":
        await mcp.run_stdio_async()
        return

    from mcp.server.transport_security import TransportSecuritySettings

    allowed = settings.mcp_allowed_hosts or _default_allowed_hosts(
        settings.mcp_host, settings.mcp_port
    )
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed,
        allowed_origins=[],
    )
    if transport == "sse":
        await mcp.run_sse_async(host=settings.mcp_host, port=settings.mcp_port)
    else:
        await mcp.run_streamable_http_async(
            host=settings.mcp_host,
            port=settings.mcp_port,
            json_response=False,
            stateless_http=settings.mcp_stateless,
            transport_security=security,
        )
