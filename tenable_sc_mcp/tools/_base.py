"""Shared plumbing for tool modules: context, error conversion, dry runs."""

from __future__ import annotations

import functools
import json
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations

from tenable_sc_mcp.client import SCClient
from tenable_sc_mcp.config import Settings
from tenable_sc_mcp.dispatch import build_path, example_call
from tenable_sc_mcp.errors import SCError

logger = logging.getLogger(__name__)


@dataclass
class AppContext:
    settings: Settings
    client: SCClient

    async def aclose(self) -> None:
        await self.client.aclose()


def dumps(payload: Any) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def tool_error_payload(exc: SCError) -> str:
    return dumps(exc.to_payload())


def sc_tool(
    mcp,
    name: str,
    *,
    read_only: bool = False,
    destructive: bool = False,
    idempotent: bool = False,
):
    """Register a tool, converting SCError into a structured is-error result.

    Any SCError becomes a ToolError whose message is the JSON error contract, so
    the model sees `isError: true` *and* machine-readable guidance (the failing
    operation, the valid alternatives, and a retryable example).
    """

    annotations = ToolAnnotations(
        read_only_hint=True if read_only else None,
        destructive_hint=True if destructive else None,
        idempotent_hint=True if idempotent else None,
        open_world_hint=True,
    )

    def decorator(fn: Callable[..., Awaitable[Any]]):
        @functools.wraps(fn)
        async def wrapper(*args, **kwargs):
            try:
                return await fn(*args, **kwargs)
            except SCError as exc:
                logger.info("tool %s failed: %s", name, exc.message)
                raise ToolError(tool_error_payload(exc)) from exc

        return mcp.tool(name=name, annotations=annotations, structured_output=False)(wrapper)

    return decorator


def dry_run_payload(
    *,
    operation: str | None,
    method: str,
    path: str,
    query: Mapping[str, Any] | None = None,
    body: Any = None,
    note: str | None = None,
) -> str:
    request: dict[str, Any] = {
        "method": method,
        "endpoint": f"/rest/{path.lstrip('/')}",
    }
    if query:
        request["query"] = {k: v for k, v in query.items() if v is not None}
    if body not in (None, {}):
        request["body"] = body
    payload: dict[str, Any] = {
        "ok": True,
        "dry_run": True,
        "operation": operation,
        "request": request,
        "note": note or "nothing was sent to Tenable.sc; call again without dry_run to execute",
    }
    return dumps(payload)


def op_dry_run(op: dict, path_params=None, query=None, body=None) -> str:
    return dry_run_payload(
        operation=op["id"],
        method=op["method"],
        path=build_path(op, path_params),
        query=query,
        body=body,
    )


def invalid_usage(op: dict, **details: Any) -> dict:
    """Shared shape for 'you called this wrong' answers."""
    return {
        "ok": False,
        "error": {"code": "invalid_argument", **details},
        "example": example_call(op),
    }
