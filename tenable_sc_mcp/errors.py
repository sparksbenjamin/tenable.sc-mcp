"""Error types and the machine-readable error contract every tool returns.

A failure is never a bare traceback: each one serialises to

    {"ok": false,
     "error": {"code": "...", "message": "...", ...},
     "hint": "...",
     "example": {...}          # when the caller can retry correctly
     "did_you_mean": [...]}    # when a name did not resolve

`code` values are stable strings a client can branch on:

    unknown_tool        the MCP tool name does not exist      (lists every tool)
    unknown_operation   the catalog operation id does not exist (lists matches)
    unknown_resource    the resource family does not exist
    invalid_argument    a parameter was missing or malformed   (returns example)
    api_error           Tenable.sc answered with error_code != 0
    http_error          Tenable.sc answered with a bad HTTP status
    transport_error     the request never completed
    read_only           a mutation was blocked by SC_READ_ONLY
    config_error        the server is misconfigured
"""

from __future__ import annotations

from typing import Any


class SCError(Exception):
    """Base class for every anticipated failure."""

    code = "error"
    http_status: int | None = None

    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(message)
        self.message = message
        self.details = {k: v for k, v in details.items() if v is not None}
        # Promote transport metadata to attributes so callers can branch on it.
        if "http_status" in self.details:
            self.http_status = self.details["http_status"]

    def to_payload(self) -> dict[str, Any]:
        err: dict[str, Any] = {"code": self.code, "message": self.message}
        err.update(self.details)
        return {"ok": False, "error": err}


class UnknownToolError(SCError):
    """The caller asked for an MCP tool that does not exist."""

    code = "unknown_tool"


class UnknownOperationError(SCError):
    """The caller named a catalog operation that does not exist."""

    code = "unknown_operation"


class UnknownResourceError(SCError):
    """The caller named an unsupported resource family."""

    code = "unknown_resource"


class InvalidArgumentError(SCError):
    """A parameter was missing, malformed, or contradictory."""

    code = "invalid_argument"


class APIError(SCError):
    """Tenable.sc returned error_code != 0 (it often does so with HTTP 200)."""

    code = "api_error"

    def __init__(
        self,
        message: str,
        *,
        sc_error_code: int | None = None,
        sc_error_msg: str | None = None,
        warnings: list[Any] | None = None,
        http_status: int | None = None,
        **details: Any,
    ) -> None:
        super().__init__(
            message,
            sc_error_code=sc_error_code,
            sc_error_msg=sc_error_msg,
            warnings=warnings or None,
            http_status=http_status,
            **details,
        )
        self.sc_error_code = sc_error_code


class HTTPError(SCError):
    """Tenable.sc returned a non-2xx HTTP status."""

    code = "http_error"


class TransportError(SCError):
    """The request never completed (DNS, TLS, timeout, connection reset)."""

    code = "transport_error"


class ConfirmationRequiredError(SCError):
    """A destructive call was refused because confirm=True was not set."""

    code = "confirmation_required"


class ReadOnlyError(SCError):
    """A mutating call was blocked because SC_READ_ONLY is enabled."""

    code = "read_only"


class ConfigError(SCError):
    """The server itself is misconfigured."""

    code = "config_error"


# SC error codes that deserve their own hint, verified against SC 5.x behaviour.
SC_ERROR_HINTS: dict[int, str] = {
    10: (
        "SC answered 'Resource is not supported' (error 10). The endpoint does not "
        "exist on this build, or the path is malformed — a doubled /rest/rest/ "
        "prefix produces exactly this. Check the operation id with tsc_help."
    ),
    12: (
        "SC answered 'invalid token' (error 12). The session token expired or the "
        "wrong header was sent; the server re-authenticates automatically, so a "
        "repeat means the credentials or the SC session cap is the problem."
    ),
    13: "SC answered 'insufficient permissions' (error 13). Use an account with the required role.",
    14: (
        "SC answered 'invalid parameters' (error 14). Compare the body against "
        "tsc_help(operation) before retrying."
    ),
    74: (
        "SC answered 'Login denied' (error 74). The account is locked, the "
        "password rotated, or the organization's LDAP backend is rejecting binds — "
        "this is not a code bug. Stop retrying: repeated failures lock the account."
    ),
    146: (
        "SC rejected a filter (error 146). The message lists the valid filters for "
        "this data type and tool — copy them from there."
    ),
}
