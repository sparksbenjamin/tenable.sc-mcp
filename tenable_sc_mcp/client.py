"""Async Tenable.sc REST client.

Auth (see config.py):
  * API keys       — X-APIKey header on every request, no session, no cap.
  * Session        — POST /rest/token once, then X-SecurityCenter + TNS_SESSIONID
                     headers plus the cookie jar, re-authenticating once on 401/403.

Two behaviours are deliberate and documented because they are easy to get wrong:

1. SC reports most failures as HTTP 200 with `error_code != 0`. Every JSON
   response is inspected, so a "successful" HTTP call cannot smuggle an error
   into the tool result.
2. POST is not retried on 5xx or timeouts. Several SC endpoints (scanResult
   import, report launch) are non-idempotent; a blind retry creates duplicates,
   and a duplicate is not recoverable the way a missed call is.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx

from tenable_sc_mcp.config import Settings
from tenable_sc_mcp.errors import (
    SC_ERROR_HINTS,
    APIError,
    HTTPError,
    ReadOnlyError,
    TransportError,
)

logger = logging.getLogger(__name__)

IDEMPOTENT_METHODS = {"GET", "HEAD", "OPTIONS"}
RETRY_STATUSES = {429, 502, 503, 504}


@dataclass
class SCResponse:
    """One SC answer, already unwrapped from the transport."""

    method: str
    path: str
    status: int
    elapsed_ms: int
    payload: Any = None
    content: bytes | None = None
    content_type: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)
    pages: int = 1

    @property
    def request_url(self) -> str:
        return f"{self.method} /rest/{self.path.lstrip('/')}"


class SCClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._client: httpx.AsyncClient | None = None
        self._token: str | None = None
        self._session_id: str | None = None
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ setup

    def _build_client(self) -> httpx.AsyncClient:
        if self.settings.ca_bundle:
            verify: Any = ssl.create_default_context(cafile=self.settings.ca_bundle)
        elif self.settings.verify_ssl:
            verify = ssl.create_default_context()
        else:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            verify = ctx

        return httpx.AsyncClient(
            base_url=self.settings.base_url,
            verify=verify,
            timeout=httpx.Timeout(self.settings.timeout, connect=15.0),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "tenable-sc-mcp/2",
            },
            follow_redirects=False,
        )

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            async with self._lock:
                if self._client is None:
                    self._client = self._build_client()
        return self._client

    async def aclose(self) -> None:
        await self.logout()

    # ------------------------------------------------------------------- auth

    def _auth_headers(self) -> dict[str, str]:
        if self.settings.auth_mode == "apikey":
            return {
                "X-APIKey": (
                    f"accessKey={self.settings.access_key}; secretKey={self.settings.secret_key}"
                )
            }
        headers = {"X-SecurityCenter": str(self._token)}
        if self._session_id:
            # pyTenable replays this as a header; some load-balanced builds only
            # honour the header, others only the cookie. Sending both is safe.
            headers["TNS_SESSIONID"] = self._session_id
        return headers

    async def _login(self) -> None:
        """Create a session token.

        Must NOT call _ensure_client(): the caller (_ensure_auth/_reauth) already
        holds self._lock, and _ensure_client takes the same non-reentrant lock.
        """
        # A fresh client per login keeps a stale cookie jar from being replayed.
        if self._client is not None:
            await self._client.aclose()
        client = self._client = self._build_client()

        logger.info("Authenticating to Tenable.sc at %s", self.settings.display_host)
        try:
            resp = await client.post(
                "/token",
                json={
                    "username": self.settings.username,
                    "password": self.settings.password,
                    "releaseSession": False,
                },
            )
        except httpx.HTTPError as exc:
            raise TransportError(
                f"Could not reach Tenable.sc at {self.settings.base_url}: {exc}"
            ) from exc

        data = self._json_or_error(resp, "POST", "/token")
        if isinstance(data, dict) and data.get("error_code") not in (0, None):
            raise APIError(
                f"Tenable.sc login failed: {data.get('error_msg')}",
                sc_error_code=data.get("error_code"),
                sc_error_msg=str(data.get("error_msg") or ""),
                http_status=resp.status_code,
                hint=SC_ERROR_HINTS.get(int(data.get("error_code") or 0)),
            )

        body = (data or {}).get("response") or {}
        if body.get("releaseSession") is True:
            logger.warning("SC session cap reached — retrying with releaseSession=true")
            resp = await client.post(
                "/token",
                json={
                    "username": self.settings.username,
                    "password": self.settings.password,
                    "releaseSession": True,
                },
            )
            data = self._json_or_error(resp, "POST", "/token")
            body = (data or {}).get("response") or {}

        token = body.get("token")
        if token is None:
            raise APIError(
                "Tenable.sc login returned no token",
                sc_error_msg=str(data)[:400],
                http_status=resp.status_code,
            )
        self._token = str(token)
        last_session_id = _last_cookie(resp.headers.get_list("set-cookie"), "TNS_SESSIONID")
        if last_session_id:
            self._session_id = last_session_id
        logger.info("Session established with Tenable.sc")

    async def _ensure_auth(self) -> None:
        if self.settings.auth_mode == "apikey":
            await self._ensure_client()
            return
        if self._token:
            return
        async with self._lock:
            if not self._token:
                await self._login()

    async def _reauth(self) -> None:
        async with self._lock:
            self._token = None
            self._session_id = None
            await self._login()

    async def logout(self) -> None:
        if self.settings.auth_mode == "session" and self._client and self._token:
            try:
                await self._client.delete("/token", headers=self._auth_headers())
            except Exception as exc:  # pragma: no cover - shutdown best effort
                logger.debug("Logout failed (ignored): %s", exc)
        self._token = None
        self._session_id = None
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # -------------------------------------------------------------- transport

    def _json_or_error(self, resp: httpx.Response, method: str, path: str) -> Any:
        text = resp.text
        try:
            return resp.json()
        except ValueError as exc:
            raise HTTPError(
                f"Tenable.sc {method} /rest/{path.lstrip('/')} returned "
                f"{resp.status_code} with a non-JSON body",
                http_status=resp.status_code,
                body=text[:600],
            ) from exc

    def _check_envelope(self, data: Any, method: str, path: str, status: int) -> Any:
        """Raise when SC reports an error inside an HTTP 200 envelope."""
        if not isinstance(data, dict):
            return data
        code = data.get("error_code")
        if code in (None, 0, "0"):
            return data
        try:
            code_int = int(code)
        except (TypeError, ValueError):
            code_int = None
        msg = str(data.get("error_msg") or "").strip() or "no message"
        raise APIError(
            f"Tenable.sc {method} /rest/{path.lstrip('/')} failed: error_code={code} ({msg})",
            sc_error_code=code_int,
            sc_error_msg=msg,
            warnings=data.get("warnings") or None,
            http_status=status,
            hint=SC_ERROR_HINTS.get(code_int or -1),
            response=data.get("response")
            if isinstance(data.get("response"), (dict, list))
            else None,
        )

    def _guard_mutation(self, method: str, path: str) -> None:
        if self.settings.read_only and method not in IDEMPOTENT_METHODS:
            raise ReadOnlyError(
                f"SC_READ_ONLY is enabled: refusing {method} /rest/{path.lstrip('/')}",
                hint="Unset SC_READ_ONLY to allow mutations, or use a dry run to inspect the request.",
            )

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json: Any = None,
        raw: bool = False,
        timeout: float | None = None,
        mutate: bool | None = None,
    ) -> SCResponse:
        """Execute one SC request.

        raw=True keeps the body as bytes (downloads, exports).
        mutate forces the mutation guard on/off (SC reports some POSTs as reads).
        """
        method = method.upper()
        path = path.lstrip("/")
        is_mutation = (method not in IDEMPOTENT_METHODS) if mutate is None else mutate
        if is_mutation and self.settings.read_only:
            self._guard_mutation(method, path)

        if self.settings.auth_mode == "session":
            await self._ensure_auth()
        else:
            await self._ensure_client()

        attempts = 0
        while True:
            attempts += 1
            started = time.perf_counter()
            try:
                resp = await self._send(method, path, params, json, raw, timeout)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                retryable = method in IDEMPOTENT_METHODS or "connect" in str(exc).lower()
                if attempts <= self.settings.max_retries and retryable:
                    await asyncio.sleep(0.4 * attempts)
                    continue
                raise TransportError(
                    f"Tenable.sc {method} /rest/{path} did not complete: {exc}",
                    hint=(
                        "Check SC_HOST/SC_PORT reachability, TLS trust (SC_CA_BUNDLE) "
                        "and the request timeout (SC_TIMEOUT)."
                    ),
                ) from exc

            elapsed = int((time.perf_counter() - started) * 1000)

            if (
                resp.status_code in (401, 403)
                and self.settings.auth_mode == "session"
                and attempts == 1
            ):
                logger.warning(
                    "SC rejected the session token (%s) — re-authenticating", resp.status_code
                )
                await self._reauth()
                continue

            if resp.status_code in RETRY_STATUSES and attempts <= self.settings.max_retries:
                # A non-idempotent POST is sent exactly once: several SC endpoints
                # (scanResult import, report launch) create objects, and a retried
                # 503 could duplicate work. 429 means nothing ran, so it retries.
                retryable = method in IDEMPOTENT_METHODS or resp.status_code == 429
                if retryable:
                    await asyncio.sleep(0.5 * attempts)
                    continue

            if resp.status_code >= 400:
                raise HTTPError(
                    f"Tenable.sc {method} /rest/{path} returned HTTP {resp.status_code}",
                    http_status=resp.status_code,
                    body=resp.text[:800],
                )

            if raw:
                return SCResponse(
                    method=method,
                    path=path,
                    status=resp.status_code,
                    elapsed_ms=elapsed,
                    content=resp.content,
                    content_type=resp.headers.get("content-type", ""),
                    headers=dict(resp.headers),
                )

            data = self._json_or_error(resp, method, path)
            self._check_envelope(data, method, path, resp.status_code)
            return SCResponse(
                method=method,
                path=path,
                status=resp.status_code,
                elapsed_ms=elapsed,
                payload=data,
                headers=dict(resp.headers),
            )

    async def _send(
        self,
        method: str,
        path: str,
        params: Mapping[str, Any] | None,
        json: Any,
        raw: bool,
        timeout: float | None,
    ) -> httpx.Response:
        client = self._client
        assert client is not None
        headers = self._auth_headers()
        if raw:
            headers["Accept"] = "*/*"
        kwargs: dict[str, Any] = {"headers": headers}
        if params:
            kwargs["params"] = {k: v for k, v in params.items() if v is not None}
        if json is not None:
            kwargs["json"] = json
        if timeout is not None:
            kwargs["timeout"] = httpx.Timeout(timeout, connect=15.0)
        if method in IDEMPOTENT_METHODS:
            return await client.request(method, f"/{path}", **kwargs)
        return await client.request(method, f"/{path}", **kwargs)

    # ------------------------------------------------------------- convenience

    async def get_json(self, path: str, params: Mapping[str, Any] | None = None) -> SCResponse:
        return await self.request("GET", path, params=params, mutate=False)

    async def request_json(
        self, method: str, path: str, *, params=None, json=None, mutate=None
    ) -> SCResponse:
        return await self.request(method, path, params=params, json=json, mutate=mutate)

    async def download(
        self, method: str, path: str, *, json: Any = None, params: Mapping[str, Any] | None = None
    ) -> SCResponse:
        return await self.request(
            method,
            path,
            params=params,
            json=json,
            raw=True,
            timeout=self.settings.download_timeout,
        )

    async def multipart(
        self, path: str, files: dict[str, tuple[str, bytes]], *, field: str = "Filedata"
    ) -> SCResponse:
        """POST a file as multipart/form-data (SC expects the part named Filedata)."""
        await (
            self._ensure_auth()
        ) if self.settings.auth_mode == "session" else await self._ensure_client()
        client = self._client
        assert client is not None
        headers = self._auth_headers()
        headers.pop("Content-Type", None)
        filename, content = next(iter(files.values()))
        try:
            resp = await client.post(
                f"/{path.lstrip('/')}",
                files={field: (filename, content, "application/octet-stream")},
                headers=headers,
                timeout=httpx.Timeout(self.settings.download_timeout, connect=15.0),
            )
        except httpx.HTTPError as exc:
            raise TransportError(f"Upload to /rest/{path} did not complete: {exc}") from exc
        if resp.status_code >= 400:
            raise HTTPError(
                f"Upload to /rest/{path} returned HTTP {resp.status_code}",
                http_status=resp.status_code,
                body=resp.text[:600],
            )
        data = self._json_or_error(resp, "POST", path)
        self._check_envelope(data, "POST", path, resp.status_code)
        return SCResponse(
            method="POST",
            path=path,
            status=resp.status_code,
            elapsed_ms=0,
            payload=data,
            headers=dict(resp.headers),
        )


def _last_cookie(set_cookie_headers: list[str], name: str) -> str | None:
    """SC sets TNS_SESSIONID twice with different values; the LAST one wins.

    A cookie jar would do this implicitly, but the value is also replayed as a
    header for builds that only read it there, so it is captured explicitly.
    """
    value = None
    for header in set_cookie_headers:
        for part in header.split(","):
            piece = part.strip().split(";", 1)[0]
            if "=" not in piece:
                continue
            key, _, val = piece.partition("=")
            if key.strip() == name:
                value = val.strip()
    return value
