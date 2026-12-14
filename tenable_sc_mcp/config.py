"""Configuration: read and validate the environment once, at startup.

Two authentication modes are supported:

API keys (preferred, SC 5.13+):
    SC_ACCESS_KEY / SC_SECRET_KEY      ->  X-APIKey: accessKey=...; secretKey=...
    No session is created, so the SC concurrent-session cap cannot bite.

Username / password session:
    SC_USERNAME / SC_PASSWORD          ->  POST /rest/token, then
    X-SecurityCenter: <token> and TNS_SESSIONID: <cookie>, replayed per request.

Everything else is optional. Configuration is validated once with actionable
messages, because a misconfigured container otherwise fails deep inside the
first tool call where the cause is hard to see.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from urllib.parse import urlparse

from tenable_sc_mcp.errors import ConfigError


def _env(*names: str) -> str | None:
    for name in names:
        value = os.environ.get(name)
        if value is not None and value.strip() != "":
            return value.strip()
    return None


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    verify_ssl: bool
    ca_bundle: str | None
    access_key: str | None
    secret_key: str | None
    username: str | None
    password: str | None
    timeout: float
    download_timeout: float
    max_retries: int
    read_only: bool
    transport: str
    mcp_host: str
    mcp_port: int
    mcp_stateless: bool
    mcp_allowed_hosts: list[str] = field(default_factory=list)
    log_level: str = "INFO"

    @property
    def auth_mode(self) -> str:
        return "apikey" if self.access_key else "session"

    @property
    def base_url(self) -> str:
        return f"https://{self.host}:{self.port}/rest"

    @property
    def display_host(self) -> str:
        return f"{self.host}:{self.port}"

    def describe(self) -> str:
        return (
            f"SC {self.display_host} (auth={self.auth_mode}, "
            f"verify_ssl={self.verify_ssl}, read_only={self.read_only})"
        )


HOST_ALIASES = ("SC_HOST", "TENABLE_SC_HOST", "SC_URL", "TENABLE_HOST", "TIO_HOST")
USERNAME_ALIASES = ("SC_USERNAME", "TENABLE_SC_USERNAME", "SC_USER", "TENABLE_USERNAME")
PASSWORD_ALIASES = ("SC_PASSWORD", "TENABLE_SC_PASSWORD", "SC_PASS", "TENABLE_PASSWORD")
KEY_ALIASES = ("SC_ACCESS_KEY", "TENABLE_SC_ACCESS_KEY", "SC_ACCESSKEY", "TENABLE_ACCESS_KEY")
SECRET_ALIASES = ("SC_SECRET_KEY", "TENABLE_SC_SECRET_KEY", "SC_SECRETKEY", "TENABLE_SECRET_KEY")


def load_settings() -> Settings:
    raw_host = _env(*HOST_ALIASES)
    if not raw_host:
        raise ConfigError(
            "SC_HOST is required (for example https://securitycenter.example.com). "
            "Set SC_HOST plus either SC_ACCESS_KEY/SC_SECRET_KEY (API keys, "
            "preferred) or SC_USERNAME/SC_PASSWORD."
        )

    parsed = urlparse(raw_host if "://" in raw_host else f"https://{raw_host}")
    host = parsed.hostname or raw_host
    port = parsed.port or _int("SC_PORT", 443)
    if parsed.scheme and parsed.scheme != "https":
        raise ConfigError(
            f"SC_HOST must use https:// (or omit the scheme); got {parsed.scheme}://. "
            "Tenable.sc only speaks TLS on 443."
        )

    access_key = _env(*KEY_ALIASES)
    secret_key = _env(*SECRET_ALIASES)
    username = _env(*USERNAME_ALIASES)
    password = _env(*PASSWORD_ALIASES)

    if access_key and not secret_key:
        raise ConfigError("SC_ACCESS_KEY is set but SC_SECRET_KEY is missing.")
    if secret_key and not access_key:
        raise ConfigError("SC_SECRET_KEY is set but SC_ACCESS_KEY is missing.")
    if not access_key and not (username and password):
        raise ConfigError(
            "No credentials configured. Set SC_ACCESS_KEY + SC_SECRET_KEY "
            "(preferred: no session cap), or SC_USERNAME + SC_PASSWORD."
        )

    allowed = [
        h.strip() for h in (os.environ.get("MCP_ALLOWED_HOSTS") or "").split(",") if h.strip()
    ]

    return Settings(
        host=host,
        port=port,
        verify_ssl=_bool("SC_VERIFY_SSL", True),
        ca_bundle=_env("SC_CA_BUNDLE", "SSL_CERT_FILE"),
        access_key=access_key,
        secret_key=secret_key,
        username=username,
        password=password,
        timeout=float(_int("SC_TIMEOUT", 60)),
        download_timeout=float(_int("SC_DOWNLOAD_TIMEOUT", 300)),
        max_retries=_int("SC_MAX_RETRIES", 2),
        read_only=_bool("SC_READ_ONLY", False),
        transport=(_env("MCP_TRANSPORT") or "stdio").lower(),
        mcp_host=_env("MCP_HOST") or "0.0.0.0",
        mcp_port=_int("MCP_PORT", 8080),
        mcp_stateless=_bool("MCP_STATELESS", False),
        mcp_allowed_hosts=allowed,
        log_level=(_env("LOG_LEVEL") or "INFO").upper(),
    )
