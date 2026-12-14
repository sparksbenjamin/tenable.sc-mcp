"""Shared fixtures: a live fake SecurityCenter and a configured server."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests.fake_sc import FakeSecurityCenter


@pytest.fixture(scope="session")
def sc() -> FakeSecurityCenter:
    with FakeSecurityCenter() as server:
        yield server


@pytest.fixture()
def settings(sc, monkeypatch):
    """Settings pointing at the fake SC using API-key auth."""
    env = {
        "SC_HOST": sc.base_url,
        "SC_ACCESS_KEY": "accesskey-test",
        "SC_SECRET_KEY": "secretkey-test",
        "SC_CA_BUNDLE": str(sc.ca_bundle),
        "SC_VERIFY_SSL": "true",
        "SC_TIMEOUT": "20",
        "MCP_TRANSPORT": "stdio",
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    from tenable_sc_mcp.config import load_settings

    return load_settings()


@pytest.fixture()
def session_settings(sc, monkeypatch):
    """Settings pointing at the fake SC using username/password session auth."""
    env = {
        "SC_HOST": sc.base_url,
        "SC_USERNAME": "sc_user",
        "SC_PASSWORD": "sc_pass",
        "SC_CA_BUNDLE": str(sc.ca_bundle),
        "SC_TIMEOUT": "20",
        "MCP_TRANSPORT": "stdio",
    }
    for key in ("SC_ACCESS_KEY", "SC_SECRET_KEY"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    from tenable_sc_mcp.config import load_settings

    return load_settings()


@pytest.fixture()
def server(settings):
    from tenable_sc_mcp.server import build_server

    return build_server(settings)


@pytest.fixture()
def anyio_backend():
    return "asyncio"


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _quiet_logs(monkeypatch):
    monkeypatch.setenv("LOG_LEVEL", os.environ.get("TEST_LOG_LEVEL", "WARNING"))
