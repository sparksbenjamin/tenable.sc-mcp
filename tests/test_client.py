"""Client behaviour: auth modes, envelope errors, retries, guards, downloads."""

from __future__ import annotations

import pytest

from tenable_sc_mcp.client import SCClient, _last_cookie
from tenable_sc_mcp.errors import APIError, HTTPError, ReadOnlyError, TransportError


def test_last_cookie_takes_the_final_value():
    headers = [
        "TNS_SESSIONID=first; path=/",
        "TNS_SESSIONID=second; path=/; secure",
        "other=1; path=/",
    ]
    assert _last_cookie(headers, "TNS_SESSIONID") == "second"
    assert _last_cookie([], "TNS_SESSIONID") is None


async def test_api_key_mode_never_creates_a_session(sc, settings):
    client = SCClient(settings)
    resp = await client.request("GET", "currentUser", mutate=False)
    assert resp.status == 200
    assert client._token is None
    keys = sc.find_requests("GET", "currentUser")
    assert keys[-1].headers["x-apikey"].startswith("accessKey=accesskey-test")
    await client.aclose()


async def test_session_mode_logs_in_and_replays_both_headers(sc, session_settings):
    client = SCClient(session_settings)
    resp = await client.request("GET", "currentUser", mutate=False)
    assert resp.status == 200
    assert client._token is not None
    assert client._session_id is not None
    login = sc.find_requests("POST", "token")[-1]
    assert login.body == {"username": "sc_user", "password": "sc_pass", "releaseSession": False}
    authed = sc.find_requests("GET", "currentUser")[-1]
    assert authed.headers["x-securitycenter"] == client._token
    assert authed.headers["tns_sessionid"] == client._session_id
    await client.aclose()


async def test_session_mode_reauthenticates_once_on_401(sc, session_settings):
    client = SCClient(session_settings)
    await client.request("GET", "currentUser", mutate=False)
    stale = client._token
    client._token = "stale-token"  # simulate expiry
    resp = await client.request("GET", "currentUser", mutate=False)
    assert resp.status == 200
    assert client._token != stale
    logins = sc.find_requests("POST", "token")
    assert len(logins) >= 2
    await client.aclose()


async def test_api_error_envelope_raises_with_code_and_hint(sc, settings):
    client = SCClient(settings)
    with pytest.raises(APIError) as excinfo:
        await client.request("GET", "error/146", mutate=False)
    error = excinfo.value
    assert error.sc_error_code == 146
    assert "146" in error.message
    assert "filter" in (error.details.get("hint") or "").lower()
    await client.aclose()


async def test_http_error_is_not_mistaken_for_success(sc, settings):
    client = SCClient(settings)
    with pytest.raises(HTTPError) as excinfo:
        await client.request("GET", "http-error/500", mutate=False)
    assert excinfo.value.http_status == 500
    assert "bad gateway" in str(excinfo.value.details.get("body", ""))
    await client.aclose()


async def test_unknown_resource_returns_sc_error_code_10(sc, settings):
    """SC answers an unknown path with HTTP 200 + error_code 10."""
    client = SCClient(settings)
    with pytest.raises(APIError) as excinfo:
        await client.request("GET", "does-not-exist", mutate=False)
    assert excinfo.value.sc_error_code == 10
    assert "not supported" in excinfo.value.message
    await client.aclose()


async def test_read_only_blocks_mutations_before_sending(sc, settings):
    from dataclasses import replace

    read_only = replace(settings, read_only=True)
    client = SCClient(read_only)
    sent_before = len(sc.requests)
    with pytest.raises(ReadOnlyError):
        await client.request("POST", "scan/1/launch")
    assert len(sc.requests) == sent_before
    # reads are still allowed
    await client.request("GET", "scan", mutate=False)
    await client.aclose()


async def test_retry_on_503_then_success(sc, settings):
    sc.fail_next.append(("GET", 503))
    client = SCClient(settings)
    resp = await client.request("GET", "scan", mutate=False)
    assert resp.status == 200
    await client.aclose()


async def test_post_is_not_retried_on_5xx(sc, settings):
    sc.fail_next.append(("POST", 503))
    client = SCClient(settings)
    with pytest.raises(HTTPError):
        await client.request("POST", "scan/1/launch", json={})
    # exactly one attempt reached the server for this call
    assert len([r for r in sc.requests if r.path == "scan/1/launch"]) == 1
    await client.aclose()


async def test_download_returns_bytes(sc, settings):
    client = SCClient(settings)
    resp = await client.download("POST", "scanResult/88/download", json={"downloadType": "v2"})
    assert resp.content and resp.content.startswith(b"PK")
    assert resp.content_type == "application/octet-stream"
    await client.aclose()


async def test_multipart_upload_sends_filedata(sc, settings):
    client = SCClient(settings)
    resp = await client.multipart("file/upload", {"f": ("policy.xml", b"<policy/>")})
    body = (resp.payload or {}).get("response") or {}
    assert body.get("filename") == "uploaded-token-1"
    upload = [r for r in sc.requests if r.path == "file/upload"][-1]
    assert b"Filedata" in upload.raw_body
    assert b"<policy/>" in upload.raw_body
    await client.aclose()


async def test_unreachable_host_raises_transport_error(settings):
    from dataclasses import replace

    dead = replace(settings, host="127.0.0.1", port=1, max_retries=0, timeout=2.0)
    client = SCClient(dead)
    with pytest.raises(TransportError) as excinfo:
        await client.request("GET", "scan", mutate=False)
    assert "did not complete" in excinfo.value.message
    await client.aclose()
