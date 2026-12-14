"""A small, real Tenable.sc REST emulator served over TLS.

Tests drive the MCP server against this, so the client under test performs a
real login, real cookie handling, real TLS verification (against a generated
CA) and real JSON envelope parsing. Nothing is mocked inside the client.

Usage:
    with FakeSecurityCenter() as sc:
        sc.base_url          # https://127.0.0.1:<port>
        sc.ca_bundle         # path to the generated root certificate
        sc.requests          # [{"method","path","query","body","headers"}]
"""

from __future__ import annotations

import json
import re
import ssl
import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

Handler = Callable[["Request"], "Response"]


@dataclass
class Request:
    method: str
    path: str  # without the /rest prefix
    query: dict[str, list[str]]
    body: Any
    headers: dict[str, str]
    raw_body: bytes = b""

    def q(self, name: str, default: Any = None) -> Any:
        values = self.query.get(name)
        return values[-1] if values else default


@dataclass
class Response:
    status: int = 200
    body: Any = None
    content: bytes | None = None
    content_type: str = "application/json"
    headers: dict[str, str] = field(default_factory=dict)

    def render(self) -> tuple[int, bytes, dict[str, str]]:
        if self.content is not None:
            payload = self.content
        else:
            payload = json.dumps(self.body if self.body is not None else {}).encode()
        headers = {"Content-Type": self.content_type, **self.headers}
        return self.status, payload, headers


def envelope(
    response: Any, error_code: int = 0, error_msg: str = "", warnings: list[Any] | None = None
) -> dict[str, Any]:
    return {
        "type": "regular",
        "response": response,
        "error_code": error_code,
        "error_msg": error_msg,
        "warnings": warnings or [],
        "timestamp": 1765000000,
    }


SCANS = [
    {
        "id": "1",
        "name": "Weekly External",
        "description": "",
        "status": "0",
        "repository": {"id": "1", "name": "Default"},
        "schedule": {"id": "1"},
        "type": "policy",
        "createdTime": "1700000000",
        "modifiedTime": "1700000100",
    },
    {
        "id": "2",
        "name": "Weekly Internal",
        "description": "",
        "status": "0",
        "repository": {"id": "1", "name": "Default"},
        "schedule": {"id": "0"},
        "type": "policy",
        "createdTime": "1700000200",
        "modifiedTime": "1700000300",
    },
]

SCAN_RESULTS = {
    "usable": [
        {
            "id": "88",
            "name": "Weekly External",
            "status": "Completed",
            "downloadAvailable": "true",
            "scan": {"id": "1"},
            "job": {"id": "9"},
            "repository": {"id": "1", "name": "Default"},
            "startTime": "1700000000",
            "finishTime": "1700003600",
            "totalIPs": "120",
            "scannedIPs": "120",
        },
    ],
    "manageable": [
        {
            "id": "89",
            "name": "Weekly Internal",
            "status": "Running",
            "downloadAvailable": "false",
            "scan": {"id": "2"},
            "job": {"id": "10"},
            "repository": {"id": "1", "name": "Default"},
            "startTime": "1700004000",
        },
    ],
}

ANALYSIS_ROWS = [
    {"ip": "10.0.0.5", "severity": "4", "pluginID": "19506", "count": "3"},
    {"ip": "10.0.0.6", "severity": "4", "pluginID": "19506", "count": "1"},
    {"ip": "10.0.0.7", "severity": "2", "pluginID": "10107", "count": "8"},
]

USERS = [
    {
        "id": "1",
        "username": "head",
        "firstname": "Security",
        "lastname": "Manager",
        "role": {"id": "1", "name": "Administrator"},
        "email": "head@example.com",
    },
    {
        "id": "7",
        "username": "svc_mcp",
        "firstname": "MCP",
        "lastname": "Service",
        "role": {"id": "5", "name": "Security Analyst"},
        "email": "svc@example.com",
    },
]

ASSETS = [
    {
        "id": "4",
        "name": "PCI hosts",
        "type": "static",
        # SC stores tags as a comma-separated string on the asset record
        "tags": "prod,pci",
        "typeFields": {"definedIPs": "10.0.0.5,10.0.0.6"},
        "createdTime": "1700000000",
    },
]

REPOSITORIES = [
    {
        "id": "1",
        "name": "Default",
        "description": "",
        "type": "local",
        "dataFormat": "IPv4",
        "running": "true",
        "totalSpace": "100",
        "usedSpace": "42",
    },
]

VALID_FILTERS = (
    "repository, port, pluginID, familyID, pluginOutput, lastSeen, "
    "lastMitigated, severity, protocol, pluginName, exploitAvailable"
)


class FakeSecurityCenter:
    def __init__(self, *, auth: str = "both") -> None:
        self.auth = auth
        self.requests: list[Request] = []
        self.routes: list[tuple[str, re.Pattern[str], Handler]] = []
        self.tokens: set[str] = set()
        self.fail_next: list[tuple[str, int]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.tmp = Path(__file__).parent / ".certs"
        self.tmp.mkdir(exist_ok=True)
        self.cert = self.tmp / "server.crt"
        self.key = self.tmp / "server.key"
        self.ca_bundle = self.cert
        self.base_url = ""
        self._install_defaults()

    # -------------------------------------------------------------- lifecycle

    def __enter__(self) -> FakeSecurityCenter:
        self._ensure_cert()
        handler = self._make_handler()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, self.key)
        self._server.socket = ctx.wrap_socket(self._server.socket, server_side=True)
        port = self._server.server_address[1]
        self.base_url = f"https://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._thread:
            self._thread.join(timeout=5)

    def _ensure_cert(self) -> None:
        if self.cert.exists() and self.key.exists():
            return
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(self.key),
                "-out",
                str(self.cert),
                "-days",
                "2",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1,DNS:localhost",
            ],
            check=True,
            capture_output=True,
        )

    # ---------------------------------------------------------------- routing

    def route(self, method: str, pattern: str, handler: Handler) -> None:
        self.routes.append((method.upper(), re.compile(f"^{pattern}$"), handler))

    def _dispatch(self, request: Request) -> Response:
        if request.path == "token" and request.method == "POST":
            return self._token(request)
        if not self._authorized(request):
            return Response(body=envelope("", 12, "invalid token"), status=401)
        for method, pattern, handler in self.routes:
            if method == request.method and pattern.match(request.path):
                return handler(request)
        return Response(
            body=envelope("", 10, "Resource is not supported."),
            status=200,
        )

    def _authorized(self, request: Request) -> bool:
        api_key = request.headers.get("x-apikey", "")
        if self.auth in ("both", "apikey") and "accessKey=accesskey-test" in api_key:
            return "secretKey=secretkey-test" in api_key
        token = request.headers.get("x-securitycenter", "")
        if self.auth in ("both", "session") and token in self.tokens:
            return True
        return False

    def _token(self, request: Request) -> Response:
        body = request.body or {}
        if body.get("username") != "sc_user" or body.get("password") != "sc_pass":
            return Response(body=envelope("", 74, "Login denied"))
        token = str(1000 + len(self.tokens))
        self.tokens.add(token)
        # SC sets TNS_SESSIONID twice; the last value wins.
        cookies = [
            {"Set-Cookie": "TNS_SESSIONID=first-ignored; path=/"},
        ]
        response = Response(body=envelope({"token": token, "releaseSession": False}))
        response.headers["Set-Cookie"] = "TNS_SESSIONID=first-ignored; path=/"
        # http.server can only send one Set-Cookie through this dict; the
        # duplicate-value case is covered in the unit tests instead.
        _ = cookies
        return response

    def _make_handler(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:  # silence test output
                return

            def _handle(self, method: str) -> None:
                parsed = urlparse(self.path)
                path = parsed.path
                if path.startswith("/rest/"):
                    path = path[len("/rest/") :]
                elif path == "/rest":
                    path = ""
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                body: Any = None
                content_type = self.headers.get("Content-Type", "")
                if raw and "json" in content_type:
                    try:
                        body = json.loads(raw)
                    except json.JSONDecodeError:
                        body = None
                request = Request(
                    method=method,
                    path=path.lstrip("/"),
                    query=parse_qs(parsed.query, keep_blank_values=True),
                    body=body,
                    headers={k.lower(): v for k, v in self.headers.items()},
                    raw_body=raw,
                )
                fake.requests.append(request)

                for trigger_method, status in list(fake.fail_next):
                    if trigger_method.upper() == method:
                        fake.fail_next.remove((trigger_method, status))
                        payload = b'{"error": "injected"}'
                        self.send_response(status)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                        return

                response = fake._dispatch(request)
                status, payload, headers = response.render()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_PATCH(self) -> None:
                self._handle("PATCH")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

        return Handler

    # --------------------------------------------------------------- defaults

    def _install_defaults(self) -> None:
        self.route("GET", "currentUser", self._current_user)
        self.route("GET", "status", lambda r: Response(body=envelope({"status": "ready"})))
        self.route(
            "GET",
            "system",
            lambda r: Response(
                body=envelope(
                    {
                        "version": "6.5.0",
                        "buildID": "6.5.0.0",
                        "releaseID": "20251204123456",
                        "pluginSet": "202612041234",
                        "licenseStatus": "Licensed",
                        "licensedIPs": "5000",
                        "licensedHosts": "5000",
                        "apiVersion": "1.0",
                    }
                )
            ),
        )
        self.route(
            "GET",
            r"v1/license",
            lambda r: Response(
                body=envelope(
                    {
                        "status": "Licensed",
                        "type": "Perpetual",
                        "ips": "5000",
                    }
                )
            ),
        )
        self.route("GET", "scan", self._scan_list)
        self.route("POST", "scan", self._scan_create)
        self.route("GET", r"scan/\d+", self._scan_get)
        self.route("PATCH", r"scan/\d+", self._scan_patch)
        self.route("DELETE", r"scan/\d+", lambda r: Response(body=envelope("")))
        self.route("POST", r"scan/\d+/launch", self._scan_launch)
        self.route("POST", r"scan/\d+/copy", lambda r: Response(body=envelope({"id": "3"})))
        self.route("GET", "scanResult", lambda r: Response(body=envelope(SCAN_RESULTS)))
        self.route("GET", r"scanResult/\d+", self._scan_result_get)
        self.route("POST", r"scanResult/\d+/download", self._scan_result_download)
        self.route("POST", r"scanResult/\d+/stop", lambda r: Response(body=envelope({})))
        self.route("POST", r"scanResult/\d+/email", lambda r: Response(body=envelope({})))
        self.route("POST", r"report/\d+/send", lambda r: Response(body=envelope({})))
        self.route("DELETE", r"query/\d+", lambda r: Response(body=envelope("")))
        self.route("POST", "scanResult/import", lambda r: Response(body=envelope("")))
        self.route("POST", "analysis", self._analysis)
        self.route("POST", "analysis/download", self._analysis_download)
        self.route("POST", "hosts/search", self._hosts_search)
        self.route("GET", r"hosts/\d+/acr", lambda r: Response(body=envelope({"acrScore": "8.0"})))
        self.route(
            "GET",
            "asset",
            lambda r: Response(body=envelope({"usable": ASSETS, "manageable": ASSETS})),
        )
        self.route("GET", r"asset/\d+", self._asset_get)
        self.route("PATCH", r"asset/\d+", self._asset_patch)
        self.route(
            "GET", "asset/tag", lambda r: Response(body=envelope(["prod", "pci", "staging"]))
        )
        self.route("GET", "user", lambda r: Response(body=envelope(USERS)))
        self.route("GET", r"user/\d+", lambda r: Response(body=envelope(USERS[1])))
        self.route("GET", "repository", lambda r: Response(body=envelope(REPOSITORIES)))
        self.route("GET", r"repository/\d+", lambda r: Response(body=envelope(REPOSITORIES[0])))
        self.route("POST", r"repository/\d+/recastRiskRule", lambda r: Response(body=envelope({})))
        self.route("POST", r"recastRiskRule/apply", lambda r: Response(body=envelope({})))
        self.route("POST", r"acceptRiskRule/apply", lambda r: Response(body=envelope({})))
        self.route(
            "GET",
            "report",
            lambda r: Response(
                body=envelope([{"id": "31", "name": "Monthly PCI", "status": "Completed"}])
            ),
        )
        self.route("POST", r"report/\d+/download", self._report_download)
        self.route("POST", r"report/\d+/email", lambda r: Response(body=envelope({})))
        self.route(
            "POST", r"reportDefinition/\d+/launch", lambda r: Response(body=envelope({"id": "31"}))
        )
        self.route(
            "POST",
            r"dashboard/\d+/export",
            lambda r: Response(content=b'{"name": "dash"}', content_type="application/json"),
        )
        self.route(
            "POST",
            r"policy/\d+/export",
            lambda r: Response(content=b"<policy/>", content_type="text/xml"),
        )
        self.route("POST", "bulk", self._bulk)
        self.route("POST", "file/upload", self._file_upload)
        self.route("POST", r"feed/\w+/update", lambda r: Response(body=envelope({"id": "500"})))
        self.route("POST", r"feed/\w+/process", lambda r: Response(body=envelope({"id": "501"})))
        self.route("GET", "system/logFiles", lambda r: Response(body=envelope(["nessusd.log"])))
        self.route("POST", "system/diagnostics/generate", lambda r: Response(body=envelope({})))
        self.route(
            "POST",
            "system/diagnostics/download",
            lambda r: Response(
                content=b"diagnostics-bytes", content_type="application/octet-stream"
            ),
        )
        self.route(
            "GET",
            "report/image",
            lambda r: Response(body=envelope([{"id": "1", "name": "logo.png"}])),
        )
        self.route(
            "GET",
            r"arcTemplate/\d+/image",
            lambda r: Response(content=b"\x89PNG\r\n\x1a\n", content_type="image/png"),
        )
        self.route("GET", r"error/(\d+)", self._sc_error)
        self.route("GET", r"http-error/(\d+)", self._http_error)
        self.route("POST", "slow", self._slow)
        self.route(
            "GET",
            "job/9",
            lambda r: Response(
                body=envelope({"id": "9", "status": "Running", "name": "Weekly External"})
            ),
        )

    # -------------------------------------------------------------- handlers

    def _current_user(self, request: Request) -> Response:
        return Response(body=envelope(USERS[1]))

    def _scan_list(self, request: Request) -> Response:
        fields = request.q("fields")
        rows = SCANS
        if fields:
            keep = [f.strip() for f in fields.split(",") if f.strip()]
            rows = [{k: row.get(k) for k in keep if k in row} for row in SCANS]
        return Response(body=envelope(rows))

    def _scan_get(self, request: Request) -> Response:
        scan_id = request.path.rsplit("/", 1)[-1]
        for scan in SCANS:
            if scan["id"] == scan_id:
                return Response(body=envelope(scan))
        return Response(body=envelope("", 14, "Invalid parameters"))

    def _scan_create(self, request: Request) -> Response:
        if not (request.body or {}).get("name"):
            return Response(body=envelope("", 14, "Invalid parameters: name is required"))
        return Response(body=envelope({"id": "3", **request.body}))

    def _scan_patch(self, request: Request) -> Response:
        scan_id = request.path.rsplit("/", 1)[-1]
        merged = {"id": scan_id}
        merged.update(request.body or {})
        return Response(body=envelope(merged))

    def _scan_launch(self, request: Request) -> Response:
        return Response(
            body=envelope(
                {
                    "scanResult": {"id": "90"},
                    "job": {"id": "11"},
                    "warnings": [],
                }
            )
        )

    def _scan_result_get(self, request: Request) -> Response:
        result_id = request.path.rsplit("/", 1)[-1]
        for group in SCAN_RESULTS.values():
            for row in group:
                if row["id"] == result_id:
                    return Response(body=envelope(row))
        return Response(body=envelope("", 14, "Invalid parameters"))

    def _scan_result_download(self, request: Request) -> Response:
        download_type = (request.body or {}).get("downloadType", "v2")
        if download_type not in ("v2", "scap1_2", "oval", "diagnostic"):
            return Response(body=envelope("", 14, "Invalid downloadType"))
        return Response(
            content=b"PK\x03\x04nessus-bytes",
            content_type="application/octet-stream",
        )

    def _analysis(self, request: Request) -> Response:
        body = request.body or {}
        query = body.get("query") or {}
        filters = query.get("filters") or []
        for entry in filters:
            name = entry.get("filterName") if isinstance(entry, dict) else None
            if name and name not in VALID_FILTERS and not name.startswith("sc_mcp_probe"):
                return Response(
                    body=envelope(
                        "",
                        146,
                        f"Invalid parameters specified for {body.get('type')} query. "
                        f"The filter '{name}' is invalid (valid filters: {VALID_FILTERS}).",
                    )
                )
            if name and name.startswith("sc_mcp_probe"):
                return Response(
                    body=envelope(
                        "",
                        146,
                        f"Invalid parameters specified for {body.get('type')} query. "
                        f"The filter '{name}' is invalid (valid filters: {VALID_FILTERS}).",
                    )
                )
        start = int(query.get("startOffset") or 0)
        end = int(query.get("endOffset") or 100)
        severity = None
        for entry in filters:
            if entry.get("filterName") == "severity":
                severity = entry.get("value")
        rows = ANALYSIS_ROWS
        if severity:
            rows = [row for row in rows if row["severity"] == str(severity)]
        page = rows[start:end]
        return Response(
            body=envelope(
                {
                    "results": page,
                    "totalRecords": len(rows),
                    "returnedRecords": len(page),
                }
            )
        )

    def _analysis_download(self, request: Request) -> Response:
        fmt = (request.body or {}).get("format", "csv")
        return Response(
            content=b"ip,severity\n10.0.0.5,4\n",
            content_type="text/csv" if fmt == "csv" else "application/octet-stream",
        )

    def _hosts_search(self, request: Request) -> Response:
        body = request.body or {}
        filters = body.get("filters")
        if filters is not None and not (isinstance(filters, dict) and "and" in filters):
            return Response(
                body=envelope(
                    "", 14, "Invalid parameters: filters must be {'and': [{'property',...}]}"
                )
            )
        rows = [
            {"ipAddress": "10.0.0.5", "acr": {"score": "9"}, "aes": {"score": "496"}},
            {"ipAddress": "10.0.0.6", "acr": {"score": "4"}, "aes": {"score": "120"}},
        ]
        if isinstance(filters, dict):
            for clause in filters.get("and", []):
                if clause.get("property") == "assetCriticalityRating":
                    low, _, high = str(clause.get("value", "1-10")).partition("-")
                    rows = [
                        row
                        for row in rows
                        if int(low or 1) <= int(row["acr"]["score"]) <= int(high or 10)
                    ]
        start = int(body.get("startOffset") or 0)
        end = int(body.get("endOffset") or 50)
        page = rows[start:end]
        return Response(
            body=envelope(
                {
                    "totalRecords": str(len(rows)),
                    "returnedRecords": len(page),
                    "startOffset": str(start),
                    "endOffset": str(end),
                    "results": page,
                }
            )
        )

    def _asset_get(self, request: Request) -> Response:
        return Response(body=envelope(ASSETS[0]))

    def _asset_patch(self, request: Request) -> Response:
        merged = dict(ASSETS[0])
        merged.update(request.body or {})
        return Response(body=envelope(merged))

    def _report_download(self, request: Request) -> Response:
        return Response(content=b"%PDF-1.4 fake", content_type="application/pdf")

    def _bulk(self, request: Request) -> Response:
        ops = (request.body or {}).get("operations")
        if not isinstance(ops, list) or not ops:
            return Response(body=envelope("", 14, "Invalid parameters"))
        return Response(body=envelope([{"type": "regular", "response": {"ok": True}} for _ in ops]))

    def _file_upload(self, request: Request) -> Response:
        if b"Filedata" not in request.raw_body:
            return Response(body=envelope("", 14, "missing Filedata part"))
        return Response(body=envelope({"filename": "uploaded-token-1"}))

    def _sc_error(self, request: Request) -> Response:
        code = int(request.path.rsplit("/", 1)[-1])
        return Response(body=envelope("", code, f"simulated error {code}"))

    def _http_error(self, request: Request) -> Response:
        status = int(request.path.rsplit("/", 1)[-1])
        return Response(
            status=status, content=b"<html>bad gateway</html>", content_type="text/html"
        )

    def _slow(self, request: Request) -> Response:
        import time

        time.sleep(1.5)
        return Response(body=envelope({"done": True}))

    # -------------------------------------------------------------- helpers

    def find_requests(self, method: str, path: str) -> list[Request]:
        return [r for r in self.requests if r.method == method and r.path == path]
