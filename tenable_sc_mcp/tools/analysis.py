"""Analysis: the Tenable.sc query engine (POST /rest/analysis).

Analysis is where most real questions land ("show me critical findings on
internet-facing hosts"), and it is also the easiest place to lose an hour:
filters use their own dialect, offsets are paginated, and the valid `tool`
depends on the `dataType`. This module encodes all three.

Body shape (verified against pyTenable and Analysis.htm):

    {"type": "vuln",
     "sourceType": "cumulative",
     "query": {"tool": "vulndetails", "type": "vuln",
               "startOffset": 0, "endOffset": 100,
               "filters": [{"filterName": "severity", "operator": "=", "value": "4"}]},
     "sortField": "severity", "sortDir": "DESC"}

`startOffset`/`endOffset` live INSIDE `query` (pyTenable's paginated iterator,
which has run in production for years); the docs additionally show them at the
root for the download variant, so downloads send both.
"""

from __future__ import annotations

from typing import Any

from tenable_sc_mcp.dispatch import parse_filter_pairs
from tenable_sc_mcp.errors import APIError, InvalidArgumentError
from tenable_sc_mcp.render import render, render_binary
from tenable_sc_mcp.tools._base import AppContext, dumps, sc_tool

ANALYSIS_TOOLS: dict[str, list[str]] = {
    "vuln": [
        "vulndetails",
        "vulnipdetail",
        "vulnipsummary",
        "listvuln",
        "iplist",
        "listmailclients",
        "listservices",
        "listos",
        "listsoftware",
        "listsshservers",
        "listwebclients",
        "listwebservers",
        "sumasset",
        "sumcce",
        "sumcve",
        "sumdnsname",
        "sumfamily",
        "sumiavm",
        "sumid",
        "sumip",
        "summsbulletin",
        "sumport",
        "sumprotocol",
        "sumremediation",
        "sumseverity",
        "sumuserresponsibility",
        "sumclassa",
        "sumclassb",
        "sumclassc",
        "cceipdetail",
        "cveipdetail",
        "iavmipdetail",
        "trend",
        "sumwasurl",
        "wasvulndetail",
        "waslistvuln",
    ],
    "event": [
        "listdata",
        "sumasset",
        "sumclassa",
        "sumclassb",
        "sumclassc",
        "sumconns",
        "sumdate",
        "sumdstip",
        "sumevent",
        "sumevent2",
        "sumip",
        "sumport",
        "sumprotocol",
        "sumsrcip",
        "sumtime",
        "sumtype",
        "sumuser",
        "syslog",
        "timedist",
    ],
    "mobile": [
        "vulndetails",
        "listvuln",
        "sumdeviceid",
        "summdmuser",
        "summodel",
        "sumoscpe",
        "sumpluginid",
        "sumseverity",
    ],
    "scLog": ["scLog"],
}

SOURCE_TYPES: dict[str, list[str]] = {
    "vuln": ["cumulative", "patched", "individual"],
    "event": ["lce", "archive"],
    "mobile": ["cumulative", "mobile"],
    "scLog": ["cumulative"],
    "user": ["cumulative"],
}

DEFAULT_TOOL = {
    "vuln": "vulndetails",
    "event": "sumevent",
    "mobile": "vulndetails",
    "scLog": "scLog",
    "user": "vulndetails",
}

MAX_PAGE = 1000


def build_analysis_body(
    *,
    data_type: str,
    tool: str,
    filters: Any | None,
    limit: int,
    offset: int,
    sort: str | None = None,
    source_type: str | None = None,
    scan_id: int | None = None,
    lce_id: int | None = None,
    view: str | None = None,
    columns: list[str] | None = None,
    download: bool = False,
) -> dict:
    pairs = parse_filter_pairs(filters)
    query: dict[str, Any] = {
        "tool": tool,
        "type": data_type,
        "startOffset": int(offset),
        "endOffset": int(offset) + int(limit),
        "filters": [
            {"filterName": name, "operator": op, "value": value} for name, op, value in pairs
        ],
    }
    payload: dict[str, Any] = {"type": data_type, "query": query}

    if source_type:
        payload["sourceType"] = source_type
    if sort:
        field, _, direction = sort.partition(":")
        payload["sortField"] = field.strip()
        payload["sortDir"] = (direction or "asc").strip().upper()
    if columns:
        payload["columns"] = [{"name": name} for name in columns]

    if data_type == "vuln" and source_type == "individual":
        if scan_id is None:
            raise InvalidArgumentError(
                "scan_id is required when source_type='individual'",
                example={
                    "tool": "tsc_analyze",
                    "arguments": {
                        "data_type": "vuln",
                        "source_type": "individual",
                        "scan_id": 12,
                        "tool": "vulndetails",
                    },
                },
            )
        query["scanID"] = int(scan_id)
        query["view"] = view or "all"
    if data_type == "event" and source_type == "archive":
        if lce_id is None or not view:
            raise InvalidArgumentError(
                "lce_id and view are required when source_type='archive'",
                example={
                    "tool": "tsc_analyze",
                    "arguments": {
                        "data_type": "event",
                        "source_type": "archive",
                        "lce_id": 1,
                        "view": "all",
                    },
                },
            )
        payload["lceID"] = int(lce_id)
        payload["view"] = view

    if download:
        # Analysis.htm shows these at the root for /analysis/download.
        payload["startOffset"] = int(offset)
        payload["endOffset"] = int(offset) + int(limit)
    return payload


def _validate(
    data_type: str, tool: str | None, source_type: str | None, allow_unknown_tool: bool
) -> tuple[str, str | None]:
    dtype = (data_type or "vuln").strip()
    if dtype not in ANALYSIS_TOOLS:
        raise InvalidArgumentError(
            f"Unknown data_type {data_type!r}",
            expected=list(ANALYSIS_TOOLS),
            example={"tool": "tsc_analyze", "arguments": {"data_type": "vuln"}},
        )
    resolved_tool = tool or DEFAULT_TOOL[dtype]
    if not allow_unknown_tool and resolved_tool not in ANALYSIS_TOOLS[dtype]:
        raise InvalidArgumentError(
            f"tool {resolved_tool!r} is not a {dtype} analysis tool",
            valid_tools=ANALYSIS_TOOLS[dtype],
            hint="Pass allow_unknown_tool=True if this build supports a tool the "
            "catalog does not list yet.",
            example={
                "tool": "tsc_analyze",
                "arguments": {"data_type": dtype, "tool": ANALYSIS_TOOLS[dtype][0]},
            },
        )
    if source_type and source_type not in SOURCE_TYPES[dtype]:
        raise InvalidArgumentError(
            f"source_type {source_type!r} is not valid for {dtype}",
            valid_source_types=SOURCE_TYPES[dtype],
            example={
                "tool": "tsc_analyze",
                "arguments": {"data_type": dtype, "source_type": SOURCE_TYPES[dtype][0]},
            },
        )
    return resolved_tool, source_type


def register(mcp, ctx: AppContext) -> None:

    @sc_tool(mcp, "tsc_analyze", read_only=True)
    async def tsc_analyze(
        data_type: str = "vuln",
        tool: str | None = None,
        filters: str | list | dict | None = None,
        limit: int = 100,
        offset: int = 0,
        max_records: int = 200,
        sort: str | None = None,
        source_type: str | None = None,
        scan_id: int | None = None,
        lce_id: int | None = None,
        view: str | None = None,
        columns: str | None = None,
        allow_unknown_tool: bool = False,
    ) -> str:
        """Run a Tenable.sc analysis query (POST /rest/analysis).

        This is the main tool for "show me the vulnerabilities/events" questions.

        Args:
            data_type: vuln | event | mobile | scLog | user.
            tool: analysis tool for that data type. vuln defaults to vulndetails;
                aggregates are sumip (by host), sumseverity, sumport, sumpluginid,
                sumcve, sumfamily, sumremediation, trend, vulnipdetail, listvuln.
                events use listdata, sumevent, sumdstip, sumsrcip... Call
                tsc_analysis_filters(data_type, tool) to discover valid filters.
            filters: "name=value; name2~op~value" or a JSON array. Examples:
                "severity=4" (critical only), "severity~gte~3",
                "lastSeen~lt~604800" (seen in the last 7 days),
                "repository=1,2", "exploitAvailable=true",
                "pluginID=19506". Asset-list filtering needs SC's nested syntax:
                "asset~or~1,2".
            limit: page size per request (max 1000).
            offset: starting record offset.
            max_records: stop after this many records (default 200; use a larger
                value only when you need it — big result sets are expensive).
            sort: "field:asc" or "field:desc".
            source_type: vuln: cumulative|patched|individual; event: lce|archive;
                mobile: cumulative|mobile.
            scan_id: required with source_type=individual (a scan-result id).
            lce_id: required with event + source_type=archive.
            view: all|new|patched (individual) or the archive view name.
            columns: comma-separated extra columns to return.
            allow_unknown_tool: bypass the tool-name allowlist for newer builds.

        Examples:
            tsc_analyze(filters="severity=4", limit=50)
            tsc_analyze(tool="sumip", filters="severity~gte~3", sort="score:desc")
            tsc_analyze(data_type="event", tool="sumevent", filters="severity=3")
        """
        resolved_tool, source_type = _validate(data_type, tool, source_type, allow_unknown_tool)
        limit = max(1, min(int(limit), MAX_PAGE))
        max_records = max(1, int(max_records))
        column_list = [c.strip() for c in columns.split(",") if c.strip()] if columns else None

        collected: list[Any] = []
        total: int | None = None
        pages = 0
        cursor = max(0, int(offset))
        while len(collected) < max_records:
            page_size = min(limit, max_records - len(collected))
            body = build_analysis_body(
                data_type=data_type,
                tool=resolved_tool,
                filters=filters,
                limit=page_size,
                offset=cursor,
                sort=sort,
                source_type=source_type,
                scan_id=scan_id,
                lce_id=lce_id,
                view=view,
                columns=column_list,
            )
            resp = await ctx.client.request("POST", "analysis", json=body, mutate=False)
            pages += 1
            inner = (resp.payload or {}).get("response") or {}
            page = inner.get("results") or []
            if inner.get("totalRecords") is not None:
                total = int(inner["totalRecords"])
            collected.extend(page)
            if len(page) < page_size:
                break
            cursor += len(page)
            if total is not None and cursor >= total:
                break

        body_view = {
            "results": collected,
            "totalRecords": total if total is not None else len(collected),
        }
        return render(
            operation="analysis.run",
            body=body_view,
            method="POST",
            path="analysis",
            status=200,
            elapsed_ms=0,
            max_items=len(collected) or 1,
            extra_meta={
                "pages": pages,
                "data_type": data_type,
                "tool": resolved_tool,
                "source_type": source_type,
            },
        )

    @sc_tool(mcp, "tsc_analysis_download", read_only=True)
    async def tsc_analysis_download(
        data_type: str = "vuln",
        tool: str | None = None,
        filters: str | list | dict | None = None,
        export_format: str = "csv",
        source_type: str | None = None,
        scan_id: int | None = None,
        lce_id: int | None = None,
        view: str | None = None,
        limit: int = 1000,
        offset: int = 0,
        columns: str | None = None,
        as_text: bool = False,
    ) -> str:
        """Export an analysis to a file (POST /rest/analysis/download).

        Returns the file text when it is textual (CSV), otherwise base64.

        Args:
            data_type: vuln | event | mobile | scLog (user is NOT download-capable).
            tool: analysis tool (see tsc_analyze).
            filters: same filter syntax as tsc_analyze.
            export_format: csv | nessus | pdf (build-dependent; csv is safest).
            source_type / scan_id / lce_id / view: as in tsc_analyze.
            limit, offset: record window (inclusive start, exclusive end).
            columns: comma-separated columns to include.

        Example:
            tsc_analysis_download(filters="severity=4", export_format="csv")
        """
        fmt = (export_format or "csv").strip().lower()
        if fmt not in ("csv", "nessus", "pdf"):
            raise InvalidArgumentError(
                f"export_format {export_format!r} is not supported",
                expected=["csv", "nessus", "pdf"],
                example={"tool": "tsc_analysis_download", "arguments": {"export_format": "csv"}},
            )
        if data_type == "user":
            raise InvalidArgumentError(
                "data_type='user' cannot be downloaded: SC does not support it",
                example={"tool": "tsc_analysis_download", "arguments": {"data_type": "vuln"}},
            )
        resolved_tool, source_type = _validate(data_type, tool, source_type, False)
        column_list = [c.strip() for c in columns.split(",") if c.strip()] if columns else None
        body = build_analysis_body(
            data_type=data_type,
            tool=resolved_tool,
            filters=filters,
            limit=limit,
            offset=offset,
            source_type=source_type,
            scan_id=scan_id,
            lce_id=lce_id,
            view=view,
            columns=column_list,
            download=True,
        )
        body["format"] = fmt
        resp = await ctx.client.download("POST", "analysis/download", json=body)
        return render_binary(
            operation="analysis.download",
            content=resp.content or b"",
            content_type=resp.content_type,
            filename=f"analysis_{data_type}_{resolved_tool}.{fmt}",
            method="POST",
            path="analysis/download",
            elapsed_ms=resp.elapsed_ms,
            as_text=as_text,
        )

    @sc_tool(mcp, "tsc_analysis_filters", read_only=True)
    async def tsc_analysis_filters(data_type: str = "vuln", tool: str | None = None) -> str:
        """Ask SC which filters are valid for a data type + tool combination.

        SC answers a bogus filter with the authoritative list, so this tool sends
        one deliberately invalid filter and returns `valid_filters` parsed from
        the error. It is a read-only probe and changes nothing.

        Args:
            data_type: vuln | event | mobile | scLog | user.
            tool: analysis tool name (defaults per data type).

        Example:
            tsc_analysis_filters(data_type="vuln", tool="sumip")
        """
        resolved_tool, _ = _validate(data_type, tool, None, True)
        probe = f"sc_mcp_probe_{data_type}"
        body = {
            "type": data_type,
            "query": {
                "tool": resolved_tool,
                "type": data_type,
                "startOffset": 0,
                "endOffset": 1,
                "filters": [{"filterName": probe, "operator": "=", "value": "1"}],
            },
        }
        try:
            resp = await ctx.client.request("POST", "analysis", json=body, mutate=False)
            return dumps(
                {
                    "ok": True,
                    "data": {"valid_filters": None},
                    "note": "SC accepted the probe filter, so it could not enumerate filters; "
                    "this build does not validate filter names.",
                    "raw": render(
                        operation=None,
                        body=resp.payload,
                        method="POST",
                        path="analysis",
                        max_items=1,
                    ),
                }
            )
        except APIError as exc:  # the 146 error message IS the payload here
            message = str(exc)
            valid: list[str] = []
            marker = "valid filters:"
            if marker in message:
                tail = message.split(marker, 1)[1]
                tail = tail.split(")", 1)[0]
                valid = [
                    part.strip() for part in tail.replace("\n", " ").split(",") if part.strip()
                ]
            if not valid:
                raise
            return dumps(
                {
                    "ok": True,
                    "data": {
                        "data_type": data_type,
                        "tool": resolved_tool,
                        "valid_filters": valid,
                        "count": len(valid),
                    },
                    "example": {
                        "tool": "tsc_analyze",
                        "arguments": {
                            "data_type": data_type,
                            "tool": resolved_tool,
                            "filters": f"{valid[0]}=<value>",
                        },
                    },
                }
            )
