"""Workflow tools for scans, results, reports, exports, feeds and bulk actions.

Each tool here builds a payload the API actually documents (see the catalog's
`body` schema, extracted from the docs) instead of forwarding a free-form blob,
so a model that does not know SC's field names still produces a valid call.
"""

from __future__ import annotations

import json
from typing import Any

from tenable_sc_mcp.catalog import OPERATIONS_BY_ID
from tenable_sc_mcp.dispatch import build_path, example_call
from tenable_sc_mcp.errors import ConfirmationRequiredError, InvalidArgumentError
from tenable_sc_mcp.render import render, render_binary
from tenable_sc_mcp.tools._base import AppContext, dry_run_payload, sc_tool

DOWNLOAD_TYPES = ["v2", "scap1_2", "oval", "diagnostic"]
RESULT_ACTIONS = ["pause", "resume", "stop", "copy", "email"]
FEED_TYPES = ["sc", "active", "passive", "was", "tvdl"]
SYSTEM_TASKS = {
    "generate_diagnostics": "system.generate_diagnostics",
    "download_diagnostics": "system.download_diagnostics",
    "generate_debug_logs": "system.generate_debug_logs",
    "download_debug_logs": "system.download_debug_logs",
    "download_logs": "system.download_logs",
    "list_log_files": "system.list_log_files",
    "log_modules": "system.log_modules",
    "diagnostics_status": "system.diagnostics",
}


def _op(op_id: str) -> dict:
    op = OPERATIONS_BY_ID.get(op_id)
    if op is None:  # pragma: no cover - catalog is generated, this is a build error
        raise InvalidArgumentError(f"catalog is missing {op_id}")
    return op


def _id(value: Any, name: str = "id", op: dict | None = None) -> Any:
    if value in (None, ""):
        raise InvalidArgumentError(
            f"{name} is required",
            example=example_call(op) if op else {"tool": "tsc_call"},
        )
    return value


async def _call(
    ctx: AppContext, op: dict, *, path_params=None, query=None, body=None, max_items: int = 50
) -> str:
    path = build_path(op, path_params)
    params = {k: v for k, v in (query or {}).items() if v is not None}
    if op["method"] == "GET":
        resp = await ctx.client.request("GET", path, params=params or None, mutate=False)
    else:
        resp = await ctx.client.request(
            op["method"], path, params=params or None, json=body, mutate=op["mutating"]
        )
    return render(
        operation=op["id"],
        body=resp.payload,
        method=resp.method,
        path=resp.path,
        status=resp.status,
        elapsed_ms=resp.elapsed_ms,
        max_items=max_items,
    )


async def _download(
    ctx: AppContext, op: dict, *, path_params=None, body=None, filename: str, as_text: bool = False
) -> str:
    path = build_path(op, path_params)
    resp = await ctx.client.download(op["method"], path, json=body)
    return render_binary(
        operation=op["id"],
        content=resp.content or b"",
        content_type=resp.content_type,
        filename=filename,
        method=op["method"],
        path=resp.path,
        elapsed_ms=resp.elapsed_ms,
        as_text=as_text,
    )


def register(mcp, ctx: AppContext) -> None:

    # ------------------------------------------------------------------ scans

    @sc_tool(mcp, "tsc_scan_launch")
    async def tsc_scan_launch(
        scan_id: int | str,
        diagnostic_target: str | None = None,
        diagnostic_password: str | None = None,
        dry_run: bool = False,
    ) -> str:
        """Launch a scan definition now (POST /rest/scan/{id}/launch).

        The scan's own targets, policy and zone are used. Returns the created
        scan result id when SC provides one.

        Args:
            scan_id: scan-definition id (the "Scans" page, not the Jobs page).
            diagnostic_target: only for diagnostic scans — target host.
            diagnostic_password: only for diagnostic scans — target password.
            dry_run: show the request without launching.

        Example:
            tsc_scan_launch(scan_id=12)
        """
        op = _op("scan.launch")
        path_params = {"id": _id(scan_id, "scan_id", op)}
        body: dict[str, Any] = {}
        if diagnostic_target:
            body["diagnosticTarget"] = diagnostic_target
        if diagnostic_password:
            body["diagnosticPassword"] = diagnostic_password
        if dry_run:
            return dry_run_payload(
                operation=op["id"],
                method=op["method"],
                path=build_path(op, path_params),
                body=body or None,
                note="launching a scan creates a scan result; this dry run sent nothing",
            )
        return await _call(ctx, op, path_params=path_params, body=body or None)

    @sc_tool(mcp, "tsc_scan_copy")
    async def tsc_scan_copy(
        scan_id: int | str,
        name: str | None = None,
        target_user_id: int | None = None,
        dry_run: bool = False,
    ) -> str:
        """Clone a scan definition (POST /rest/scan/{id}/copy).

        Args:
            scan_id: scan-definition id to copy.
            name: name for the copy (SC defaults to "<original> copy").
            target_user_id: user id that should own the copy (requires permissions).
            dry_run: show the request without creating the copy.
        """
        op = _op("scan.copy")
        path_params = {"id": _id(scan_id, "scan_id", op)}
        body: dict[str, Any] = {}
        if name:
            body["name"] = name
        if target_user_id is not None:
            body["targetUser"] = {"id": int(target_user_id)}
        if dry_run:
            return dry_run_payload(
                operation=op["id"], method=op["method"], path=build_path(op, path_params), body=body
            )
        return await _call(ctx, op, path_params=path_params, body=body or None)

    @sc_tool(mcp, "tsc_job_kill")
    async def tsc_job_kill(job_id: int | str, confirm: bool = False) -> str:
        """Kill a running job (POST /rest/job/{id}/kill).

        Jobs are the scheduler's record of a run; scan results show the outcome.
        Killing a job can leave a partial scan result behind.

        Args:
            job_id: job id from tsc_list(resource="job").
            confirm: must be True — otherwise this returns a preview.
        """
        op = _op("job.kill")
        path_params = {"id": _id(job_id, "job_id", op)}
        if not confirm:
            raise ConfirmationRequiredError(
                f"Refusing to kill job {job_id} without confirm=True",
                would_send={
                    "method": op["method"],
                    "endpoint": f"/rest/{build_path(op, path_params).lstrip('/')}",
                },
                example={"tool": "tsc_job_kill", "arguments": {"job_id": job_id, "confirm": True}},
            )
        return await _call(ctx, op, path_params=path_params)

    # ---------------------------------------------------------- scan results

    @sc_tool(mcp, "tsc_result_action")
    async def tsc_result_action(
        result_id: int | str,
        action: str,
        email: str | None = None,
        confirm: bool = False,
    ) -> str:
        """Pause, resume, stop, copy or email a scan result.

        Args:
            result_id: scan-result id (tsc_list(resource="scan_result")).
            action: pause | resume | stop | copy | email.
            email: required for action="email" — comma-separated recipients.
            confirm: required for pause/resume/stop.

        Examples:
            tsc_result_action(result_id=88, action="stop", confirm=True)
            tsc_result_action(result_id=88, action="email", email="soc@example.com")
        """
        verb = (action or "").strip().lower()
        if verb not in RESULT_ACTIONS:
            raise InvalidArgumentError(
                f"Unknown action {action!r}",
                expected=RESULT_ACTIONS,
                example={
                    "tool": "tsc_result_action",
                    "arguments": {"result_id": 88, "action": "stop", "confirm": True},
                },
            )
        op = _op(f"scan_result.{verb}")
        path_params = {"id": _id(result_id, "result_id", op)}
        body = None
        if verb == "email":
            if not email:
                raise InvalidArgumentError(
                    "email is required for action='email'",
                    example={
                        "tool": "tsc_result_action",
                        "arguments": {
                            "result_id": 88,
                            "action": "email",
                            "email": "soc@example.com",
                        },
                    },
                )
            body = {"email": email}
        elif verb in ("pause", "resume", "stop") and not confirm:
            raise ConfirmationRequiredError(
                f"Refusing to {verb} scan result {result_id} without confirm=True",
                would_send={
                    "method": op["method"],
                    "endpoint": f"/rest/{build_path(op, path_params).lstrip('/')}",
                },
                example={
                    "tool": "tsc_result_action",
                    "arguments": {"result_id": result_id, "action": verb, "confirm": True},
                },
            )
        return await _call(ctx, op, path_params=path_params, body=body)

    @sc_tool(mcp, "tsc_result_download", read_only=True)
    async def tsc_result_download(
        result_id: int | str,
        export_format: str = "v2",
        as_text: bool = False,
    ) -> str:
        """Download a scan result as a .nessus file (POST /rest/scanResult/{id}/download).

        Args:
            result_id: scan-result id.
            export_format: v2 (default, Nessus XML or a zip containing it) |
                scap1_2 | oval | diagnostic.
            as_text: return XML inline as text instead of base64.

        Example:
            tsc_result_download(result_id=88, export_format="v2", as_text=True)
        """
        fmt = (export_format or "v2").strip()
        if fmt not in DOWNLOAD_TYPES:
            raise InvalidArgumentError(
                f"export_format {export_format!r} is not supported",
                expected=DOWNLOAD_TYPES,
                example={
                    "tool": "tsc_result_download",
                    "arguments": {"result_id": 88, "export_format": "v2"},
                },
            )
        op = _op("scan_result.download")
        return await _download(
            ctx,
            op,
            path_params={"id": _id(result_id, "result_id", op)},
            body={"downloadType": fmt},
            filename=f"scan_result_{result_id}.{fmt}.zip",
            as_text=as_text,
        )

    @sc_tool(mcp, "tsc_result_import")
    async def tsc_result_import(
        filename: str,
        repository_id: int | str,
        classify_mitigated_age: int | None = None,
        dhcp_tracking: bool | None = None,
        scanning_virtual_hosts: bool | None = None,
        dry_run: bool = False,
    ) -> str:
        """Import an uploaded .nessus file as a scan result.

        Two-step flow: tsc_file_upload() returns a `filename_token`, then pass
        that token here. Do not retry this call on a timeout — an ambiguous
        failure may have imported already and importing twice creates a
        duplicate result.

        Args:
            filename: the token returned by tsc_file_upload (not a local path).
            repository_id: repository that stores the imported data.
            classify_mitigated_age: days after which mitigated findings are
                classified (default 0).
            dhcp_tracking: track DHCP addresses (default False).
            scanning_virtual_hosts: virtual-host scanning flag (default False).
            dry_run: show the request without importing.

        Example:
            tsc_result_import(filename="scan.nessus.1234", repository_id=1)
        """
        op = _op("scan_result.import_file")
        body: dict[str, Any] = {
            "filename": filename,
            "repository": {"id": int(repository_id)},
        }
        if classify_mitigated_age is not None:
            body["classifyMitigatedAge"] = int(classify_mitigated_age)
        if dhcp_tracking is not None:
            body["dhcpTracking"] = "true" if dhcp_tracking else "false"
        if scanning_virtual_hosts is not None:
            body["scanningVirtualHosts"] = "true" if scanning_virtual_hosts else "false"
        if dry_run:
            return dry_run_payload(
                operation=op["id"], method=op["method"], path=op["path"], body=body
            )
        return await _call(ctx, op, body=body)

    # --------------------------------------------------------------- reports

    @sc_tool(mcp, "tsc_report_launch")
    async def tsc_report_launch(
        report_definition_id: int | str,
        dry_run: bool = False,
    ) -> str:
        """Run a report definition now (POST /rest/reportDefinition/{id}/launch).

        The result appears under tsc_list(resource="report"); use
        tsc_report_download(report_id) once its status is "Completed".

        Args:
            report_definition_id: id of the report definition ("Reports" page
                definitions, not generated reports).
            dry_run: show the request without launching.
        """
        op = _op("report_definition.launch")
        path_params = {"id": _id(report_definition_id, "report_definition_id", op)}
        if dry_run:
            return dry_run_payload(
                operation=op["id"], method=op["method"], path=build_path(op, path_params)
            )
        return await _call(ctx, op, path_params=path_params)

    @sc_tool(mcp, "tsc_report_download", read_only=True)
    async def tsc_report_download(
        report_id: int | str,
        as_text: bool = False,
    ) -> str:
        """Download a completed report (POST /rest/report/{id}/download).

        The report's configured format decides the file type (PDF, RTF, CSV,
        ASR, ARF, LASR). Text formats come back inline; PDFs are base64.

        Args:
            report_id: generated report id (tsc_list(resource="report")).
            as_text: force text decoding (only sensible for CSV-style reports).
        """
        op = _op("report.download")
        return await _download(
            ctx,
            op,
            path_params={"id": _id(report_id, "report_id", op)},
            filename=f"report_{report_id}",
            as_text=as_text,
        )

    @sc_tool(mcp, "tsc_report_email")
    async def tsc_report_email(report_id: int | str, email: str) -> str:
        """Email a completed report (POST /rest/report/{id}/email).

        Args:
            report_id: generated report id.
            email: comma-separated recipient list.

        Example:
            tsc_report_email(report_id=31, email="soc@example.com")
        """
        if not email or "@" not in email:
            raise InvalidArgumentError(
                "email must contain at least one address",
                example={
                    "tool": "tsc_report_email",
                    "arguments": {"report_id": 31, "email": "soc@example.com"},
                },
            )
        op = _op("report.email")
        return await _call(
            ctx, op, path_params={"id": _id(report_id, "report_id", op)}, body={"email": email}
        )

    @sc_tool(mcp, "tsc_report_stop")
    async def tsc_report_stop(report_id: int | str, confirm: bool = False) -> str:
        """Stop a running report (POST /rest/report/{id}/stop).

        Args:
            report_id: generated report id.
            confirm: must be True.
        """
        op = _op("report.stop")
        path_params = {"id": _id(report_id, "report_id", op)}
        if not confirm:
            raise ConfirmationRequiredError(
                f"Refusing to stop report {report_id} without confirm=True",
                would_send={
                    "method": op["method"],
                    "endpoint": f"/rest/{build_path(op, path_params).lstrip('/')}",
                },
                example={
                    "tool": "tsc_report_stop",
                    "arguments": {"report_id": report_id, "confirm": True},
                },
            )
        return await _call(ctx, op, path_params=path_params)

    # ----------------------------------------------------- exports & feeds

    @sc_tool(mcp, "tsc_export", read_only=True)
    async def tsc_export(
        kind: str,
        object_id: int | str,
        as_text: bool = False,
    ) -> str:
        """Export a dashboard, policy or report definition.

        Args:
            kind: dashboard | policy | report_definition.
            object_id: the object's id.
            as_text: return textual exports inline (XML/JSON) instead of base64.

        Examples:
            tsc_export(kind="policy", object_id=4)
            tsc_export(kind="dashboard", object_id=7, as_text=True)
        """
        mapping = {
            "dashboard": ("dashboard.export", f"dashboard_{object_id}.json"),
            "policy": ("policy.export", f"policy_{object_id}.xml"),
            "report_definition": (
                "report_definition.export",
                f"report_definition_{object_id}.json",
            ),
        }
        key = (kind or "").strip().lower()
        if key not in mapping:
            raise InvalidArgumentError(
                f"Unknown export kind {kind!r}",
                expected=sorted(mapping),
                example={"tool": "tsc_export", "arguments": {"kind": "policy", "object_id": 4}},
            )
        op_id, filename = mapping[key]
        op = _op(op_id)
        return await _download(
            ctx,
            op,
            path_params={"id": _id(object_id, "object_id", op)},
            filename=filename,
            as_text=as_text,
        )

    @sc_tool(mcp, "tsc_feed_update")
    async def tsc_feed_update(
        feed_type: str = "sc",
        process_file: str | None = None,
        dry_run: bool = False,
    ) -> str:
        """Update a plugin feed, or process an offline feed package.

        Args:
            feed_type: sc | active | passive | was | tvdl.
            process_file: filename token from tsc_file_upload for an offline
                feed package. When set, the uploaded package is processed
                instead of pulling the feed from Tenable.
            dry_run: show the request without sending it.

        Examples:
            tsc_feed_update(feed_type="active")
            tsc_feed_update(process_file="feed.tar.gz.1234")
        """
        kind = (feed_type or "sc").strip().lower()
        if kind not in FEED_TYPES:
            raise InvalidArgumentError(
                f"Unknown feed_type {feed_type!r}",
                expected=FEED_TYPES,
                example={"tool": "tsc_feed_update", "arguments": {"feed_type": "sc"}},
            )
        op_id = "feed.process" if process_file else "feed.update"
        op = _op(op_id)
        path_params = {"type": kind}
        body = {"filename": process_file} if process_file else None
        if dry_run:
            return dry_run_payload(
                operation=op["id"], method=op["method"], path=build_path(op, path_params), body=body
            )
        return await _call(ctx, op, path_params=path_params, body=body)

    @sc_tool(mcp, "tsc_system_task")
    async def tsc_system_task(task: str, as_text: bool = False) -> str:
        """Generate or download Tenable.sc diagnostics, debug logs and logs.

        Args:
            task: generate_diagnostics | download_diagnostics |
                generate_debug_logs | download_debug_logs | download_logs |
                list_log_files | log_modules | diagnostics_status.
            as_text: decode textual downloads inline instead of base64.

        Examples:
            tsc_system_task(task="list_log_files")
            tsc_system_task(task="generate_diagnostics")
            tsc_system_task(task="download_diagnostics")
        """
        key = (task or "").strip().lower()
        if key not in SYSTEM_TASKS:
            raise InvalidArgumentError(
                f"Unknown task {task!r}",
                expected=sorted(SYSTEM_TASKS),
                example={"tool": "tsc_system_task", "arguments": {"task": "list_log_files"}},
            )
        op = _op(SYSTEM_TASKS[key])
        if key.startswith("download"):
            return await _download(ctx, op, filename=f"{key}.zip", as_text=as_text)
        return await _call(ctx, op)

    # ---------------------------------------------------------------- bulk

    @sc_tool(mcp, "tsc_bulk")
    async def tsc_bulk(
        operations: list | str,
        dry_run: bool = False,
    ) -> str:
        """Run a bulk action (POST /rest/bulk) over many objects in one request.

        Supported targets: /asset, /asset/<id>, /dashboard/<id>/component,
        /dashboard/<id>/component/<id>, /hosts/acr, /query, /query/<id>,
        /recastRiskRule.

        All operations are attempted; if any fails the whole request reports the
        failures (some bulk actions roll back everything, others keep the
        successful changes — read `warnings` in the response).

        Args:
            operations: list of {"api": "/asset/12", "method": "PATCH",
                "params": {...}} objects (a JSON string is accepted).
            dry_run: show the request without sending it.

        Example:
            tsc_bulk(operations=[{"api": "/asset/12", "method": "PATCH",
                                  "params": {"name": "Renamed"}}])
        """
        payload = operations
        if isinstance(operations, str):
            try:
                payload = json.loads(operations)
            except json.JSONDecodeError as exc:
                raise InvalidArgumentError(
                    f"operations is not valid JSON: {exc}",
                    example={
                        "tool": "tsc_bulk",
                        "arguments": {
                            "operations": [
                                {"api": "/asset/12", "method": "PATCH", "params": {"name": "x"}}
                            ]
                        },
                    },
                ) from exc
        if not isinstance(payload, list) or not payload:
            raise InvalidArgumentError(
                "operations must be a non-empty list",
                example={
                    "tool": "tsc_bulk",
                    "arguments": {
                        "operations": [
                            {"api": "/asset/12", "method": "PATCH", "params": {"name": "x"}}
                        ]
                    },
                },
            )
        for index, entry in enumerate(payload):
            if not isinstance(entry, dict) or "api" not in entry or "method" not in entry:
                raise InvalidArgumentError(
                    f"operations[{index}] needs 'api' and 'method'",
                    example={
                        "tool": "tsc_bulk",
                        "arguments": {"operations": [{"api": "/asset/12", "method": "DELETE"}]},
                    },
                )
            if not str(entry["api"]).startswith("/"):
                raise InvalidArgumentError(
                    f"operations[{index}].api must start with '/' (e.g. '/asset/12')",
                    received=entry["api"],
                    example={"operations": [{"api": "/asset/12", "method": "DELETE"}]},
                )
        body = {"operations": payload}
        op = _op("bulk.execute")
        if dry_run:
            return dry_run_payload(
                operation=op["id"], method=op["method"], path=op["path"], body=body
            )
        return await _call(ctx, op, body=body)

    # ----------------------------------------------------------- risk rules

    @sc_tool(mcp, "tsc_risk_rule_apply")
    async def tsc_risk_rule_apply(
        kind: str,
        repository_id: int | str = 0,
        dry_run: bool = False,
    ) -> str:
        """Re-apply recast or accept risk rules (POST /rest/{kind}RiskRule/apply).

        Rules only change results after they are applied, so create the rule
        (tsc_create) and then apply it here.

        Args:
            kind: recast | accept.
            repository_id: repository to re-evaluate; 0 means all repositories.
            dry_run: show the request without applying.

        Example:
            tsc_risk_rule_apply(kind="recast", repository_id=1)
        """
        variant = (kind or "").strip().lower()
        if variant not in ("recast", "accept"):
            raise InvalidArgumentError(
                f"Unknown rule kind {kind!r}",
                expected=["recast", "accept"],
                example={
                    "tool": "tsc_risk_rule_apply",
                    "arguments": {"kind": "recast", "repository_id": 1},
                },
            )
        op = _op(f"{variant}_risk_rule.apply")
        query = (
            {"repository": {"id": int(repository_id)}} if op["body_location"] == "query" else None
        )
        body = (
            None if op["body_location"] == "query" else {"repository": {"id": int(repository_id)}}
        )
        if dry_run:
            return dry_run_payload(
                operation=op["id"], method=op["method"], path=op["path"], query=query, body=body
            )
        return await _call(ctx, op, query=query, body=body)

    # --------------------------------------------------------------- assets

    @sc_tool(mcp, "tsc_asset_tag")
    async def tsc_asset_tag(
        asset_id: int | str,
        add: list | str | None = None,
        remove: list | str | None = None,
        dry_run: bool = False,
    ) -> str:
        """Add or remove tags on an asset list (read-modify-write on PATCH /rest/asset/{id}).

        Args:
            asset_id: asset-list id.
            add: tag name or list of names to add (SC creates unknown tags).
            remove: tag name or list of names to remove.
            dry_run: show the PATCH body without sending it.

        Example:
            tsc_asset_tag(asset_id=7, add=["prod", "pci"])
        """
        if not add and not remove:
            raise InvalidArgumentError(
                "pass add=[...] and/or remove=[...]",
                example={"tool": "tsc_asset_tag", "arguments": {"asset_id": 7, "add": ["prod"]}},
            )
        add_list = _as_list(add)
        remove_list = _as_list(remove)
        get_op = _op("asset.get")
        current = await ctx.client.request(
            "GET",
            build_path(get_op, {"id": asset_id}),
            params={"fields": "id,name,tags"},
            mutate=False,
        )
        inner = (current.payload or {}).get("response") or {}
        existing = _as_list(inner.get("tags") if isinstance(inner, dict) else None)
        merged = [tag for tag in existing if tag not in remove_list]
        for tag in add_list:
            if tag not in merged:
                merged.append(tag)
        patch_op = _op("asset.update")
        # SC expects `tags` as a comma-separated string on /asset (POST and PATCH),
        # even though GET /asset/tag returns an array of names.
        body = {"tags": ",".join(merged)}
        if dry_run:
            return dry_run_payload(
                operation=patch_op["id"],
                method=patch_op["method"],
                path=build_path(patch_op, {"id": asset_id}),
                body=body,
                note=f"tags currently {existing!r} would become {merged!r}",
            )
        resp = await ctx.client.request("PATCH", build_path(patch_op, {"id": asset_id}), json=body)
        return render(
            operation=patch_op["id"],
            body=resp.payload,
            method=resp.method,
            path=resp.path,
            status=resp.status,
            elapsed_ms=resp.elapsed_ms,
            extra_meta={"tags_before": existing, "tags_after": merged},
        )

    @sc_tool(mcp, "tsc_hosts_criticality", read_only=True)
    async def tsc_hosts_criticality(
        hosts: str | None = None,
        acr_min: float | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> str:
        """Read Asset Criticality Rating (ACR) scores via POST /rest/hosts/search.

        This endpoint has its OWN filter dialect: filters are
        {"and": [{"property", "operator", "value"}]} at the body root — not the
        analysis {filterName,...} shape. That difference fails silently, so this
        tool builds it for you.

        Args:
            hosts: optional comma-separated IPs (or ranges) to look up.
            acr_min: only hosts whose ACR is at or above this score (sent as the
                "acr_min-10" range the endpoint requires).
            limit: page size (default 50).
            offset: page offset.

        Example:
            tsc_hosts_criticality(acr_min=7)
        """
        op = _op("hosts.search")
        clauses: list[dict[str, Any]] = []
        if acr_min is not None:
            # /hosts/search takes RANGES with operator "eq": "1-5", "7-10".
            clauses.append(
                {
                    "property": "assetCriticalityRating",
                    "operator": "eq",
                    "value": f"{int(acr_min)}-10",
                }
            )
        if hosts:
            entries = [h.strip() for h in hosts.split(",") if h.strip()]
            if entries:
                clauses.append({"property": "ip", "operator": "eq", "value": ",".join(entries)})
        body: dict[str, Any] = {
            "startOffset": int(offset),
            "endOffset": int(offset) + max(1, min(int(limit), 500)),
        }
        if clauses:
            body["filters"] = {"and": clauses}
        resp = await ctx.client.request("POST", op["path"], json=body, mutate=False)
        return render(
            operation=op["id"],
            body=resp.payload,
            method=op["method"],
            path=resp.path,
            status=resp.status,
            elapsed_ms=resp.elapsed_ms,
            max_items=int(limit),
        )


def _as_list(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, list):
                return [str(item) for item in parsed]
        except json.JSONDecodeError:
            pass
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value]
    return [str(value)]
