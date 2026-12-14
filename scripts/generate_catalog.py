#!/usr/bin/env python3
"""Generate tenable_sc_mcp/catalog.py from data/api-surface.json.

The catalog is what the server ships: every documented Tenable.sc REST
operation with a stable, memorable id, its path template, verb, the request
parameters the docs list, and a mutation flag.

Op-id grammar (stable; used by tsc_call / tsc_help / tsc_catalog):

    <resource>.list | .create | .get | .update | .delete
    <resource>.<action>            scan.launch, scan_result.download, asset.tag
    <resource>_<sub>.<action>      dashboard_component.refresh

Run:  python3 scripts/generate_catalog.py
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "data" / "api-surface.json"
OUT = ROOT / "tenable_sc_mcp" / "catalog.py"

# REST path root -> resource slug
ROOT_SLUG = {
    "zone": "zone",
    "asset": "asset",
    "auditFile": "audit_file",
    "auditFileTemplate": "audit_file_template",
    "assetTemplate": "asset_template",
    "policyTemplate": "policy_template",
    "reportTemplate": "report_template",
    "dashboardTemplate": "dashboard_template",
    "arcTemplate": "arc_template",
    "reportDefinition": "report_definition",
    "scanResult": "scan_result",
    "dashboard": "dashboard",
    "configSection": "config_section",
    "passivescanner": "passive_scanner",
    "sshKey": "ssh_key",
    "linking-keys": "linking_key",
    "customPlugins": "custom_plugin",
    "pluginFamily": "plugin_family",
    "plugin": "plugin",
    "sci": "sci",
    "all": "license_info",
    "v1": "license",
    "wasScan": "was_scan",
    "agentScan": "agent_scan",
    "agentGroup": "agent_group",
    "agentResultsSync": "agent_results_sync",
    "recastRiskRule": "recast_risk_rule",
    "acceptRiskRule": "accept_risk_rule",
    "attributeSet": "attribute_set",
    "pubSite": "publishing_site",
    "freeze": "freeze_window",
    "style": "style",
    "styleFamily": "style_family",
    "deviceInfo": "device_info",
    "bulk": "bulk",
    "file": "file",
    "feed": "feed",
    "hosts": "hosts",
    "job": "job",
    "status": "status",
    "system": "system",
    "solutions": "solutions",
    "lumin": "lumin",
    "mdm": "mdm",
    "ldap": "ldap",
    "saml": "saml",
    "query": "query",
    "credential": "credential",
    "group": "group",
    "role": "role",
    "user": "user",
    "organization": "organization",
    "repository": "repository",
    "scanner": "scanner",
    "alert": "alert",
    "notification": "notification",
    "currentUser": "current_user",
    "currentOrganization": "current_organization",
    "config": "config",
    "analysis": "analysis",
    "scan": "scan",
    "policy": "policy",
    "report": "report",
    "arc": "arc",
    "tes": "tes",
    "mgmt": "director",
}

# path-parameter placeholder -> friendly argument name
PARAM_NAMES = {
    "id": "id",
    "uuid": "id",
    "cID": "component_id",
    "dID": "dashboard_id",
    "orgID": "org_id",
    "orgUUID": "org_id",
    "attachmentID": "attachment_id",
    "sequenceID": "sequence_id",
    "templateID": "template_id",
    "agentScannerID": "agent_scanner_id",
    "pluginID": "plugin_id",
    "ticket_id": "ticket_id",
}

# Sub-collections that are real resources, not actions.
SUBCOLLECTIONS = {
    "component",
    "image",
    "preferences",
    "plugins",
    "user",
    "securityManager",
    "recastRiskRule",
    "acceptRiskRule",
    "attachment",
    "logs",
    "logFiles",
    "categories",
    "types",
    "locales",
    "assetIntersections",
    "deviceInfo",
    "metrics",
    "assets",
    "repositories",
    "schedule",
    "health",
    "admin",
    "utilization",
    "vuln",
    "acr",
}

COLLECTION_VERBS = {"GET": "list", "POST": "create"}
MEMBER_VERBS = {"GET": "get", "PATCH": "update", "DELETE": "delete", "PUT": "update"}

# Curated ids where the mechanical name would be awkward or ambiguous.
OVERRIDES = {
    ("POST", "/analysis"): "analysis.run",
    ("POST", "/analysis/download"): "analysis.download",
    ("GET", "/currentUser"): "current_user.get",
    ("PATCH", "/currentUser"): "current_user.update",
    ("GET", "/currentUser/preferences"): "current_user.get_preferences",
    ("PATCH", "/currentUser/preferences"): "current_user.update_preferences",
    ("DELETE", "/currentUser/preferences"): "current_user.delete_preferences",
    ("POST", "/currentUser/switch"): "current_user.switch",
    ("POST", "/currentUser/associateCert"): "current_user.associate_cert",
    ("GET", "/system"): "system.get",
    ("GET", "/system/debug"): "system.get_debug",
    ("PATCH", "/system/debug"): "system.update_debug",
    ("GET", "/system/fips"): "system.get_fips",
    ("POST", "/system/fips"): "system.set_fips",
    ("GET", "/system/locale"): "system.get_locale",
    ("PATCH", "/system/locale"): "system.update_locale",
    ("POST", "/system/debuglogs/generate"): "system.generate_debug_logs",
    ("POST", "/system/debuglogs/download"): "system.download_debug_logs",
    ("POST", "/system/diagnostics/generate"): "system.generate_diagnostics",
    ("POST", "/system/diagnostics/download"): "system.download_diagnostics",
    ("POST", "/system/logs/download"): "system.download_logs",
    ("POST", "/system/logs"): "system.request_logs",
    ("POST", "/config/license/register"): "config.register_license",
    ("POST", "/config/plugins/register"): "config.register_plugins",
    ("POST", "/config/plugins/reset"): "config.reset_plugins",
    ("POST", "/config/testSMTP"): "config.test_smtp",
    ("GET", "/config/query"): "config.query",
    ("GET", "/scanResult"): "scan_result.list",
    ("POST", "/scanResult/import"): "scan_result.import_file",
    ("POST", "/scanResult/{id}/import"): "scan_result.import_result",
    ("POST", "/scanResult/{id}/download"): "scan_result.download",
    ("POST", "/repository/{id}/import"): "repository.import",
    ("GET", "/repository/{id}/export"): "repository.export",
    ("GET", "/repository/{id}/deviceInfo"): "repository.device_info",
    ("GET", "/repository/{id}/assetIntersections"): "repository.asset_intersections",
    ("POST", "/repository/{id}/sync"): "repository.sync",
    ("POST", "/repository/{id}/updateMobileData"): "repository.update_mobile_data",
    ("POST", "/repository/authorize"): "repository.authorize",
    ("GET", "/repository/fetchRemote"): "repository.fetch_remote",
    ("GET", "/repository/{id}/recastRiskRule"): "repository.list_recast_rules",
    ("POST", "/repository/{id}/recastRiskRule"): "repository.create_recast_rule",
    ("GET", "/repository/{id}/acceptRiskRule"): "repository.list_accept_rules",
    ("GET", "/organization/{id}/recastRiskRule"): "organization.list_recast_rules",
    ("GET", "/organization/{id}/acceptRiskRule"): "organization.list_accept_rules",
    ("POST", "/asset/tag"): "asset.tag",
    ("POST", "/asset/import"): "asset.import",
    ("POST", "/asset/testLDAPQuery"): "asset.test_ldap_query",
    ("GET", "/asset/{id}/export"): "asset.export",
    ("GET", "/credential/tag"): "credential.list_tags",
    ("GET", "/query/tag"): "query.list_tags",
    ("GET", "/policy/tag"): "policy.list_tags",
    ("GET", "/asset/tag"): "asset.list_tags",
    ("POST", "/policy/import"): "policy.import",
    ("POST", "/policy/{id}/export"): "policy.export",
    ("POST", "/policy/{id}/copy"): "policy.copy",
    ("POST", "/policy/{id}/share"): "policy.share",
    ("POST", "/scan/{id}/launch"): "scan.launch",
    ("POST", "/scan/{id}/copy"): "scan.copy",
    ("POST", "/reportDefinition/{id}/launch"): "report_definition.launch",
    ("POST", "/reportDefinition/{id}/copy"): "report_definition.copy",
    ("POST", "/reportDefinition/{id}/export"): "report_definition.export",
    ("POST", "/reportDefinition/import"): "report_definition.import",
    ("POST", "/report/{id}/copy"): "report.copy",
    ("POST", "/report/{id}/download"): "report.download",
    ("POST", "/report/{id}/email"): "report.email",
    ("POST", "/report/{id}/send"): "report.send",
    ("POST", "/report/{id}/stop"): "report.stop",
    ("GET", "/report/image"): "report_image.list",
    ("POST", "/report/image"): "report_image.create",
    ("GET", "/report/image/{id}"): "report_image.get",
    ("DELETE", "/report/image/{id}"): "report_image.delete",
    ("PATCH", "/report/image/{id}"): "report_image.update",
    ("POST", "/dashboard/import"): "dashboard.import",
    ("POST", "/dashboard/{id}/copy"): "dashboard.copy",
    ("POST", "/dashboard/{id}/export"): "dashboard.export",
    ("POST", "/dashboard/{id}/share"): "dashboard.share",
    ("POST", "/dashboard/{dID}/component"): "dashboard_component.create",
    ("GET", "/dashboard/{dID}/component"): "dashboard_component.list",
    ("GET", "/dashboard/{dID}/component/{cID}"): "dashboard_component.get",
    ("PATCH", "/dashboard/{dID}/component/{cID}"): "dashboard_component.update",
    ("DELETE", "/dashboard/{dID}/component/{cID}"): "dashboard_component.delete",
    ("POST", "/dashboard/{dID}/component/{cID}/copy"): "dashboard_component.copy",
    ("POST", "/dashboard/{dID}/component/{cID}/refresh"): "dashboard_component.refresh",
    ("GET", "/alert/{id}/execute"): "alert.execute",
    ("POST", "/alert/{id}/execute"): "alert.execute",
    ("GET", "/scan/{id}/launch"): "scan.launch",
    ("GET", "/scanResult/{id}/download"): "scan_result.download",
    ("POST", "/agentScan/{id}/launch"): "agent_scan.launch",
    ("POST", "/agentResultsSync/{id}/launch"): "agent_results_sync.launch",
    ("POST", "/agentResultsSync/{id}/copy"): "agent_results_sync.copy",
    ("POST", "/wasScan/{id}/launch"): "was_scan.launch",
    ("POST", "/wasScan/{id}/copy"): "was_scan.copy",
    ("POST", "/arc/{id}/copy"): "arc.copy",
    ("POST", "/arc/{id}/export"): "arc.export",
    ("POST", "/arc/{id}/refresh"): "arc.refresh",
    ("POST", "/arc/{id}/share"): "arc.share",
    ("POST", "/arc/import"): "arc.import",
    ("POST", "/auditFile/{id}/refresh"): "audit_file.refresh",
    ("POST", "/auditFile/{id}/share"): "audit_file.share",
    ("GET", "/auditFile/{id}/export"): "audit_file.export",
    ("POST", "/asset/{id}/refresh"): "asset.refresh",
    ("POST", "/asset/{id}/share"): "asset.share",
    ("POST", "/credential/{id}/share"): "credential.share",
    ("POST", "/query/{id}/share"): "query.share",
    ("POST", "/scanner/{id}/bug-report"): "scanner.bug_report",
    ("GET", "/scanner/{id}/health"): "scanner.health",
    ("POST", "/scanner/{id}/testScansQuery"): "scanner.test_scans_query",
    ("POST", "/scanner/updateStatus"): "scanner.update_status",
    ("POST", "/passivescanner/updateStatus"): "passive_scanner.update_status",
    ("POST", "/recastRiskRule/apply"): "recast_risk_rule.apply",
    ("POST", "/acceptRiskRule/apply"): "accept_risk_rule.apply",
    ("POST", "/feed/{type}/process"): "feed.process",
    ("POST", "/feed/{type}/update"): "feed.update",
    ("POST", "/customPlugins/{type}/process"): "custom_plugin.process",
    ("GET", "/pluginFamily/{id}/plugins"): "plugin_family.plugins",
    ("POST", "/file/upload"): "file.upload",
    ("POST", "/file/clear"): "file.clear",
    ("POST", "/bulk"): "bulk.execute",
    ("GET", "/bulk"): "bulk.get",
    ("POST", "/job/{id}/kill"): "job.kill",
    ("POST", "/scanResult/{id}/pause"): "scan_result.pause",
    ("POST", "/scanResult/{id}/resume"): "scan_result.resume",
    ("POST", "/scanResult/{id}/stop"): "scan_result.stop",
    ("POST", "/scanResult/{id}/copy"): "scan_result.copy",
    ("POST", "/scanResult/{id}/email"): "scan_result.email",
    ("GET", "/scanResult/{id}/attachment/{attachmentID}"): "scan_result.attachment",
    ("GET", "/repository/{id}/attachment/{attachmentID}"): "repository.attachment",
    ("POST", "/ldap/test"): "ldap.test",
    ("POST", "/ldap/{id}/test"): "ldap.test_by_id",
    ("POST", "/ldap/{id}/query"): "ldap.query",
    ("GET", "/saml/getMetadata"): "saml.get_metadata",
    ("PATCH", "/hosts/{id}/acr"): "hosts.update_acr",
    ("GET", "/hosts/uuid"): "hosts.get_by_uuid",
    ("POST", "/hosts/search"): "hosts.search",
    ("POST", "/hosts/download"): "hosts.download",
    ("POST", "/solutions"): "solutions.list",
    ("POST", "/solutions/{pluginID}"): "solutions.get",
    ("POST", "/solutions/{pluginID}/asset"): "solutions.asset",
    ("POST", "/solutions/{pluginID}/vuln"): "solutions.vuln",
    ("PATCH", "/lumin/assets"): "lumin.update_assets",
    ("GET", "/lumin/assets/schedule"): "lumin.get_schedule",
    ("PATCH", "/lumin/repositories"): "lumin.update_repositories",
    ("GET", "/lumin/test"): "lumin.test",
    ("GET", "/lumin/metrics"): "lumin.metrics",
    ("PATCH", "/notification"): "notification.update_all",
    ("POST", "/notification"): "notification.update_all",
    ("GET", "/linking-keys"): "linking_key.list",
    ("POST", "/linking-keys/regenerate"): "linking_key.regenerate",
    ("GET", "/v1/license"): "license.get",
    ("GET", "/v1/license/utilization"): "license.utilization",
    ("GET", "/all/licenseInfo"): "license_info.get",
    ("POST", "/sshKey/installRemoteKey"): "ssh_key.install_remote_key",
    ("GET", "/sshKey/download"): "ssh_key.download",
    ("DELETE", "/sshKey"): "ssh_key.delete",
    ("GET", "/deviceInfo"): "device_info.get",
    ("GET", "/status"): "status.get",
    ("GET", "/currentOrganization"): "current_organization.get",
    ("GET", "/tes/userPermissions"): "tes_user_permissions.get",
    ("GET", "/tes/role/admin"): "tes_role.list_admin",
    ("GET", "/mgmt/insights"): "director_insights.get",
    ("POST", "/tes/config/license/register"): "tes_config.register_license",
    ("POST", "/mgmt/scanResult/{id}/download"): "director_scan_result.download",
    ("GET", "/reportTemplate/{template_id}/image/{sequence_id}"): "report_template.image",
    ("GET", "/arcTemplate/{template_id}/image"): "arc_template.image",
    ("GET", "/dashboardTemplate/{template_id}/image"): "dashboard_template.image",
    ("GET", "/system/logs/modules"): "system.log_modules",
    ("GET", "/system/logFiles"): "system.list_log_files",
    ("GET", "/system/locales"): "system.list_locales",
}


# Docs with no prose summary; written from the endpoint's own request contract.
SUMMARY_OVERRIDES = {
    ("PATCH", "/recastRiskRule/{id}"): "Updates the recast risk rule associated with {id}.",
    (
        "POST",
        "/report/{id}/send",
    ): "Publishes the report to one or more publishing sites (query: pubSites).",
    (
        "POST",
        "/policy/import",
    ): "Imports a scan policy from an uploaded XML file (use the filename token from file.upload).",
    ("POST", "/policy/{id}/export"): "Exports the scan policy associated with {id} as XML.",
}


def snake(name: str) -> str:
    s = name.replace("-", "_")
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    return re.sub(r"_+", "_", s).lower()


def canonical_placeholders(path: str) -> str:
    """Rename {dID}/{orgID}/... to the friendly argument names build_path uses.

    The catalog's path template and its path_params list must agree, otherwise a
    caller cannot fill the placeholders by name.
    """

    def swap(match: re.Match[str]) -> str:
        inner = match.group(1)
        return "{" + PARAM_NAMES.get(inner, snake(inner)) + "}"

    return re.sub(r"\{([^}]+)\}", swap, path)


def split_path(path: str) -> tuple[str, list[str]]:
    parts = [p for p in path.split("/") if p]
    root = parts[0]
    return root, parts[1:]


def slug_for_root(root: str) -> str:
    return ROOT_SLUG.get(root, snake(root))


def is_param(seg: str) -> bool:
    return seg.startswith("{") and seg.endswith("}")


def param_name(seg: str) -> str:
    return PARAM_NAMES.get(seg.strip("{}"), snake(seg.strip("{}")))


def op_id(op: dict) -> str:
    method, path = op["method"], op["path"]
    if (method, path) in OVERRIDES:
        return OVERRIDES[(method, path)]

    root, rest = split_path(path)
    if root in ("mgmt", "tes"):
        # /mgmt/<resource>/... is Director; /tes/<resource>/... is Enclave
        prefix = "director" if root == "mgmt" else "tes"
        if rest:
            slug = f"{prefix}_{slug_for_root(rest[0])}"
            rest = rest[1:]
        else:
            slug = prefix
    else:
        slug = slug_for_root(root)

    # /report/image* is its own family
    if path.startswith("/report/image"):
        rest = rest[2:]
        slug = "report_image"

    if not rest:
        return f"{slug}.{COLLECTION_VERBS.get(method, snake(method))}"

    # sub-collection shapes: {p}/sub/[{p}]
    if len(rest) >= 2 and is_param(rest[0]) and not is_param(rest[1]) and rest[1] in SUBCOLLECTIONS:
        sub = snake(rest[1])
        tail = rest[2:]
        if not tail:
            return f"{slug}_{sub}.{COLLECTION_VERBS.get(method, snake(method))}"
        if len(tail) == 1 and is_param(tail[0]):
            return f"{slug}_{sub}.{MEMBER_VERBS.get(method, snake(method))}"
        if len(tail) == 2 and is_param(tail[0]) and not is_param(tail[1]):
            return f"{slug}_{sub}.{snake(tail[1])}"
        return f"{slug}_{sub}.{snake(tail[-1])}"

    if len(rest) == 1:
        if is_param(rest[0]):
            return f"{slug}.{MEMBER_VERBS.get(method, 'create_child')}"
        if method == "POST":
            return f"{slug}.{snake(rest[0])}"
        return f"{slug}.{snake(rest[0])}"

    if is_param(rest[0]) and len(rest) == 2 and not is_param(rest[1]):
        return f"{slug}.{snake(rest[1])}"

    if not is_param(rest[0]):
        return f"{slug}.{snake(rest[-1])}"

    return f"{slug}.{snake(rest[-1])}"


def is_mutating(op: dict) -> bool:
    method = op["method"]
    if method == "GET":
        return False
    if method in ("DELETE", "PATCH", "PUT"):
        return True
    return True


def main() -> None:
    ops = json.loads(SRC.read_text())
    # undocumented-but-real endpoints verified against pyTenable
    ops.extend(
        json.loads((ROOT / "data" / "extra-operations.json").read_text())
        if (ROOT / "data" / "extra-operations.json").exists()
        else []
    )

    records = []
    seen: dict[str, dict] = {}
    for op in ops:
        oid = op_id(op)
        if oid in seen:
            prev = seen[oid]
            raise SystemExit(
                f"duplicate op id {oid!r}: {prev['method']} {prev['path']} vs "
                f"{op['method']} {op['path']} — add an OVERRIDES entry"
            )
        product = (
            "director"
            if op["path"].startswith("/mgmt/")
            else "enclave"
            if op["path"].startswith("/tes/")
            else "sc"
        )
        canonical = canonical_placeholders(op["path"])
        rec = {
            "id": oid,
            "method": op["method"],
            "path": canonical,
            "family": op["family"],
            "summary": SUMMARY_OVERRIDES.get((op["method"], op["path"]), op["description"]),
            "mutating": is_mutating(op),
            "product": product,
            "fields": op["fields"],
            "params": op["params"],
            "path_params": [name.strip("{}") for name in re.findall(r"\{[^}]+\}", canonical)],
            "body_location": op.get("body_location", "body"),
            "body": op.get("body_fields", []),
        }
        seen[oid] = rec
        records.append(rec)

    records.sort(key=lambda r: r["id"])
    families = sorted({r["family"] for r in records})
    lines = [
        '"""Tenable.sc REST operation catalog (GENERATED by scripts/generate_catalog.py).',
        "",
        f"{len(records)} operations across {len(families)} documented families.",
        "",
        "Each entry: id, method, path, family, summary, mutating, product, fields,",
        "params, path_params, body_location, body. `path` carries {name}",
        "placeholders resolved from path_params; `params` holds the request",
        "parameter names the docs list; `body` holds parsed request-body fields",
        "(name, type, options, default) from the docs' pseudo-schema.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "OPERATIONS: list[dict] = [",
    ]
    for rec in records:
        fields = ", ".join(json.dumps(f) for f in rec["fields"])
        params = ", ".join(json.dumps(p) for p in rec["params"])
        path_params = ", ".join(json.dumps(p) for p in rec["path_params"])
        body = ", ".join(
            repr(
                {
                    "name": f["name"],
                    "type": f["type"],
                    "options": f.get("options", []),
                    "default": f.get("default"),
                }
            )
            for f in rec["body"]
        )
        lines.append(
            "    {\n"
            f'        "id": {json.dumps(rec["id"])},\n'
            f'        "method": "{rec["method"]}",\n'
            f'        "path": "{rec["path"]}",\n'
            f'        "family": {json.dumps(rec["family"])},\n'
            f'        "summary": {json.dumps(rec["summary"])},\n'
            f'        "mutating": {rec["mutating"]},\n'
            f'        "product": "{rec["product"]}",\n'
            f'        "fields": [{fields}],\n'
            f'        "params": [{params}],\n'
            f'        "path_params": [{path_params}],\n'
            f'        "body_location": {json.dumps(rec["body_location"])},\n'
            f'        "body": [{body}],\n'
            "    },"
        )
    lines += [
        "]",
        "",
        "OPERATIONS_BY_ID: dict[str, dict] = {op['id']: op for op in OPERATIONS}",
        "",
        "FAMILIES: dict[str, list[dict]] = {}",
        "for _op in OPERATIONS:",
        "    FAMILIES.setdefault(_op['family'], []).append(_op)",
        "",
        "__all__ = ['OPERATIONS', 'OPERATIONS_BY_ID', 'FAMILIES']",
        "",
    ]
    OUT.write_text("\n".join(lines))
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KiB), {len(records)} ops")

    with open(ROOT / "data" / "op-ids.txt", "w") as fh:
        for fam in families:
            fh.write(f"## {fam}\n")
            for rec in sorted((r for r in records if r["family"] == fam), key=lambda r: r["id"]):
                fh.write(f"  {rec['id']:52} {rec['method']:6} {rec['path']}\n")


if __name__ == "__main__":
    main()
