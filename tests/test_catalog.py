"""Catalog integrity: this is the 'entire API is wrapped' guarantee.

If any of these fail, the server is advertising coverage it does not have.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from tenable_sc_mcp.catalog import FAMILIES, OPERATIONS, OPERATIONS_BY_ID
from tenable_sc_mcp.dispatch import (
    build_path,
    example_body,
    example_call,
    help_for,
    resolve_operation,
    resources,
)

REPO = Path(__file__).resolve().parent.parent


def test_catalog_is_complete():
    assert len(OPERATIONS) >= 390
    products = {op["product"] for op in OPERATIONS}
    assert products == {"sc", "director", "enclave"} or products == {"sc", "director"}


def test_operation_ids_are_unique_and_well_formed():
    ids = [op["id"] for op in OPERATIONS]
    assert len(ids) == len(set(ids))
    pattern = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
    bad = [oid for oid in ids if not pattern.match(oid)]
    assert not bad, f"malformed operation ids: {bad[:10]}"


def test_every_operation_has_method_path_and_family():
    for op in OPERATIONS:
        assert op["method"] in ("GET", "POST", "PATCH", "DELETE", "PUT")
        assert op["path"].startswith("/")
        assert op["family"]
        assert op["summary"], op["id"]


def test_every_operation_resolves_by_id():
    for op in OPERATIONS:
        assert resolve_operation(op["id"])["id"] == op["id"]


def test_every_operation_resolves_by_path_and_verb():
    for op in OPERATIONS:
        resolved = resolve_operation(f"{op['method']} {op['path']}")
        assert resolved["id"] == op["id"], op["id"]


def test_every_operation_builds_a_concrete_path():
    for op in OPERATIONS:
        params = {name: 1 for name in op["path_params"]}
        path = build_path(op, params)
        assert not re.search(r"\{[^}]+\}", path), op["id"]
        assert path.startswith("/")


def test_every_mutating_operation_has_an_example():
    for op in OPERATIONS:
        example = example_call(op)
        assert example["tool"] == "tsc_call"
        args = example["arguments"]
        assert args["operation"] == op["id"]
        for name in op["path_params"]:
            assert name in args.get("path_params", {}), op["id"]
        if op["method"] in ("POST", "PATCH", "PUT"):
            assert "body" in args or "query" in args, op["id"]


def test_help_includes_body_schema_when_documented():
    op = OPERATIONS_BY_ID["scan_result.import_file"]
    detail = help_for(op)
    names = {field["name"] for field in detail["request_body"]}
    assert {"filename", "repository", "repository.id"} <= names
    body = example_body(op)
    assert body["repository"] == {}
    assert body["dhcpTracking"] == "false"


def test_resources_derive_from_the_catalog():
    table = resources()
    assert {"scan", "scan_result", "asset", "policy", "user", "ticket"} <= set(table)
    for name, spec in table.items():
        assert spec["collection"].startswith("/")
        assert spec["member"].startswith("/")
        assert "list" in spec["verbs"], name


def test_unresolvable_names_are_rejected_helpfully():
    import pytest

    from tenable_sc_mcp.errors import InvalidArgumentError, UnknownOperationError

    with pytest.raises(UnknownOperationError) as excinfo:
        resolve_operation("scan.launch_all")
    payload = excinfo.value.to_payload()
    assert payload["error"]["code"] == "unknown_operation"
    assert payload["error"]["did_you_mean"]

    with pytest.raises(InvalidArgumentError):
        resolve_operation("")


def test_catalog_matches_committed_surface_snapshot():
    """The generated catalog must correspond to the committed docs surface."""
    surface = json.loads((REPO / "data" / "api-surface.json").read_text())
    catalog_paths = {(op["method"], op["path"]) for op in OPERATIONS}
    surface_paths = {(op["method"], op["path"]) for op in surface}
    missing = surface_paths - catalog_paths
    assert not missing, f"catalog is missing documented operations: {sorted(missing)[:5]}"
    # extra entries are allowed only for the undocumented ticket family
    extra = catalog_paths - surface_paths
    assert all("/ticket" in path for _method, path in extra), sorted(extra)[:5]


def test_families_index_covers_every_operation():
    counted = sum(len(ops) for ops in FAMILIES.values())
    assert counted == len(OPERATIONS)


def test_no_operation_path_uses_rest_prefix():
    for op in OPERATIONS:
        assert not op["path"].startswith("/rest"), op["id"]
