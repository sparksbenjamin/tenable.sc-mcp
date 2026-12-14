"""Dispatch: filters, path building, dialects, error guidance."""

from __future__ import annotations

import pytest

from tenable_sc_mcp.catalog import OPERATIONS_BY_ID
from tenable_sc_mcp.dispatch import (
    build_path,
    example_body,
    example_call,
    filter_dialect,
    normalize_filters,
    parse_filter_pairs,
    resolve_operation,
    resolve_resource,
    resources,
    search,
)
from tenable_sc_mcp.errors import InvalidArgumentError, UnknownResourceError


def test_filter_string_forms():
    assert parse_filter_pairs("severity=4") == [("severity", "=", "4")]
    assert parse_filter_pairs("severity~gte~3") == [("severity", ">=", "3")]
    assert parse_filter_pairs("pluginName~contains~OpenSSL") == [
        ("pluginName", "contains", "OpenSSL")
    ]
    assert parse_filter_pairs("severity=4; exploitAvailable=true") == [
        ("severity", "=", "4"),
        ("exploitAvailable", "=", "true"),
    ]


def test_filter_json_forms_both_dialects():
    analysis = [{"filterName": "severity", "operator": "=", "value": "4"}]
    hosts = [{"property": "acrScore", "operator": ">=", "value": "7"}]
    assert parse_filter_pairs(analysis) == [("severity", "=", "4")]
    assert parse_filter_pairs(hosts) == [("acrScore", ">=", "7")]
    assert parse_filter_pairs({"severity": "4"}) == [("severity", "=", "4")]
    assert parse_filter_pairs('{"and": [{"property": "ip", "value": "10.0.0.5"}]}') == [
        ("ip", "=", "10.0.0.5")
    ]


def test_bad_filter_reports_an_example():
    with pytest.raises(InvalidArgumentError) as excinfo:
        parse_filter_pairs("severity")
    assert excinfo.value.details["example"]["filters"] == "severity=4; exploitAvailable=true"


def test_filter_dialects_follow_the_endpoint(sc):
    assert filter_dialect(OPERATIONS_BY_ID["analysis.run"]) == "analysis"
    assert filter_dialect(OPERATIONS_BY_ID["hosts.search"]) == "hosts"
    assert filter_dialect(OPERATIONS_BY_ID["scan.list"]) == "none"


def test_normalize_filters_builds_the_shape_each_dialect_needs():
    analysis = normalize_filters("severity=4", "analysis")
    assert analysis == [{"filterName": "severity", "operator": "=", "value": "4"}]
    hosts = normalize_filters("acrScore~gte~7", "hosts")
    assert hosts == {"and": [{"property": "acrScore", "operator": ">=", "value": "7"}]}


def test_path_params_are_url_quoted():
    op = OPERATIONS_BY_ID["scan.get"]
    assert build_path(op, {"id": "12"}) == "/scan/12"
    op = OPERATIONS_BY_ID["repository_attachment.get"]
    assert build_path(op, {"id": 3, "attachment_id": "a b"}) == "/repository/3/attachment/a%20b"


def test_missing_path_param_returns_the_call_that_would_work():
    op = OPERATIONS_BY_ID["scan.launch"]
    with pytest.raises(InvalidArgumentError) as excinfo:
        build_path(op, {})
    example = excinfo.value.details["example"]
    assert example["arguments"]["path_params"] == {"id": 1}


def test_unexpected_path_param_is_rejected():
    op = OPERATIONS_BY_ID["scan.get"]
    with pytest.raises(InvalidArgumentError) as excinfo:
        build_path(op, {"id": 1, "scan_id": 2})
    assert excinfo.value.details["unexpected"] == ["scan_id"]


def test_operation_resolves_from_concrete_path():
    op = resolve_operation("POST /scan/17/launch")
    assert op["id"] == "scan.launch"
    op = resolve_operation("/rest/scan/17")
    assert op["method"] == "GET" and op["path"] == "/scan/{id}"


def test_bare_path_defaults_to_get():
    op = resolve_operation("/scan/7")
    assert op["method"] == "GET" and op["id"] == "scan.get"


def test_resource_aliases_resolve():
    assert resolve_resource("assets")[0] == "asset"
    assert resolve_resource("scan_results")[0] == "scan_result"
    assert resolve_resource(" Scan ")[0] == "scan"


def test_unknown_resource_lists_what_exists():
    with pytest.raises(UnknownResourceError) as excinfo:
        resolve_resource("scanz")
    details = excinfo.value.to_payload()["error"]
    assert "scan" in details["available"]
    assert "scan" in details["did_you_mean"]


def test_search_finds_operations_by_verb_and_family():
    assert any(op["id"] == "scan.launch" for op in search("launch"))
    assert any(op["id"] == "recast_risk_rule.apply" for op in search("recast"))
    assert any(op["family"] == "Scan Result" for op in search("scanresult"))


def test_example_body_uses_documented_defaults():
    body = example_body(OPERATIONS_BY_ID["scan_result.import_file"])
    assert body["repository"] == {}
    assert body["dhcpTracking"] == "false"
    assert body["classifyMitigatedAge"] == 0


def test_example_call_puts_query_bound_bodies_in_query():
    op = OPERATIONS_BY_ID["report.send"]
    example = example_call(op)
    assert "body" not in example["arguments"]
    assert "pubSites" in example["arguments"]["query"]


def test_every_resource_collection_operation_builds():
    for name, spec in resources().items():
        op = OPERATIONS_BY_ID[f"{name}.list"]
        assert build_path(op, {}) == spec["collection"]
