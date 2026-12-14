"""Response shaping: the 'clean answers for the LLM' contract."""

from __future__ import annotations

import json

from tenable_sc_mcp.render import (
    extract_lists,
    normalize,
    render,
    render_binary,
    to_iso,
    unwrap,
)


def test_unwrap_drops_the_transport_envelope():
    payload = {
        "type": "regular",
        "response": [{"id": "1"}],
        "error_code": 0,
        "error_msg": "",
        "warnings": [],
        "timestamp": 1,
    }
    assert unwrap(payload) == [{"id": "1"}]
    assert unwrap([{"id": "1"}]) == [{"id": "1"}]


def test_epochs_become_iso_and_empty_values_disappear():
    body = {
        "id": "5",
        "createdTime": "1426871916",
        "description": "",
        "missing": None,
        "nested": {"lastSeen": "1700000000", "note": ""},
    }
    out = normalize(body)
    assert out["createdTime"] == "2015-03-20T17:18:36Z"
    assert "description" not in out
    assert "missing" not in out
    assert out["nested"]["lastSeen"] == "2023-11-14T22:13:20Z"
    assert "note" not in out["nested"]


def test_to_iso_rejects_non_epochs():
    assert to_iso("10.0.0.5") is None
    assert to_iso("123") is None
    assert to_iso("") is None


def test_scan_result_usable_and_manageable_merge_without_duplicates():
    body = {
        "usable": [{"id": "1", "name": "a"}, {"id": "2", "name": "b"}],
        "manageable": [{"id": "2", "name": "b"}, {"id": "3", "name": "c"}],
    }
    items, total = extract_lists(body)
    assert [row["id"] for row in items] == ["1", "2", "3"]
    assert total == 3


def test_hosts_search_envelope_is_paginated():
    body = {
        "results": [{"ipAddress": "10.0.0.5"}],
        "totalRecords": "1",
        "returnedRecords": 1,
        "startOffset": "0",
        "endOffset": "50",
    }
    items, total = extract_lists(body)
    assert len(items) == 1
    assert total == 1


def test_analysis_envelope_reports_total_records():
    body = {
        "results": [{"ip": "1.1.1.1"}, {"ip": "2.2.2.2"}],
        "totalRecords": 500,
        "returnedRecords": 2,
    }
    items, total = extract_lists(body)
    assert len(items) == 2
    assert total == 500


def test_list_render_truncates_at_item_boundaries_with_a_cursor():
    body = [{"id": str(i), "name": f"row {i}"} for i in range(120)]
    text = render(operation="scan.list", body=body, method="GET", path="scan", max_items=10)
    payload = json.loads(text)
    assert payload["ok"] is True
    assert payload["data"]["count"] == 10
    assert payload["data"]["total"] == 120
    assert payload["data"]["truncated"] is True
    assert payload["data"]["next_offset"] == 10
    assert len(payload["data"]["items"]) == 10


def test_list_render_applies_offset_client_side():
    body = [{"id": str(i)} for i in range(10)]
    payload = json.loads(
        render(operation=None, body=body, method="GET", path="scan", max_items=3, offset=5)
    )
    assert [item["id"] for item in payload["data"]["items"]] == ["5", "6", "7"]
    assert payload["data"]["offset"] == 5
    assert payload["data"]["next_offset"] == 8


def test_empty_result_is_explicit_not_an_error():
    payload = json.loads(render(operation="scan.list", body=[], method="GET", path="scan"))
    assert payload["ok"] is True
    assert payload["data"] == {"items": [], "count": 0, "total": 0}


def test_oversized_object_is_replaced_by_a_key_ledger():
    body = {"blob": "x" * 90_000, "id": "1"}
    payload = json.loads(render(operation=None, body=body, method="GET", path="x", max_chars=1000))
    assert payload["meta"]["truncated"] is True
    assert "blob" in payload["data"]["keys"]
    assert "exceeds" in payload["data"]["note"]


def test_binary_text_is_inlined_and_binary_is_base64():
    text = render_binary(
        operation="policy.export",
        content=b"<policy/>",
        content_type="text/xml",
        filename="p.xml",
        method="POST",
        path="policy/1/export",
    )
    payload = json.loads(text)
    assert payload["encoding"] == "utf-8"
    assert payload["data"] == "<policy/>"
    assert len(payload["sha256"]) == 64

    binary = render_binary(
        operation="scan_result.download",
        content=b"PK\x03\x04\x00",
        content_type="application/zip",
        filename="r.zip",
        method="POST",
        path="scanResult/1/download",
    )
    payload = json.loads(binary)
    assert payload["encoding"] == "base64"
    assert payload["size_bytes"] == 5


def test_small_payloads_are_pretty_printed_and_large_ones_are_compact():
    small = render(operation=None, body={"id": "1"}, method="GET", path="x")
    assert "\n" in small
    big = render(operation=None, body={"rows": [{"a": 1}] * 4000}, method="GET", path="x")
    assert len(big) > 6000
    assert "\n" not in big
