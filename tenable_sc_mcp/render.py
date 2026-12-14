"""Response shaping: turn SC's envelopes into something a model can read.

SC answers in several shapes that are hostile to a language model:

    {"type":"regular","response":[...],"error_code":0,...}          plain list
    {"response":{"usable":[...],"manageable":[...]}}                scan results
    {"response":{"results":[...],"totalRecords":123}}               analysis
    {"response":[{"id":"5","createdTime":"1426871916", ...}]}       stringy ids,
                                                                    epoch strings

This module normalises all of it into one contract:

    {"ok": true,
     "operation": "scan.list",
     "data": {"items": [...], "count": 50, "total": 129, "next_offset": 50},
     "meta": {"method":"GET","path":"/rest/scan","status":200,"elapsed_ms":41,
              "truncated": false}}

A single object returns `data` as an object. Huge payloads are cut at item
boundaries with an explicit `truncated` flag and a `next_offset` the model can
feed back into the same tool — never a mid-token slice of JSON.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

DEFAULT_MAX_ITEMS = 50
DEFAULT_MAX_CHARS = 45_000
PRETTY_LIMIT = 6_000

# Keys whose value is a unix epoch SC returns as a string.
TIME_KEYS = {
    "createdTime",
    "modifiedTime",
    "lastModifiedTime",
    "startTime",
    "finishTime",
    "lastSeen",
    "firstSeen",
    "lastScanTime",
    "lastMitigated",
    "lastLoggedTime",
    "time",
    "timestamp",
    "lastAuthTime",
    "licenseExpiration",
    "pluginSetTime",
    "lastUpdated",
    "nextRun",
    "scanTime",
    "lastSchedule",
    "created",
    "updated",
}
# Keys that are network identifiers, not epochs.
_EPOCH_RE = re.compile(r"^\d{10}$")


def to_iso(epoch: Any) -> str | None:
    try:
        value = int(str(epoch))
    except (TypeError, ValueError):
        return None
    if not 10**9 <= value <= 4 * 10**9:
        return None
    try:
        return datetime.fromtimestamp(value, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def normalize(value: Any, key: str | None = None) -> Any:
    """Recursively de-stringify SC payloads: epochs to ISO, numeric ids to int."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for raw_key, raw_val in value.items():
            if raw_val is None:
                continue
            if isinstance(raw_val, str) and raw_val == "":
                continue
            out[raw_key] = normalize(raw_val, raw_key)
        return out
    if isinstance(value, list):
        return [normalize(item) for item in value]
    if isinstance(value, str):
        if key in TIME_KEYS and _EPOCH_RE.match(value):
            iso = to_iso(value)
            if iso:
                return iso
        return value
    return value


def unwrap(payload: Any) -> Any:
    """Drop SC's transport envelope and return only the `response` body."""
    if isinstance(payload, dict) and "response" in payload:
        return payload.get("response")
    return payload


def extract_lists(body: Any) -> tuple[list[Any], int | None]:
    """Return (items, total) from any of SC's list envelopes."""
    if isinstance(body, list):
        return body, len(body)
    if isinstance(body, dict):
        # scanResult style: usable + manageable
        if "usable" in body or "manageable" in body:
            merged: list[Any] = []
            seen: set[Any] = set()
            for key in ("usable", "manageable"):
                for item in body.get(key) or []:
                    ident = item.get("id") if isinstance(item, dict) else item
                    if ident in seen:
                        continue
                    seen.add(ident)
                    merged.append(item)
            total = body.get("totalRecords")
            return merged, int(total) if isinstance(total, (int, str)) and str(
                total
            ).isdigit() else len(merged)
        # analysis style
        if "results" in body:
            items = body.get("results") or []
            total = body.get("totalRecords") or body.get("returnedRecords")
            return items, int(total) if isinstance(total, (int, str)) and str(
                total
            ).isdigit() else len(items)
        for key in ("items", "data", "records", "list"):
            if isinstance(body.get(key), list):
                return body[key], len(body[key])
    return [], None


def _json_size(value: Any) -> int:
    return len(json.dumps(value, default=str, ensure_ascii=False))


def render(
    *,
    operation: str | None,
    body: Any,
    method: str,
    path: str,
    status: int = 200,
    elapsed_ms: int = 0,
    max_items: int = DEFAULT_MAX_ITEMS,
    max_chars: int = DEFAULT_MAX_CHARS,
    offset: int = 0,
    extra_meta: dict[str, Any] | None = None,
) -> str:
    """Render one SC response body into the tool-result contract.

    `offset` skips items client-side, for endpoints that do not paginate
    server-side (most SC list endpoints do not).
    """
    normalized = normalize(unwrap(body))
    meta: dict[str, Any] = {
        "method": method,
        "path": f"/rest/{path.lstrip('/')}",
        "status": status,
        "elapsed_ms": elapsed_ms,
    }
    if extra_meta:
        meta.update(extra_meta)

    items, total = extract_lists(normalized)
    if items:
        truncated = offset > 0
        page = items[offset:] if offset else items
        shown = page[:max_items]
        if len(page) > max_items:
            truncated = True
        while shown and _json_size(shown) > max_chars:
            shown = shown[:-1]
            truncated = True
        data = {"items": shown, "count": len(shown)}
        if total is not None:
            data["total"] = max(total, len(items))
        if offset:
            data["offset"] = offset
        if truncated:
            data["next_offset"] = offset + len(shown)
            data["truncated"] = True
            meta["truncated"] = True
            data["note"] = (
                f"showing {len(shown)} of {data.get('total', len(items))}; pass "
                f"offset={offset + len(shown)} for the next page"
            )
        result = {"ok": True, "operation": operation, "data": data, "meta": meta}
        return _dump(result)

    if isinstance(normalized, dict) and normalized:
        result = {"ok": True, "operation": operation, "data": normalized, "meta": meta}
        text = _dump(result)
        if len(text) > max_chars:
            summary = {
                "keys": {k: _json_size(v) for k, v in normalized.items()},
                "note": (
                    f"object omitted: {len(text)} chars exceeds the {max_chars} limit. "
                    "Re-request with `fields` to select fewer attributes."
                ),
            }
            return _dump(
                {
                    "ok": True,
                    "operation": operation,
                    "data": summary,
                    "meta": {**meta, "truncated": True},
                }
            )
        return text

    # scalars / empty results
    if isinstance(normalized, list) or body in ([], {}, None):
        result = {
            "ok": True,
            "operation": operation,
            "data": {"items": [], "count": 0, "total": 0},
            "meta": meta,
        }
        return _dump(result)

    result = {"ok": True, "operation": operation, "data": normalized, "meta": meta}
    return _dump(result)


def render_binary(
    *,
    operation: str | None,
    content: bytes,
    content_type: str,
    filename: str,
    method: str,
    path: str,
    elapsed_ms: int = 0,
    as_text: bool = False,
) -> str:
    """Render a downloaded file: text inline when safe, base64 otherwise."""
    import hashlib

    size = len(content)
    digest = hashlib.sha256(content).hexdigest()
    printable = _looks_textual(content, content_type)
    base = {
        "operation": operation,
        "filename": filename,
        "size_bytes": size,
        "sha256": digest,
        "content_type": content_type or "application/octet-stream",
    }
    meta = {"method": method, "path": f"/rest/{path.lstrip('/')}", "elapsed_ms": elapsed_ms}
    if (as_text or printable) and size <= DEFAULT_MAX_CHARS:
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is not None:
            return _dump({"ok": True, **base, "encoding": "utf-8", "data": text, "meta": meta})
    return _dump(
        {
            "ok": True,
            **base,
            "encoding": "base64",
            "data": base64.b64encode(content).decode("ascii"),
            "meta": meta,
            "note": "binary payload; decode base64 to write the file",
        }
    )


def _looks_textual(content: bytes, content_type: str) -> bool:
    lowered = (content_type or "").lower()
    if any(token in lowered for token in ("zip", "octet-stream", "pdf", "png", "jpeg")):
        return False
    if any(token in lowered for token in ("xml", "json", "text/", "csv")):
        return True
    sample = content[:512]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _dump(payload: Any, force_compact: bool = False) -> str:
    pretty = (not force_compact) and _json_size(payload) <= PRETTY_LIMIT
    return json.dumps(payload, indent=2 if pretty else None, ensure_ascii=False, default=str)


def summarize_names(items: Iterable[Any], limit: int = 10) -> str:
    """'name (id)' list used by error hints and did-you-mean suggestions."""
    names = []
    for item in items:
        if isinstance(item, dict):
            ident = item.get("id")
            name = item.get("name") or item.get("description")
            if name and ident not in (None, ""):
                names.append(f"{name} [{ident}]")
            elif name:
                names.append(str(name))
        elif item is not None:
            names.append(str(item))
        if len(names) >= limit:
            break
    return ", ".join(names)
