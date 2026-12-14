#!/usr/bin/env python3
"""Trim the scraped docs surface into the compact data file the server ships.

Input : data/docs-cache/*.htm  (dev only, not committed)
Output: data/api-surface.json  (committed; provenance for catalog.py)

Run:  python3 scripts/build_surface_data.py
"""

from __future__ import annotations

import glob
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / "data" / "docs-cache"
OUT = ROOT / "data" / "api-surface.json"

sys.path.insert(0, str(Path(__file__).resolve().parent))
from extract_from_docs import canonical_path, parse_page  # noqa: E402


def ensure_cache() -> None:
    """Download any missing docs page into data/docs-cache (gitignored)."""
    import urllib.request

    index_url = "https://docs.tenable.com/security-center/api/index.htm"
    headers = {"User-Agent": "Mozilla/5.0 (compatible; tenable-sc-surface-builder)"}
    CACHE.mkdir(parents=True, exist_ok=True)
    index = (
        urllib.request.urlopen(urllib.request.Request(index_url, headers=headers), timeout=45)
        .read()
        .decode("utf-8", "ignore")
    )
    pages = [
        href
        for href in dict.fromkeys(re.findall(r'href="([^"#]+\.htm)"', index))
        if href not in ("index.htm", "Changelog.htm") and not href.startswith("/")
    ]
    missing = 0
    for page in pages:
        dest = CACHE / page
        if dest.exists() and dest.stat().st_size > 1000:
            continue
        try:
            body = urllib.request.urlopen(
                urllib.request.Request(index_url.rsplit("/", 1)[0] + "/" + page, headers=headers),
                timeout=45,
            ).read()
        except Exception as exc:  # noqa: BLE001 - missing pages are tolerated
            print(f"  skipped {page}: {exc}")
            continue
        dest.write_bytes(body)
        missing += 1
    print(f"docs cache: {len(pages)} pages ({missing} downloaded)")


def main() -> None:
    ensure_cache()
    ops = []
    for f in sorted(glob.glob(str(CACHE / "*.htm"))):
        page = parse_page(f)
        for op in page["ops"]:
            desc = re.sub(r"\s+", " ", op["description"]).strip()
            ops.append(
                {
                    "family": page["title"],
                    "path": canonical_path(op["path"]),
                    "method": op["method"],
                    "description": desc[:320],
                    "fields": op["fields"][:80],
                    "params": op["params"][:40],
                    "body_location": op.get("body_location", "body"),
                    "body_fields": op.get("body_fields", [])[:40],
                }
            )

    # de-duplicate (same method+path from alias headings)
    seen: dict[tuple[str, str], dict] = {}
    for op in ops:
        key = (op["method"], op["path"])
        if key in seen:
            prev = seen[key]
            if len(op["fields"]) > len(prev["fields"]):
                prev["fields"] = op["fields"]
            if len(op["params"]) > len(prev["params"]):
                prev["params"] = op["params"]
            if len(op["description"]) > len(prev["description"]):
                prev["description"] = op["description"]
            if len(op.get("body_fields", [])) > len(prev.get("body_fields", [])):
                prev["body_fields"] = op["body_fields"]
                prev["body_location"] = op["body_location"]
            continue
        seen[key] = op

    ops = sorted(seen.values(), key=lambda o: (o["family"], o["path"], o["method"]))
    OUT.write_text(json.dumps(ops, indent=0))
    print(f"wrote {OUT} : {len(ops)} operations, {OUT.stat().st_size // 1024} KiB")
    fams: dict[str, int] = {}
    for o in ops:
        fams[o["family"]] = fams.get(o["family"], 0) + 1
    print(f"families: {len(fams)}")
    thin = [f"{o['method']} {o['path']}" for o in ops if len(o["description"]) < 5]
    print(f"thin descriptions: {thin}")


if __name__ == "__main__":
    main()
