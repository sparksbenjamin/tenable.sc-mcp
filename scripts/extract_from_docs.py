#!/usr/bin/env python3
"""Extract operations from cached Tenable.sc API doc pages (dev tool).

Conventions found in docs.tenable.com/security-center/api/*.htm:

  * Every path is an <h3> whose text starts with "/".
  * Docs list BOTH `/x/{id}` and `/x/{uuid}` as two consecutive headings with no
    body between them — they are ALIASES of one endpoint, not two.
  * A "Methods" heading (then one panel/table block per verb) follows the
    heading group the methods belong to.
  * Multiple verbs for one path appear as repeated method markers, in order.
  * `/tes/...` paths are Tenable Enclave Security endpoints (different product).
  * `/mgmt/...` paths are Tenable Director (downstream SC management).

Output: operations.json — canonical ops with method, path, verb, fields, params,
description and a documentation example response.
"""

import glob
import html
import json
import re

VERBS = ("GET", "POST", "PATCH", "DELETE", "PUT")

PAGE_TITLES = {}  # filled from <title>


def txt(fragment: str) -> str:
    frag = re.sub(r"(?is)<script.*?</script>|<style.*?</style>", " ", fragment)
    frag = re.sub(r"(?i)<br\s*/?>", "\n", frag)
    frag = re.sub(r"(?i)</p>|</div>|</li>|</h[1-6]>|</tr>|</pre>|</td>|</th>", "\n", frag)
    frag = re.sub(r"<[^>]+>", " ", frag)
    frag = html.unescape(frag)
    frag = re.sub(r"[ \t\xa0]+", " ", frag)
    frag = re.sub(r"\n\s*\n+", "\n", frag)
    return frag.strip()


PLACEHOLDER_NAMES = {
    "uuid": "id",
    "orgUUID": "org_id",
    "orgID": "org_id",
    "dID": "dashboard_id",
    "cID": "component_id",
    "attachmentID": "attachment_id",
    "sequenceID": "sequence_id",
    "templateID": "template_id",
    "pluginID": "plugin_id",
    "agentScannerID": "agent_scanner_id",
    "agentScanID": "id",
    "ticket_id": "ticket_id",
}


def canonical_path(path: str) -> str:
    p = re.sub(r"\s*/\s*", "/", path.strip())  # "/mgmt / scanResult" typo
    p = re.sub(
        r"\{([^}]+)\}", lambda m: "{" + PLACEHOLDER_NAMES.get(m.group(1), m.group(1)) + "}", p
    )
    p = re.sub(r"::[A-Z]+$", "", p)  # "/x/plugins::GET" anchor artifact
    p = re.sub(r"\s*\[[^\]]*\]\s*", "", p)  # " [ TES only ]" annotations
    p = re.sub(r"/{2,}", "/", p)
    p = re.sub(r"\s+", "", p)  # "/a uditFile..." typo
    return p


def norm_path_for_match(path: str) -> str:
    return re.sub(r"\{[^}]*\}", "{x}", path.strip("/"))


def method_marks(body: str):
    marks = {}
    for m in re.finditer(r'<div class="panelHeader"[^>]*>\s*<b>\s*([A-Z]+)\s*</b>', body):
        marks[m.start()] = m.group(1)
    for m in re.finditer(r"(?is)<th[^>]*>(.*?)</th>", body):
        inner = m.group(1)
        t = txt(inner).strip().upper()
        if t in VERBS:
            marks.setdefault(m.start(), t)
        else:
            bare = re.sub(r"<[^>]+>", " ", inner)
            hit = re.search(r"\b(GET|POST|PATCH|DELETE|PUT)\b", bare)
            if hit and len(txt(inner)) < 40:
                marks.setdefault(m.start(), hit.group(1))
    return sorted(marks.items())


def allowed_fields(content: str) -> list[str]:
    m = re.search(r"(?is)Allowed Fields(.*?)(Legend|</table>|</div>\s*</div>)", content)
    if not m:
        return []
    names = []
    for raw in re.split(r"<br\s*/?>|</p>|</div>|</td>", m.group(1)):
        t = txt(raw).lstrip("*").strip()
        t = re.sub(r"\s+", " ", t)
        if t and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]*", t):
            names.append(t)
    return list(dict.fromkeys(names))


def request_params(content: str):
    m = re.search(
        r"(?is)Request\s+(?:Query\s+)?Parameters(.*?)"
        r"(?:<h5[^>]*>\s*Example|Example Response|</table>\s*</div>)",
        content,
    )
    if not m:
        m = re.search(r"(?is)Request\s+(?:Query\s+)?Parameters(.*)", content)
    if not m:
        return [], "", False
    block = m.group(1)
    raw = txt(block)
    names: list[str] = []
    for row in re.finditer(r"(?is)<tr[^>]*>(.*?)</tr>", block):
        cells = [txt(c) for c in re.findall(r"(?is)<t[dh][^>]*>(.*?)</t[dh]>", row.group(1))]
        cells = [c for c in cells if c]
        if not cells:
            continue
        if len(cells) > 1 and re.fullmatch(r"[Nn]ame", cells[0]) and "ype" in cells[1]:
            continue
        cand = cells[0]
        mm = re.match(r"([A-Za-z][A-Za-z0-9_]*)", cand)
        if mm:
            names.append(mm.group(1))
    if not names:
        names = re.findall(r"\b([a-zA-Z][A-Za-z0-9_]{1,40})\s*\((?:required|optional)", raw)
    no_params = bool(re.match(r"^\s*None\b", raw)) and not names
    return list(dict.fromkeys(names)), raw[:3000], no_params


def _balanced_json_like(text: str) -> str:
    """Return the first balanced {...} or [...] run from a pseudo-schema block."""
    start = min((i for i in (text.find("{"), text.find("[")) if i >= 0), default=-1)
    if start < 0:
        return ""
    opener = text[start]
    closer = "}" if opener == "{" else "]"
    depth = 0
    in_str = False
    esc = False
    for idx in range(start, len(text)):
        ch = text[idx]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return text[start : idx + 1]
    return text[start:]


_TYPE_RE = re.compile(r"<\s*([A-Za-z_][A-Za-z0-9_ ]*)\s*>")


def request_body_schema(content: str) -> tuple[str, list[dict]]:
    """Parse the Request Parameters pseudo-schema into field descriptors.

    Returns (location, fields) where location is "query" for
    "Request Query Parameters" sections and "body" otherwise. Each field is
    {"name", "type", "options", "default"} with dotted names for nesting.
    """
    match = re.search(
        r"(?is)Request\s+(Query\s+)?Parameters(.*?)"
        r"(?:<h5[^>]*>\s*Example|Example Response|</td>\s*</tr>)",
        content,
    )
    if not match:
        match = re.search(r"(?is)Request\s+(Query\s+)?Parameters(.*)", content)
    if not match:
        return "body", []
    location = "query" if match.group(1) else "body"
    block = match.group(2)

    pres = re.findall(r"(?is)<pre[^>]*>(.*?)</pre>", block)
    if not pres:
        return location, []
    schema_text = html.unescape(re.sub(r"<[^>]+>", "", pres[0]))
    body = _balanced_json_like(schema_text)
    if not body:
        return location, []

    fields: list[dict] = []
    stack: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip().rstrip(",")
        if not line:
            continue
        if line in ("}", "]", "},", "],") or line.startswith(("}", "]")):
            if stack:
                stack.pop()
            continue
        key_match = re.match(r'^"([^"]+)"\s*:\s*(.*)$', line)
        if not key_match:
            continue
        name, rest = key_match.group(1), key_match.group(2).strip()
        rest = rest.rstrip(",").strip()
        full = ".".join(stack + [name]) if stack else name
        if rest.startswith("{"):
            fields.append({"name": full, "type": "object", "options": [], "default": None})
            stack.append(name)
            continue
        if rest.startswith("["):
            fields.append({"name": full, "type": "array", "options": [], "default": None})
            if not rest.rstrip(",").endswith("]"):
                stack.append(name)
            continue
        type_match = _TYPE_RE.search(rest)
        ftype = type_match.group(1).strip().lower() if type_match else "mixed"
        options = re.findall(r'"([^"<>]*)"', rest.split("DEFAULT")[0])
        options = [opt for opt in options if opt not in ("true", "false")] or [
            opt for opt in options if opt in ("true", "false")
        ]
        default_match = re.search(r"DEFAULT\s+\"?([^\"\s,]+)\"?", rest)
        fields.append(
            {
                "name": full,
                "type": ftype,
                "options": options[:12],
                "default": default_match.group(1) if default_match else None,
            }
        )
    return location, fields


def example_block(content: str) -> str:
    m = re.search(r"(?is)Example Response(.*)", content)
    if not m:
        return ""
    pres = re.findall(r"(?is)<pre[^>]*>(.*?)</pre>", m.group(1))
    if pres:
        return html.unescape(re.sub(r"<[^>]+>", "", pres[0])).strip()[:9000]
    t = txt(m.group(1))
    return t[:2000] if t and not t.lower().startswith(("none", "expand")) else ""


def page_family(page: str, title: str) -> str:
    return title


def parse_page(path: str) -> dict:
    raw = open(path, encoding="utf-8", errors="ignore").read()
    fname = path.split("/")[-1]
    tm = re.search(r"<title>(.*?)</title>", raw, re.S)
    title = html.unescape(tm.group(1)).strip() if tm else fname
    title = re.sub(r"^Tenable Security Center API:\s*", "", title).strip()

    body_m = re.search(r'(?is)<div id="main-content"[^>]*>(.*)', raw)
    body = body_m.group(1) if body_m else raw

    # Path headings are usually <h3>, but Confluence bumps them to <h4>/<h5>
    # when the block sits inside a table cell (e.g. /report/{id}/download).
    heads = [
        (m.start(), m.end(), txt(m.group(1)))
        for m in re.finditer(r"(?is)<h[345][^>]*>(.*?)</h[345]>", body)
    ]
    heads = [h for h in heads if h[2].startswith("/")]
    marks = method_marks(body)

    # group consecutive headings that have no method markers between them.
    # Docs list aliases as "PRIMARY heading + ALIAS heading" pairs with nothing
    # between them, so an alias attaches BACKWARD to the previous heading — the
    # methods that follow the pair belong to the PRIMARY path.
    groups = []  # list of {"paths": [...], "start": pos, "end": pos}
    prev_end = None
    for hs, he, hpath in heads:
        is_alias = False
        if prev_end is not None:
            between = body[prev_end:hs]
            straddles = [p for p, v in marks if prev_end <= p < hs]
            if (
                not straddles
                and not re.search(r"(?is)<h5[^>]*>\s*Methods", between)
                and len(txt(between)) < 400
            ):
                is_alias = True
        if is_alias:
            groups[-1]["paths"].append(hpath)
        else:
            groups.append({"paths": [hpath], "start": hs, "end": he})
        prev_end = he

    # map each group to the first method marker that follows it
    group_by_start = groups
    ops = []
    for gi, g in enumerate(group_by_start):
        lower = g["end"]
        upper = group_by_start[gi + 1]["start"] if gi + 1 < len(group_by_start) else len(body)
        gmarks = [(p, v) for p, v in marks if lower <= p < upper]
        if not gmarks:
            continue
        spans = []
        for i, (p, v) in enumerate(gmarks):
            end = gmarks[i + 1][0] if i + 1 < len(gmarks) else upper
            spans.append((p, v, end))
        for p, v, end in spans:
            content = body[p:end]
            desc_m = re.search(
                r"(?is)(?:<td[^>]*>|<div class=\"panelContent\"[^>]*>)(.*?)(?:<h5|</td>)", content
            )
            desc = txt(desc_m.group(1)) if desc_m else txt(content)
            desc = re.sub(r"(?is)^(GET|POST|PATCH|DELETE)\b", "", desc).strip()
            desc = re.sub(r"\s+", " ", desc)[:500]
            fields = allowed_fields(content)
            params, params_raw, no_params = request_params(content)
            body_location, body_fields = request_body_schema(content)
            example = example_block(content)
            ops.append(
                {
                    "family": title,
                    "page": fname,
                    "path": g["paths"][0],
                    "aliases": g["paths"][1:],
                    "method": v,
                    "description": desc,
                    "fields": fields,
                    "params": params,
                    "params_raw": params_raw,
                    "params_none": no_params,
                    "body_location": body_location,
                    "body_fields": body_fields,
                    "example": example,
                }
            )
    return {"page": fname, "title": title, "ops": ops}


def main() -> None:
    all_ops = []
    pages = []
    for f in sorted(glob.glob("pages/*.htm")):
        data = parse_page(f)
        pages.append({"page": data["page"], "title": data["title"], "ops": len(data["ops"])})
        all_ops.extend(data["ops"])

    # canonicalise + dedupe
    merged: dict[tuple[str, str], dict] = {}
    for op in all_ops:
        cp = canonical_path(op["path"])
        op["canonical_path"] = cp
        key = (op["method"], cp)
        if key in merged:
            prev = merged[key]
            # merge the richer copy
            if len(op["fields"]) > len(prev["fields"]):
                prev["fields"] = op["fields"]
            if len(op["params"]) > len(prev["params"]):
                prev["params"] = op["params"]
            if len(op["example"]) > len(prev["example"]):
                prev["example"] = op["example"]
            if len(op["description"]) > len(prev["description"]):
                prev["description"] = op["description"]
            prev.setdefault("aliases", [])
            for a in op.get("aliases", []) + [op["path"]]:
                if a not in prev["aliases"] and a != prev["path"]:
                    prev["aliases"].append(a)
            continue
        merged[key] = op

    ops = sorted(merged.values(), key=lambda o: (o["family"], o["canonical_path"], o["method"]))
    for op in ops:
        op["id"] = f"{op['method'].lower()}:{op['canonical_path']}"
        op["product"] = (
            "enclave"
            if op["canonical_path"].startswith("/tes/")
            else "director"
            if op["canonical_path"].startswith("/mgmt/")
            else "security-center"
        )

    with open("operations.json", "w") as fh:
        json.dump(ops, fh, indent=1)

    verbs: dict[str, int] = {}
    for o in ops:
        verbs[o["method"]] = verbs.get(o["method"], 0) + 1
    products: dict[str, int] = {}
    for o in ops:
        products[o["product"]] = products.get(o["product"], 0) + 1
    print(f"raw ops={len(all_ops)} canonical ops={len(ops)} verbs={verbs} products={products}")
    print(f"families={len({o['family'] for o in ops})}")
    missing_desc = [o["id"] for o in ops if not o["description"] or len(o["description"]) < 5]
    print(f"ops with thin/missing description: {missing_desc}")
    no_fields = sum(1 for o in ops if not o["fields"] and o["method"] == "GET")
    print(f"GET ops without documented fields: {no_fields}")


if __name__ == "__main__":
    main()
