"""OSV.dev: open-source package vulnerabilities."""

import re
from typing import Any
from urllib.parse import quote

from .. import validation as v
from ..http import http
from ..models import not_found, success
from ..shaping import clip
from ..tooling import tool

SOURCE = "osv"
API = "https://api.osv.dev/v1"
BATCH_LIMIT = 1000  # OSV rejects larger batches
MAX_PAGES = 20
ECOSYSTEMS = (
    "npm", "PyPI", "Go", "Maven", "NuGet", "Packagist", "RubyGems", "crates.io", "Hex", "Pub",
    "Debian", "Ubuntu", "Alpine", "Linux", "Android",
)
_ECO_RE = re.compile(r"^[A-Za-z][A-Za-z0-9.\-]{1,30}(:[A-Za-z0-9.\-:]{1,30})?$")


def ecosystem_name(value: object) -> str:
    """Canonical ecosystem spelling; a release suffix (Debian:12, Alpine:v3.18) is kept."""
    text = v.text(value, "ecosystem", 60)
    if not _ECO_RE.match(text):
        raise v.ValidationError(f"Invalid ecosystem {text!r}: choose one of {', '.join(ECOSYSTEMS)}")
    head, sep, tail = text.partition(":")
    return v.choice(head, ECOSYSTEMS, "ecosystem") + sep + tail


def _fixed_versions(vuln: dict[str, Any], package: str | None) -> list[str]:
    fixed: list[str] = []
    for aff in vuln.get("affected", []):
        if package and aff.get("package", {}).get("name") != package:
            continue
        for rng in aff.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event and event["fixed"] not in fixed:
                    fixed.append(event["fixed"])
    return fixed


def _summary(vuln: dict[str, Any], package: str | None = None) -> dict[str, Any]:
    return {
        "id": vuln.get("id"),
        "aliases": vuln.get("aliases", []),
        "summary": clip(vuln.get("summary"), 300),
        "published": vuln.get("published"),
        "modified": vuln.get("modified"),
        "severity": vuln.get("severity", []),
        "fixed_versions": _fixed_versions(vuln, package),
    }


@tool
async def osv_query(package: str, ecosystem: str, version: str) -> dict[str, Any]:
    """Known vulnerabilities for one package version, from OSV.dev. Ecosystem examples: npm, PyPI, Go, Maven, Debian:12, Alpine:v3.18."""
    name = v.package_name(package)
    eco = ecosystem_name(ecosystem)
    ver = v.version_string(version)
    vulns: list[dict[str, Any]] = []
    token: str | None = None
    cached = True
    pages = 0
    while True:
        body: dict[str, Any] = {"package": {"name": name, "ecosystem": eco}, "version": ver}
        if token:
            body["page_token"] = token
        resp = await http.request(SOURCE, f"{API}/query", method="POST", json_body=body)
        cached = cached and resp.from_cache
        data = resp.data or {}
        vulns += data.get("vulns", [])
        token = data.get("next_page_token")
        pages += 1
        if not token or pages >= 5:
            break
    if not vulns:
        return not_found(
            SOURCE,
            f"OSV lists no known vulnerabilities for {eco} {name}@{ver}. The lookup worked, but OSV only covers open-source packages, so this is not proof of safety.",
            from_cache=cached,
        )
    out: dict[str, Any] = {
        "package": name, "ecosystem": eco, "version": ver,
        "count": len(vulns), "vulnerabilities": [_summary(x, name) for x in vulns],
    }
    if token:
        out["truncated"] = True
    return success(SOURCE, out, from_cache=cached)


@tool
async def osv_get(id: str) -> dict[str, Any]:
    """One OSV record by ID (GHSA-..., CVE-..., PYSEC-..., and so on): details, aliases, affected ranges and fixed versions."""
    oid = v.osv_id(id)
    resp = await http.request(SOURCE, f"{API}/vulns/{quote(oid, safe='')}")
    vuln = resp.data
    if resp.status == 404 or not vuln:
        return not_found(SOURCE, f"OSV has no record {oid}.", from_cache=resp.from_cache)
    out = _summary(vuln)
    out["details"] = clip(vuln.get("details"), 2000)
    out["affected"] = [
        {
            "package": a.get("package", {}).get("name"),
            "ecosystem": a.get("package", {}).get("ecosystem"),
            "ranges": [{"type": r.get("type"), "events": r.get("events", [])} for r in a.get("ranges", [])],
            "versions": a.get("versions", []),
        }
        for a in vuln.get("affected", [])[:10]
    ]
    out["references"] = [r.get("url") for r in vuln.get("references", []) if r.get("url")]
    return success(SOURCE, out, from_cache=resp.from_cache)


@tool
async def osv_batch(queries: list[dict[str, str]]) -> dict[str, Any]:
    """Check many packages at once (max 1000). Each query is {package, ecosystem, version}. Returns the vulnerability IDs per package; follow up with osv_get."""
    if not isinstance(queries, list) or not queries:
        raise v.ValidationError("queries must be a non-empty list of {package, ecosystem, version}")
    if len(queries) > BATCH_LIMIT:
        raise v.ValidationError(f"queries may contain at most {BATCH_LIMIT} entries (got {len(queries)})")
    prepared: list[dict[str, Any]] = []
    for i, q in enumerate(queries):
        if not isinstance(q, dict):
            raise v.ValidationError(f"queries[{i}] must be an object with package, ecosystem and version")
        prepared.append({
            "package": {"name": v.package_name(q.get("package"), f"queries[{i}].package"), "ecosystem": ecosystem_name(q.get("ecosystem"))},
            "version": v.version_string(q.get("version"), f"queries[{i}].version"),
        })
    ids: list[list[str]] = [[] for _ in prepared]
    pending = list(range(len(prepared)))
    tokens: dict[int, str] = {}
    cached = True
    for _ in range(MAX_PAGES):
        batch = []
        for i in pending:
            q = dict(prepared[i])
            if i in tokens:
                q["page_token"] = tokens[i]
            batch.append(q)
        resp = await http.request(SOURCE, f"{API}/querybatch", method="POST", json_body={"queries": batch})
        cached = cached and resp.from_cache
        results = (resp.data or {}).get("results", [])
        nxt: list[int] = []
        for i, res in zip(pending, results):
            ids[i] += [x["id"] for x in res.get("vulns", []) if "id" in x]
            if res.get("next_page_token"):
                tokens[i] = res["next_page_token"]
                nxt.append(i)
        pending = nxt
        if not pending:
            break
    rows = [
        {"package": p["package"]["name"], "ecosystem": p["package"]["ecosystem"], "version": p["version"],
         "vuln_count": len(found), "vuln_ids": found}
        for p, found in zip(prepared, ids)
    ]
    with_vulns = sum(1 for r in rows if r["vuln_count"])
    data: dict[str, Any] = {"total_packages": len(rows), "packages_with_vulns": with_vulns, "results": rows}
    if pending:
        data["incomplete"] = f"{len(pending)} package(s) still had more pages after {MAX_PAGES} rounds"
    if not with_vulns:
        return not_found(SOURCE, "OSV lists no known vulnerabilities for any of the packages (all were checked).", from_cache=cached, data=data)
    return success(SOURCE, data, from_cache=cached)
