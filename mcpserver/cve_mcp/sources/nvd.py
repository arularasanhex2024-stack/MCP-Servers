"""NVD: CVE records, CPE dictionary and CPE match criteria (https://nvd.nist.gov/developers)."""

from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from .. import validation as v
from ..config import get_settings
from ..http import Resp, SourceError, http
from ..models import not_found, success
from ..shaping import clip
from ..tooling import tool

SOURCE = "nvd"
API = "https://services.nvd.nist.gov/rest/json"
SHORT_TTL = 3600.0  # searches and "recent" go stale quickly
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def _headers() -> dict[str, str]:
    key = get_settings().nvd_api_key
    return {"apiKey": key} if key else {}


async def _get(path: str, params: dict[str, Any], *, max_ttl: float | None = None) -> Resp:
    resp = await http.request(SOURCE, f"{API}/{path}", params=params, headers=_headers(), max_ttl=max_ttl)
    if resp.status == 404 and resp.headers.get("message"):
        # NVD answers a bad API key or a bad parameter with 404 + a "message" header: that is an error, not "not found".
        raise SourceError(SOURCE, "http_error", f"NVD returned HTTP 404 ({resp.headers['message'][:120]})", 404)
    return resp


def _en(items: list[dict[str, Any]] | None) -> str | None:
    for item in items or []:
        if item.get("lang") == "en":
            return item.get("value")
    return None


def _metric(entries: list[dict[str, Any]] | None) -> dict[str, Any] | None:
    """The Primary (NVD) score when present, otherwise the first one NVD lists."""
    if not entries:
        return None
    pick = next((m for m in entries if m.get("type") == "Primary"), entries[0])
    data = pick.get("cvssData", {})
    out = {
        "score": data.get("baseScore"),
        "severity": data.get("baseSeverity") or pick.get("baseSeverity"),
        "vector": data.get("vectorString"),
        "source": pick.get("source"),
        "type": pick.get("type"),
    }
    others = [
        {"score": m.get("cvssData", {}).get("baseScore"), "vector": m.get("cvssData", {}).get("vectorString"), "source": m.get("source")}
        for m in entries
        if m is not pick
    ]
    if others:
        out["other_sources"] = others
    return out


def cvss_block(cve: dict[str, Any]) -> dict[str, Any | None]:
    """CVSS versions kept apart. A missing version is an explicit null, never merged into another."""
    m = cve.get("metrics", {})
    return {
        "v3_1": _metric([e for e in m.get("cvssMetricV31", [])]),
        "v3_0": _metric(m.get("cvssMetricV30")),
        "v4_0": _metric(m.get("cvssMetricV40")),
        "v2": _metric(m.get("cvssMetricV2")),
    }


def best_score(cvss: dict[str, Any | None]) -> tuple[float | None, str | None]:
    """The score to use for ranking: v3.1, then v3.0, v4.0, v2. Returns (score, version label)."""
    for label in ("v3_1", "v3_0", "v4_0", "v2"):
        block = cvss.get(label)
        if block and block.get("score") is not None:
            return float(block["score"]), label
    return None, None


def _weaknesses(cve: dict[str, Any]) -> list[str]:
    seen: list[str] = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("lang") == "en" and d.get("value") not in seen:
                seen.append(d["value"])
    return seen


def _record(cve: dict[str, Any]) -> dict[str, Any]:
    cvss = cvss_block(cve)
    out: dict[str, Any] = {
        "id": cve.get("id"),
        "status": cve.get("vulnStatus"),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "description": _en(cve.get("descriptions")),
        "cvss": cvss,
        "weaknesses": _weaknesses(cve),
        "references": [
            {"url": r.get("url"), "source": r.get("source"), "tags": r.get("tags", [])} for r in cve.get("references", [])
        ],
        "has_cpe_configuration": bool(cve.get("configurations")),
    }
    if cve.get("cisaExploitAdd"):
        out["cisa"] = {
            "exploit_added": cve.get("cisaExploitAdd"),
            "action_due": cve.get("cisaActionDue"),
            "required_action": cve.get("cisaRequiredAction"),
            "vulnerability_name": cve.get("cisaVulnerabilityName"),
        }
    if cve.get("vulnStatus") == "Rejected":
        out["note"] = "NVD marks this CVE as Rejected: it is withdrawn and should not be treated as a real vulnerability."
    return out


def _summary(cve: dict[str, Any]) -> dict[str, Any]:
    score, label = best_score(cvss_block(cve))
    return {
        "id": cve.get("id"),
        "status": cve.get("vulnStatus"),
        "published": cve.get("published"),
        "cvss_score": score,
        "cvss_version": label,
        "description": clip(_en(cve.get("descriptions")), 300),
    }


def _items(resp: Resp) -> tuple[list[dict[str, Any]], int]:
    data = resp.data or {}
    items = [x["cve"] for x in data.get("vulnerabilities", []) if "cve" in x]
    return items, int(data.get("totalResults", len(items)))


def _listing(resp: Resp, what: str, hint: str = "") -> dict[str, Any]:
    items, total = _items(resp)
    if not items:
        return not_found(
            SOURCE,
            f"NVD returned 0 results for {what}. This is not proof that nothing exists.{hint}",
            from_cache=resp.from_cache,
            data={"total": 0},
        )
    data: dict[str, Any] = {"total": total, "returned": len(items), "results": [_summary(c) for c in items]}
    if total > len(items):
        data["truncated"] = True
    return success(SOURCE, data, from_cache=resp.from_cache)


@tool
async def nvd_get(cve_id: str) -> dict[str, Any]:
    """Full NVD record for one CVE: description, status, CVSS v3.1 / v3.0 / v4.0 / v2 scores kept separate, dates, CWE and references."""
    cve = v.cve_id(cve_id)
    resp = await _get("cves/2.0", {"cveId": cve})
    items, _ = _items(resp)
    if resp.status == 404 or not items:
        return not_found(SOURCE, f"NVD has no record for {cve}.", from_cache=resp.from_cache)
    return success(SOURCE, _record(items[0]), from_cache=resp.from_cache)


@tool
async def nvd_search(
    keyword: str,
    limit: int = 20,
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = None,
    cwe_id: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
) -> dict[str, Any]:
    """Keyword search of NVD CVEs. Optional CVSS v3 severity, CWE, and a publication date range (both dates, max 120 days)."""
    kw = v.text(keyword, "keyword")
    n = v.bounded_int(limit, "limit", 20, 1, 100)
    params: dict[str, Any] = {"keywordSearch": kw, "resultsPerPage": n}
    if severity:
        params["cvssV3Severity"] = v.choice(severity, SEVERITIES, "severity")
    if cwe_id:
        params["cweId"] = f"CWE-{v.cwe_number(cwe_id)}"
    window = v.date_range(start_date, end_date)
    if window:
        params["pubStartDate"], params["pubEndDate"] = v.nvd_time(window[0]), v.nvd_time(window[1])
    resp = await _get("cves/2.0", params, max_ttl=SHORT_TTL)
    return _listing(resp, f"keyword {kw!r}", " Try a different spelling or cpe_search for the exact product name.")


@tool
async def nvd_recent(days: int = 7, limit: int = 50, severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = None) -> dict[str, Any]:
    """CVEs published in the last `days` days (1-120)."""
    d = v.bounded_int(days, "days", 7, 1, 120)
    n = v.bounded_int(limit, "limit", 50, 1, 200)
    end = datetime.now(timezone.utc)
    params: dict[str, Any] = {
        "pubStartDate": v.nvd_time(end - timedelta(days=d)),
        "pubEndDate": v.nvd_time(end),
        "resultsPerPage": n,
    }
    if severity:
        params["cvssV3Severity"] = v.choice(severity, SEVERITIES, "severity")
    resp = await _get("cves/2.0", params, max_ttl=SHORT_TTL)
    result = _listing(resp, f"the last {d} days")
    if result.get("found"):
        result["data"]["results"].sort(key=lambda r: r.get("published") or "", reverse=True)
    return result


def parse_cpe23(cpe: str) -> dict[str, str]:
    """Split a cpe:2.3 string on unescaped colons."""
    parts: list[str] = []
    cur = ""
    i = 0
    while i < len(cpe):
        ch = cpe[i]
        if ch == "\\" and i + 1 < len(cpe):
            cur += cpe[i : i + 2]
            i += 2
            continue
        if ch == ":":
            parts.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    parts.append(cur)
    names = ["cpe", "cpe_version", "part", "vendor", "product", "version", "update", "edition", "language", "sw_edition", "target_sw", "target_hw", "other"]
    return {n: parts[k] if k < len(parts) else "*" for k, n in enumerate(names)}


@tool
async def cpe_search(keyword: str, limit: int = 20) -> dict[str, Any]:
    """Search the NVD CPE dictionary. Returns vendor, product, version and the exact cpe:2.3 string."""
    kw = v.text(keyword, "keyword")
    n = v.bounded_int(limit, "limit", 20, 1, 100)
    resp = await _get("cpes/2.0", {"keywordSearch": kw, "resultsPerPage": n})
    data = resp.data or {}
    rows = []
    for p in data.get("products", []):
        c = p.get("cpe", {})
        name = c.get("cpeName")
        if not name:
            continue
        parts = parse_cpe23(name)
        title = next((t.get("title") for t in c.get("titles", []) if t.get("lang") == "en"), None)
        rows.append({
            "cpe": name,
            "vendor": parts["vendor"],
            "product": parts["product"],
            "version": parts["version"],
            "title": title,
            "deprecated": c.get("deprecated", False),
        })
    if not rows:
        return not_found(SOURCE, f"The NVD CPE dictionary has no product matching {kw!r}.", from_cache=resp.from_cache, data={"total": 0})
    out: dict[str, Any] = {"total": data.get("totalResults", len(rows)), "returned": len(rows), "results": rows}
    if out["total"] > len(rows):
        out["truncated"] = True
    return success(SOURCE, out, from_cache=resp.from_cache)


@tool
async def cpe_match(cve_id: str, limit: int = 50) -> dict[str, Any]:
    """Affected CPE match criteria for a CVE, with the version range fields (versionStartIncluding, versionEndExcluding, ...) exactly as NVD gives them."""
    cve = v.cve_id(cve_id)
    n = v.bounded_int(limit, "limit", 50, 1, 500)
    resp = await _get("cves/2.0", {"cveId": cve})
    items, _ = _items(resp)
    if resp.status == 404 or not items:
        return not_found(SOURCE, f"NVD has no record for {cve}.", from_cache=resp.from_cache)
    record = items[0]
    rows: list[dict[str, Any]] = []
    for ci, config in enumerate(record.get("configurations", [])):
        for ni, node in enumerate(config.get("nodes", [])):
            for match in node.get("cpeMatch", []):
                rows.append({"configuration": ci, "node": ni, "operator": node.get("operator"), "negate": node.get("negate", False), "match": match})
    if not rows:
        return not_found(
            SOURCE,
            f"{cve} exists in NVD (status {record.get('vulnStatus')}) but has no CPE configuration, so affected versions are not listed.",
            from_cache=resp.from_cache,
            data={"status": record.get("vulnStatus")},
        )
    data = {"cve_id": cve, "total": len(rows), "returned": min(len(rows), n), "match_criteria": rows[:n]}
    if len(rows) > n:
        data["truncated"] = True
    return success(SOURCE, data, from_cache=resp.from_cache)


@tool
async def cve_by_product(vendor: str, product: str, limit: int = 20) -> dict[str, Any]:
    """CVEs for a vendor and product (CPE spelling, e.g. apache / log4j), matched on NVD's CPE data rather than keywords. Use cpe_search to find the exact names."""
    ven = v.vendor_or_product(vendor, "vendor")
    prod = v.vendor_or_product(product, "product")
    n = v.bounded_int(limit, "limit", 20, 1, 100)
    pattern = f"cpe:2.3:*:{ven}:{prod}:*:*:*:*:*:*:*:*"
    resp = await _get("cves/2.0", {"virtualMatchString": pattern, "resultsPerPage": n}, max_ttl=SHORT_TTL)
    return _listing(resp, f"vendor {ven!r} product {prod!r}", " Check the spelling with cpe_search.")
