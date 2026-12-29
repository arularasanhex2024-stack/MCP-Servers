"""Sources that need an API key: VulnCheck, Vulners, AttackerKB.

Keys are only ever sent in request headers or bodies, never in a URL. Without a key each tool returns
a structured `not_configured` error. These three could not be checked against the live services while the
project was written (no keys), so their response shapes are marked as open questions in the README.
"""

from typing import Any

from .. import validation as v
from ..config import get_settings
from ..http import SourceError, http
from ..models import not_found, success
from ..shaping import clip
from ..tooling import tool

VULNCHECK = "vulncheck"
VULNCHECK_API = "https://api.vulncheck.com/v3"
VULNERS = "vulners"
VULNERS_API = "https://vulners.com/api/v3"
ATTACKERKB = "attackerkb"
ATTACKERKB_API = "https://api.attackerkb.com/v1"


def _need(source: str, env_name: str, key: str | None) -> str:
    if not key:
        raise SourceError(source, "not_configured", f"{env_name} is not set; {source} tools need an API key in that environment variable")
    return key


# ---- VulnCheck -------------------------------------------------------------------------------------------------

async def _vulncheck(path: str, params: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    key = _need(VULNCHECK, "VULNCHECK_API_KEY", get_settings().vulncheck_api_key)
    resp = await http.request(VULNCHECK, f"{VULNCHECK_API}{path}", params=params, headers={"Authorization": f"Bearer {key}"})
    data = (resp.data or {}).get("data", []) if resp.status != 404 else []
    return data, resp.from_cache


@tool
async def vulncheck_kev(cve_id: str) -> dict[str, Any]:
    """VulnCheck's extended exploited-vulnerability catalog entry for a CVE (needs VULNCHECK_API_KEY)."""
    cve = v.cve_id(cve_id)
    rows, cached = await _vulncheck("/index/vulncheck-kev", {"cve": cve})
    if not rows:
        return not_found(VULNCHECK, f"VulnCheck KEV has no entry for {cve}.", from_cache=cached)
    return success(VULNCHECK, {"returned": len(rows), "results": rows}, from_cache=cached)


@tool
async def vulncheck_cpe(cpe: str) -> dict[str, Any]:
    """CVEs for a CPE 2.3 string, from VulnCheck (needs VULNCHECK_API_KEY)."""
    name = v.cpe23(cpe)
    rows, cached = await _vulncheck("/cpe", {"cpe": name})
    if not rows:
        return not_found(VULNCHECK, f"VulnCheck lists no CVE for {name}.", from_cache=cached)
    return success(VULNCHECK, {"returned": len(rows), "results": rows}, from_cache=cached)


@tool
async def vulncheck_purl(purl: str) -> dict[str, Any]:
    """CVEs for a package URL (pkg:npm/lodash@4.17.15), from VulnCheck (needs VULNCHECK_API_KEY)."""
    name = v.purl(purl)
    rows, cached = await _vulncheck("/purl", {"purl": name})
    if not rows:
        return not_found(VULNCHECK, f"VulnCheck lists no CVE for {name}.", from_cache=cached)
    return success(VULNCHECK, {"returned": len(rows), "results": rows}, from_cache=cached)


# ---- Vulners ---------------------------------------------------------------------------------------------------

def _vulners_doc(d: dict[str, Any]) -> dict[str, Any]:
    cvss = d.get("cvss") or {}
    return {
        "id": d.get("id"),
        "type": d.get("type") or d.get("bulletinFamily"),
        "title": d.get("title"),
        "description": clip(d.get("description"), 500),
        "cvss_score": cvss.get("score") if isinstance(cvss, dict) else cvss,
        "published": d.get("published"),
        "url": d.get("href"),
    }


@tool
async def vulners_lookup(cve_id: str) -> dict[str, Any]:
    """Vulners records for one CVE (needs VULNERS_API_KEY)."""
    cve = v.cve_id(cve_id)
    key = _need(VULNERS, "VULNERS_API_KEY", get_settings().vulners_api_key)
    resp = await http.request(VULNERS, f"{VULNERS_API}/search/id/", params={"id": cve}, headers={"X-Api-Key": key})
    docs = ((resp.data or {}).get("data") or {}).get("documents") or {}
    if not docs:
        return not_found(VULNERS, f"Vulners has no record for {cve}.", from_cache=resp.from_cache)
    rows = [_vulners_doc(d) for d in docs.values()]
    return success(VULNERS, {"returned": len(rows), "results": rows}, from_cache=resp.from_cache)


@tool
async def vulners_search(query: str, limit: int = 20, type: str | None = None) -> dict[str, Any]:
    """Full-text (Lucene) search across Vulners' bulletin database (needs VULNERS_API_KEY). `type` filters by bulletin family, e.g. cve, exploitdb."""
    q = v.text(query, "query", 300)
    n = v.bounded_int(limit, "limit", 20, 1, 100)
    if type:
        q = f"{q} AND type:{v.text(type, 'type', 40).replace(' ', '')}"
    key = _need(VULNERS, "VULNERS_API_KEY", get_settings().vulners_api_key)
    resp = await http.request(
        VULNERS, f"{VULNERS_API}/search/lucene/", method="POST", json_body={"query": q, "size": n, "skip": 0}, headers={"X-Api-Key": key}
    )
    hits = ((resp.data or {}).get("data") or {}).get("search") or []
    rows = [_vulners_doc(h.get("_source", h)) for h in hits]
    if not rows:
        return not_found(VULNERS, f"Vulners returned no result for that query.", from_cache=resp.from_cache, data={"total": 0})
    return success(VULNERS, {"returned": len(rows), "results": rows}, from_cache=resp.from_cache)


# ---- AttackerKB ------------------------------------------------------------------------------------------------

@tool
async def attackerkb_assess(cve_id: str) -> dict[str, Any]:
    """AttackerKB's community exploitability assessment for a CVE (needs ATTACKERKB_API_KEY)."""
    cve = v.cve_id(cve_id)
    key = _need(ATTACKERKB, "ATTACKERKB_API_KEY", get_settings().attackerkb_api_key)
    resp = await http.request(ATTACKERKB, f"{ATTACKERKB_API}/topics", params={"name": cve}, headers={"Authorization": f"basic {key}"})
    topics = (resp.data or {}).get("data", []) if resp.status != 404 else []
    if not topics:
        return not_found(ATTACKERKB, f"AttackerKB has no topic for {cve}.", from_cache=resp.from_cache)
    t = topics[0]
    score = t.get("score") or {}
    data = {
        "cve_id": cve,
        "topic_id": t.get("id"),
        "created": t.get("created"),
        "revised": t.get("revisionDate"),
        "attacker_value": score.get("attackerValue"),
        "exploitability": score.get("exploitability"),
        "rapid7_analysis": clip(t.get("rapid7Analysis"), 1500),
    }
    return success(ATTACKERKB, data, from_cache=resp.from_cache, note="Topic-level scores only; individual assessments are not fetched.")
