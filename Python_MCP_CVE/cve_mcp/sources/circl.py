"""CIRCL vulnerability-lookup (cve.circl.lu): a CVE JSON 5 record mirror."""

from typing import Any
from urllib.parse import quote

from .. import validation as v
from ..http import http
from ..models import not_found, success
from ..tooling import tool

SOURCE = "circl"
API = "https://cve.circl.lu/api/cve"


def _en(items: list[dict[str, Any]] | None) -> str | None:
    for item in items or []:
        if str(item.get("lang", "")).lower().startswith("en"):
            return item.get("value")
    return None


def _condense(raw: dict[str, Any]) -> dict[str, Any]:
    meta = raw.get("cveMetadata") or {}
    containers = raw.get("containers") or {}
    cna = containers.get("cna") or {}
    out: dict[str, Any] = {
        "cve_id": meta.get("cveId"),
        "state": meta.get("state"),
        "assigner": meta.get("assignerShortName"),
        "published": meta.get("datePublished"),
        "updated": meta.get("dateUpdated"),
        "title": cna.get("title"),
        "description": _en(cna.get("descriptions")),
        "affected": [
            {"vendor": a.get("vendor"), "product": a.get("product"), "versions": (a.get("versions") or [])[:10]}
            for a in (cna.get("affected") or [])[:10]
        ],
        "references": [r.get("url") for r in (cna.get("references") or []) if r.get("url")],
        "metrics": cna.get("metrics"),
    }
    adp = [
        {"provider": (c.get("providerMetadata") or {}).get("shortName"), "metrics": c.get("metrics")}
        for c in (containers.get("adp") or [])
        if c.get("metrics")
    ]
    if adp:
        out["adp_metrics"] = adp
    return out


@tool
async def circl_cve(cve_id: str) -> dict[str, Any]:
    """CVE record from CIRCL's vulnerability-lookup mirror: title, description, affected products, references and scores from the CNA and ADPs."""
    cve = v.cve_id(cve_id)
    resp = await http.request(SOURCE, f"{API}/{quote(cve, safe='')}")
    raw = resp.data
    if resp.status == 404 or not isinstance(raw, dict) or not raw:
        return not_found(SOURCE, f"CIRCL has no record for {cve}.", from_cache=resp.from_cache)
    data = _condense(raw) if "cveMetadata" in raw else raw
    return success(SOURCE, data, from_cache=resp.from_cache)
