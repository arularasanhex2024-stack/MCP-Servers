"""CISA Known Exploited Vulnerabilities (KEV) catalog."""

from datetime import datetime, timedelta, timezone
from typing import Any

from .. import validation as v
from ..http import SourceError, http
from ..models import not_found, success
from ..tooling import tool

SOURCE = "cisa-kev"
URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CATALOG_TTL = 3600.0  # the catalog changes several times a week


async def load_catalog() -> tuple[dict[str, Any], bool]:
    """(catalog, from_cache)."""
    resp = await http.request(SOURCE, URL, max_ttl=CATALOG_TTL)
    data = resp.data
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise SourceError(SOURCE, "parse_error", "CISA KEV catalog has an unexpected shape")
    return data, resp.from_cache


def entry(e: dict[str, Any]) -> dict[str, Any]:
    return {
        "cve_id": e.get("cveID"),
        "vendor_project": e.get("vendorProject"),
        "product": e.get("product"),
        "name": e.get("vulnerabilityName"),
        "date_added": e.get("dateAdded"),
        "due_date": e.get("dueDate"),
        "required_action": e.get("requiredAction"),
        "known_ransomware_use": e.get("knownRansomwareCampaignUse"),
        "short_description": e.get("shortDescription"),
        "notes": e.get("notes"),
        "cwes": e.get("cwes"),
    }


def catalog_info(cat: dict[str, Any]) -> dict[str, Any]:
    return {
        "title": cat.get("title"),
        "catalog_version": cat.get("catalogVersion"),
        "date_released": cat.get("dateReleased"),
        "total": cat.get("count", len(cat["vulnerabilities"])),
    }


@tool
async def kev_check(cve_id: str) -> dict[str, Any]:
    """Is the CVE in CISA's Known Exploited Vulnerabilities catalog? Gives date added and due date. Accepts one ID or a comma-separated list (max 50). A CVE that is not in the catalog is a normal answer (in_kev false), not an error."""
    ids = v.cve_list(cve_id)
    cat, cached = await load_catalog()
    by_id = {str(e.get("cveID", "")).upper(): e for e in cat["vulnerabilities"]}
    hits = {i: entry(by_id[i]) for i in ids if i in by_id}
    data = {
        "catalog": catalog_info(cat),
        "checked": ids,
        "in_kev": [i for i in ids if i in hits],
        "not_in_kev": [i for i in ids if i not in hits],
        "entries": hits,
    }
    return success(SOURCE, data, from_cache=cached)


@tool
async def kev_search(
    query: str | None = None, vendor: str | None = None, product: str | None = None, limit: int = 50
) -> dict[str, Any]:
    """Search the KEV catalog by text (name, description, CVE ID), vendor and/or product. At least one filter is required."""
    q = v.text(query, "query") if query else None
    ven = v.text(vendor, "vendor") if vendor else None
    prod = v.text(product, "product") if product else None
    if not (q or ven or prod):
        raise v.ValidationError("Give at least one of query, vendor or product")
    n = v.bounded_int(limit, "limit", 50, 1, 200)
    cat, cached = await load_catalog()

    def keep(e: dict[str, Any]) -> bool:
        if ven and ven.lower() not in str(e.get("vendorProject", "")).lower():
            return False
        if prod and prod.lower() not in str(e.get("product", "")).lower():
            return False
        if q:
            hay = " ".join(str(e.get(k, "")) for k in ("cveID", "vulnerabilityName", "shortDescription", "product", "vendorProject")).lower()
            return q.lower() in hay
        return True

    hits = [e for e in cat["vulnerabilities"] if keep(e)]
    if not hits:
        return not_found(SOURCE, "No KEV catalog entry matches those filters.", from_cache=cached, data={"total": 0, "catalog": catalog_info(cat)})
    hits.sort(key=lambda e: e.get("dateAdded", ""), reverse=True)
    data: dict[str, Any] = {"total": len(hits), "returned": min(len(hits), n), "results": [entry(e) for e in hits[:n]]}
    if len(hits) > n:
        data["truncated"] = True
    return success(SOURCE, data, from_cache=cached)


@tool
async def kev_recent(days: int = 30, limit: int = 20) -> dict[str, Any]:
    """KEV entries added in the last `days` days (1-3650), newest first."""
    d = v.bounded_int(days, "days", 30, 1, 3650)
    n = v.bounded_int(limit, "limit", 20, 1, 200)
    cat, cached = await load_catalog()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=d)).strftime("%Y-%m-%d")
    hits = [e for e in cat["vulnerabilities"] if str(e.get("dateAdded", "")) >= cutoff]
    if not hits:
        return not_found(SOURCE, f"No KEV entry was added since {cutoff}.", from_cache=cached, data={"total": 0, "catalog": catalog_info(cat)})
    hits.sort(key=lambda e: e.get("dateAdded", ""), reverse=True)
    data: dict[str, Any] = {"since": cutoff, "total": len(hits), "returned": min(len(hits), n), "results": [entry(e) for e in hits[:n]]}
    if len(hits) > n:
        data["truncated"] = True
    return success(SOURCE, data, from_cache=cached)
