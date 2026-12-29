"""Shodan CVEDB and InternetDB (both free, no API key)."""

from typing import Any
from urllib.parse import quote

from .. import validation as v
from ..http import http
from ..models import not_found, success
from ..shaping import clip
from ..tooling import tool

SOURCE = "shodan"
CVEDB = "https://cvedb.shodan.io"
INTERNETDB = "https://internetdb.shodan.io"


@tool
async def shodan_cve(cve_id: str) -> dict[str, Any]:
    """CVE details from Shodan's CVEDB: CVSS, EPSS, KEV flag, affected CPEs and references."""
    cve = v.cve_id(cve_id)
    resp = await http.request(SOURCE, f"{CVEDB}/cve/{quote(cve, safe='')}")
    if resp.status == 404 or not resp.data:
        return not_found(SOURCE, f"Shodan CVEDB has no information for {cve}.", from_cache=resp.from_cache)
    return success(SOURCE, resp.data, from_cache=resp.from_cache)


@tool
async def shodan_product(product: str, limit: int = 20, is_kev: bool = False) -> dict[str, Any]:
    """CVEs affecting a product name, from Shodan's CVEDB. Set is_kev to keep only CISA KEV entries."""
    name = v.text(product, "product", 100)
    n = v.bounded_int(limit, "limit", 20, 1, 100)
    params: dict[str, Any] = {"product": name, "limit": n}
    if is_kev:
        params["is_kev"] = "true"
    resp = await http.request(SOURCE, f"{CVEDB}/cves", params=params, max_ttl=3600.0)
    rows = [
        {
            "cve_id": c.get("cve_id"),
            "summary": clip(c.get("summary"), 240),
            "cvss": c.get("cvss"),
            "epss": c.get("epss"),
            "kev": c.get("kev"),
            "published_time": c.get("published_time"),
        }
        for c in (resp.data or {}).get("cves", [])
    ]
    if not rows:
        return not_found(SOURCE, f"Shodan CVEDB lists no CVE for product {name!r}.", from_cache=resp.from_cache, data={"total": 0})
    return success(SOURCE, {"returned": len(rows), "results": rows}, from_cache=resp.from_cache)


@tool
async def shodan_ip_vulns(ip: str) -> dict[str, Any]:
    """Open ports, hostnames, CPEs and known CVEs Shodan has seen on a public IP address (InternetDB)."""
    address = v.ip_address(ip)
    resp = await http.request(SOURCE, f"{INTERNETDB}/{quote(address, safe=':')}", max_ttl=3600.0)
    if resp.status == 404 or not resp.data:
        return not_found(SOURCE, f"Shodan InternetDB has no data for {address}.", from_cache=resp.from_cache)
    return success(SOURCE, resp.data, from_cache=resp.from_cache)
