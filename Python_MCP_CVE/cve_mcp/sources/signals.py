"""Exploit-availability signals: Nuclei templates and Metasploit modules."""

import re
from typing import Any

from .. import validation as v
from ..cache import cached_compute
from ..config import get_settings
from ..http import http
from ..models import success
from ..tooling import tool

NUCLEI_SOURCE = "nuclei-templates"
NUCLEI_RAW = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/{year}/{cve}.yaml"
NUCLEI_WEB = "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/{year}/{cve}.yaml"

MSF_SOURCE = "metasploit"
MSF_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
MSF_INDEX_TTL = 6 * 3600.0


def _first(pattern: str, text: str) -> str | None:
    m = re.search(pattern, text, re.MULTILINE)
    return m.group(1).strip() if m else None


@tool
async def nuclei_check(cve_id: str) -> dict[str, Any]:
    """Does ProjectDiscovery publish a Nuclei detection template for this CVE? (has_template false is a normal answer.)"""
    cve = v.cve_id(cve_id)
    year = cve.split("-")[1]
    resp = await http.request(NUCLEI_SOURCE, NUCLEI_RAW.format(year=year, cve=cve), parse="text")
    if resp.status == 404 or not resp.data:
        return success(
            NUCLEI_SOURCE,
            {"cve_id": cve, "has_template": False, "checked": f"http/cves/{year}/{cve}.yaml"},
            from_cache=resp.from_cache,
            note="Only the http/cves directory of the main branch is checked; templates elsewhere are not seen.",
        )
    text = resp.data
    tags = _first(r"^\s+tags:\s*(.+)$", text)
    data = {
        "cve_id": cve,
        "has_template": True,
        "template_url": NUCLEI_WEB.format(year=year, cve=cve),
        "name": _first(r"^\s+name:\s*(.+)$", text),
        "severity": _first(r"^\s+severity:\s*(\w+)", text),
        "tags": [t.strip() for t in tags.split(",")] if tags else [],
    }
    return success(NUCLEI_SOURCE, data, from_cache=resp.from_cache)


async def _msf_index() -> tuple[dict[str, list[dict[str, Any]]], bool]:
    async def build() -> dict[str, list[dict[str, Any]]]:
        resp = await http.request(MSF_SOURCE, MSF_URL, use_cache=False, timeout=180.0)  # ~11 MB: cache only the index
        index: dict[str, list[dict[str, Any]]] = {}
        for module in (resp.data or {}).values():
            for ref in module.get("references", []):
                if isinstance(ref, str) and ref.upper().startswith("CVE-"):
                    index.setdefault(ref.upper(), []).append({
                        "fullname": module.get("fullname"),
                        "name": module.get("name"),
                        "type": module.get("type"),
                        "rank": module.get("rank"),
                        "disclosure_date": module.get("disclosure_date"),
                    })
        return index

    return await cached_compute("metasploit:cve-index", min(get_settings().cache_ttl_seconds, MSF_INDEX_TTL), build)


@tool
async def msf_check(cve_id: str) -> dict[str, Any]:
    """Does the Metasploit Framework ship a module that references this CVE? (has_module false is a normal answer.)"""
    cve = v.cve_id(cve_id)
    index, cached = await _msf_index()
    modules = index.get(cve, [])
    data: dict[str, Any] = {"cve_id": cve, "has_module": bool(modules), "modules": modules}
    return success(MSF_SOURCE, data, from_cache=cached, note=None if modules else "No module in the Metasploit metadata references this CVE.")
