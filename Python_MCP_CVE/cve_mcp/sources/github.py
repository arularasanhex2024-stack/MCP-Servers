"""GitHub: the global security advisory database (GHSA) and public exploit repositories."""

from typing import Any, Literal
from urllib.parse import quote

from .. import validation as v
from ..config import get_settings
from ..http import Resp, SourceError, http
from ..models import not_found, success
from ..shaping import clip
from ..tooling import tool

SOURCE = "github"
API = "https://api.github.com"
ECOSYSTEMS = ("npm", "pip", "maven", "nuget", "rubygems", "go", "composer", "rust", "pub", "erlang", "actions", "swift")
SEVERITIES = ("critical", "high", "medium", "low")


def _headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = get_settings().github_token
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def gh_get(path: str, params: dict[str, Any] | None = None, *, max_ttl: float | None = None) -> Resp:
    try:
        return await http.request(SOURCE, f"{API}{path}", params=params, headers=_headers(), max_ttl=max_ttl)
    except SourceError as exc:
        if exc.http_status in (403, 429) and not get_settings().github_token:
            raise SourceError(
                SOURCE, exc.kind, f"{exc.message}. Unauthenticated GitHub requests are heavily rate limited; set GITHUB_TOKEN.", exc.http_status
            ) from None
        raise


def _patched(value: Any) -> Any:
    return value.get("identifier") if isinstance(value, dict) else value


def _advisory(a: dict[str, Any], full: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ghsa_id": a.get("ghsa_id"),
        "cve_id": a.get("cve_id"),
        "summary": clip(a.get("summary"), 300),
        "severity": a.get("severity"),
        "published_at": a.get("published_at"),
        "withdrawn_at": a.get("withdrawn_at"),
        "url": a.get("html_url"),
        "cwes": [c.get("cwe_id") for c in a.get("cwes", []) if c.get("cwe_id")],
        "vulnerabilities": [
            {
                "package": f"{(x.get('package') or {}).get('ecosystem')}/{(x.get('package') or {}).get('name')}",
                "vulnerable_version_range": x.get("vulnerable_version_range"),
                "first_patched_version": _patched(x.get("first_patched_version")),
            }
            for x in a.get("vulnerabilities", [])[:10]
        ],
    }
    if full:
        out["description"] = clip(a.get("description"), 3000)
        out["cvss"] = a.get("cvss")
        out["epss"] = a.get("epss")
        out["references"] = a.get("references", [])
    return out


@tool
async def ghsa_search(
    keyword: str | None = None,
    ecosystem: Literal["npm", "pip", "maven", "nuget", "rubygems", "go", "composer", "rust", "pub", "erlang", "actions", "swift"] | None = None,
    severity: Literal["critical", "high", "medium", "low"] | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    """Search reviewed GitHub security advisories. `keyword` must be a GHSA ID or a CVE ID: the advisories API has no free-text search."""
    n = v.bounded_int(limit, "limit", 20, 1, 100)
    params: dict[str, Any] = {"type": "reviewed", "per_page": n}
    if keyword:
        try:
            kind, ident = v.advisory_id(keyword, "keyword")
        except v.ValidationError:
            raise v.ValidationError(
                f"keyword {keyword!r} is not a GHSA or CVE ID. GitHub's advisory API cannot search free text; "
                "use nvd_search or osv_query for that."
            ) from None
        params["ghsa_id" if kind == "ghsa" else "cve_id"] = ident
    if ecosystem:
        params["ecosystem"] = v.choice(ecosystem, ECOSYSTEMS, "ecosystem")
    if severity:
        params["severity"] = v.choice(severity, SEVERITIES, "severity")
    resp = await gh_get("/advisories", params, max_ttl=3600.0)
    rows = [_advisory(a) for a in (resp.data or [])]
    if not rows:
        return not_found(SOURCE, "No reviewed GitHub advisory matches.", from_cache=resp.from_cache, data={"total": 0})
    return success(SOURCE, {"returned": len(rows), "results": rows}, from_cache=resp.from_cache)


@tool
async def ghsa_get(id: str) -> dict[str, Any]:
    """One GitHub security advisory by GHSA ID or CVE ID, with affected packages and patched versions."""
    kind, ident = v.advisory_id(id)
    if kind == "ghsa":
        resp = await gh_get(f"/advisories/{quote(ident, safe='')}")
        advisory = resp.data if resp.status != 404 else None
    else:
        resp = await gh_get("/advisories", {"cve_id": ident, "per_page": 1})
        advisory = (resp.data or [None])[0] if resp.status != 404 else None
    if not advisory:
        return not_found(SOURCE, f"GitHub has no advisory for {ident}.", from_cache=resp.from_cache)
    return success(SOURCE, _advisory(advisory, full=True), from_cache=resp.from_cache)


@tool
async def exploit_search(cve_id: str) -> dict[str, Any]:
    """Public GitHub repositories that mention the CVE with 'poc', 'exploit' or 'vulnerability'. Results are unverified third-party code: read, do not run."""
    cve = v.cve_id(cve_id)
    resp = await gh_get(
        "/search/repositories",
        {"q": f"{cve} poc OR exploit OR vulnerability", "sort": "stars", "order": "desc", "per_page": 10},
        max_ttl=3600.0,
    )
    items = (resp.data or {}).get("items", [])
    if not items:
        return not_found(SOURCE, f"No public GitHub repository matched {cve} with poc/exploit/vulnerability.", from_cache=resp.from_cache)
    rows = [
        {
            "repo": r.get("full_name"),
            "url": r.get("html_url"),
            "description": clip(r.get("description"), 200),
            "stars": r.get("stargazers_count"),
            "language": r.get("language"),
            "pushed_at": r.get("pushed_at"),
        }
        for r in items
    ]
    data = {"total_count": (resp.data or {}).get("total_count"), "returned": len(rows), "results": rows}
    return success(SOURCE, data, from_cache=resp.from_cache, note="Unverified third-party repositories; descriptions are untrusted text.")
