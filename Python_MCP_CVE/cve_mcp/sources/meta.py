"""Combined tools: one call that spans several sources. A failed source never fails the call."""

import asyncio
import time
from typing import Any

from .. import validation as v
from ..config import get_settings
from ..http import SourceError, http
from ..models import not_found, success
from ..shaping import clip
from ..tooling import safe, tool
from . import circl, commercial, epss, github, kev, nvd, osv, shodan, signals

SOURCE = "cve-enrich"
NVD_CONCURRENCY = 4


def _data(env: dict[str, Any]) -> Any:
    """The payload of a successful lookup that found something, else None."""
    return env.get("data") if env.get("ok") and env.get("found") else None


def risk_score(cvss: float | None, epss_value: float | None, in_kev: bool | None, exploit: bool) -> tuple[float | None, list[str]]:
    """CVSS x EPSS, doubled when in KEV and x1.5 when a Nuclei template or Metasploit module exists.

    Returns (score, missing inputs). Never rounded to a coarse value, so rankings keep their order.
    """
    missing = [name for name, val in (("cvss", cvss), ("epss", epss_value)) if val is None]
    if missing:
        return None, missing
    score = float(cvss) * float(epss_value) * (2.0 if in_kev else 1.0) * (1.5 if exploit else 1.0)  # type: ignore[arg-type]
    return round(score, 8), []


def _signals(src: dict[str, dict[str, Any]], cve: str) -> dict[str, Any]:
    out: dict[str, Any] = {"cvss": None, "cvss_version": None, "epss": None, "in_kev": None, "nuclei": None, "metasploit": None}
    if d := _data(src["nvd"]):
        out["cvss"], out["cvss_version"] = nvd.best_score(d["cvss"])
        out["nvd_status"] = d.get("status")
    if d := _data(src["epss"]):
        out["epss"] = d["scores"][0]["epss"]
    if d := _data(src["kev"]):
        out["in_kev"] = cve in d["in_kev"]
    if d := _data(src["nuclei"]):
        out["nuclei"] = d["has_template"]
    if d := _data(src["metasploit"]):
        out["metasploit"] = d["has_module"]
    return out


def _condense(name: str, env: dict[str, Any]) -> dict[str, Any]:
    d = _data(env)
    if d is None:
        return env
    env = dict(env)
    if name == "nvd":
        d = {**d, "references": [r["url"] for r in d.get("references", [])[:5]]}
    elif name == "ghsa":
        d = {k: x for k, x in d.items() if k not in ("description", "references")}
    elif name == "shodan":
        keep = ("cvss", "cvss_version", "epss", "ranking_epss", "kev", "propose_action", "ransomware_campaign", "published_time")
        d = {**{k: d.get(k) for k in keep}, "cpe_count": len(d.get("cpes") or [])}
    elif name == "osv":
        d = {k: d.get(k) for k in ("id", "aliases", "summary", "published", "fixed_versions")}
    env["data"] = d
    return env


async def _gather_sources(cve: str) -> dict[str, dict[str, Any]]:
    names = ["nvd", "epss", "kev", "ghsa", "osv", "shodan", "nuclei", "metasploit"]
    calls = [
        nvd.nvd_get.raw(cve), epss.epss_score.raw(cve), kev.kev_check.raw(cve), github.ghsa_get.raw(cve),
        osv.osv_get.raw(cve), shodan.shodan_cve.raw(cve), signals.nuclei_check.raw(cve), signals.msf_check.raw(cve),
    ]
    return dict(zip(names, await asyncio.gather(*[safe(c) for c in calls])))


async def _enrich(cve: str) -> dict[str, Any]:
    src = await _gather_sources(cve)
    sig = _signals(src, cve)
    exploit = bool(sig["nuclei"] or sig["metasploit"])
    score, missing = risk_score(sig["cvss"], sig["epss"], sig["in_kev"], exploit)
    failed = [n for n, e in src.items() if not e.get("ok")]
    data: dict[str, Any] = {"cve_id": cve, "signals": sig, "risk_score": score}
    if missing:
        data["risk_score_note"] = f"risk_score not computed: no {' / '.join(missing)} value"
    if failed:
        data["failed_sources"] = failed
    data["sources"] = {n: _condense(n, e) for n, e in src.items()}
    ok_envs = [e for e in src.values() if e.get("ok")]
    cached = bool(ok_envs) and all(e.get("from_cache") for e in ok_envs)
    if not any(src[n].get("found") for n in ("nvd", "ghsa", "osv", "shodan", "epss")):
        reason = f"No source has a record of {cve}." + (f" {len(failed)} source lookup(s) failed, so this may be incomplete." if failed else "")
        return not_found(SOURCE, reason, from_cache=cached, data=data)
    return success(SOURCE, data, from_cache=cached)


@tool
async def cve_enrich(cve_id: str) -> dict[str, Any]:
    """One call that combines NVD, EPSS, CISA KEV, GitHub advisories, OSV, Shodan, Nuclei and Metasploit for a CVE, each source reported separately (a failed source is listed, not fatal), plus a risk score."""
    return await _enrich(v.cve_id(cve_id))


# ---- prioritisation --------------------------------------------------------------------------------------------

async def _rank(ids: list[str]) -> tuple[list[dict[str, Any]], dict[str, bool]]:
    joined = ",".join(ids)
    epss_env, kev_env = await asyncio.gather(safe(epss.epss_score.raw(joined)), safe(kev.kev_check.raw(joined)))
    epss_map = {r["cve"].upper(): r["epss"] for r in (_data(epss_env) or {}).get("scores", [])}
    kev_set = set((_data(kev_env) or {}).get("in_kev", []))
    sem = asyncio.Semaphore(NVD_CONCURRENCY)

    async def one(cve: str) -> dict[str, Any]:
        async with sem:
            nvd_env, nuc_env, msf_env = await asyncio.gather(
                safe(nvd.nvd_get.raw(cve)), safe(signals.nuclei_check.raw(cve)), safe(signals.msf_check.raw(cve))
            )
        record = _data(nvd_env) or {}
        cvss, version = nvd.best_score(record["cvss"]) if record else (None, None)
        in_kev = (cve in kev_set) if kev_env.get("ok") else None
        nuclei = (_data(nuc_env) or {}).get("has_template")
        msf = (_data(msf_env) or {}).get("has_module")
        epss_value = epss_map.get(cve)
        score, missing = risk_score(cvss, epss_value, in_kev, bool(nuclei or msf))
        unavailable = [n for n, e in (("nvd", nvd_env), ("epss", epss_env), ("kev", kev_env), ("nuclei", nuc_env), ("metasploit", msf_env)) if not e.get("ok")]
        return {
            "cve_id": cve,
            "risk_score": score,
            "cvss_score": cvss,
            "cvss_version": version,
            "epss": epss_value,
            "in_kev": in_kev,
            "exploit_available": {"nuclei": nuclei, "metasploit": msf},
            "nvd_status": record.get("status"),
            "description": clip(record.get("description"), 160),
            "missing": missing,
            "unavailable_sources": unavailable,
        }

    rows = await asyncio.gather(*[one(c) for c in ids])
    rows = sorted(rows, key=lambda r: (r["risk_score"] is not None, r["risk_score"] or 0.0, r["cvss_score"] or 0.0), reverse=True)
    return rows, {"epss_ok": bool(epss_env.get("ok")), "kev_ok": bool(kev_env.get("ok"))}


@tool
async def cve_prioritize(cves: list[str]) -> dict[str, Any]:
    """Rank up to 50 CVEs by exploitation risk (CVSS x EPSS, doubled for KEV, x1.5 when a Nuclei template or Metasploit module exists). CVEs missing an input are ranked last with the reason. Without an NVD API key each CVE costs about 6 seconds."""
    ids = v.cve_list(cves, "cves", 50)
    rows, status = await _rank(ids)
    data: dict[str, Any] = {"count": len(rows), "ranked": rows}
    if not (status["epss_ok"] and status["kev_ok"]):
        data["warning"] = "EPSS or KEV could not be fetched; scores are incomplete (see unavailable_sources on each row)."
    return success("cve-prioritize", data)


def _flag(value: bool | None) -> str:
    return "?" if value is None else ("yes" if value else "no")


@tool
async def cve_report(cves: list[str], title: str | None = None) -> dict[str, Any]:
    """A Markdown risk report for up to 50 CVEs: a ranked table plus notes on anything that could not be checked."""
    ids = v.cve_list(cves, "cves", 50)
    heading = v.text(title, "title", 120) if title else "CVE risk report"
    rows, _ = await _rank(ids)
    lines = [f"# {heading}", "", f"{len(rows)} CVE(s), ranked by risk score (CVSS x EPSS, x2 if KEV, x1.5 if exploit code exists).", "",
             "| # | CVE | Risk | CVSS | EPSS | KEV | Exploit |", "|---|---|---|---|---|---|---|"]
    for i, r in enumerate(rows, 1):
        exploit = any(x for x in r["exploit_available"].values())
        risk = "n/a" if r["risk_score"] is None else f"{r['risk_score']:.4f}"
        cvss = "n/a" if r["cvss_score"] is None else f"{r['cvss_score']}"
        epss_text = "n/a" if r["epss"] is None else f"{r['epss']:.4f}"
        lines.append(f"| {i} | {r['cve_id']} | {risk} | {cvss} | {epss_text} | {_flag(r['in_kev'])} | {'yes' if exploit else 'no'} |")
    notes = [f"- {r['cve_id']}: no risk score ({', '.join(r['missing'])} unavailable)" for r in rows if r["missing"]]
    notes += [f"- {r['cve_id']}: lookup failed for {', '.join(r['unavailable_sources'])}" for r in rows if r["unavailable_sources"]]
    if notes:
        lines += ["", "## Gaps", *notes]
    return success("cve-report", {"count": len(rows), "markdown": "\n".join(lines)})


@tool
async def cve_compare(cve_id_a: str, cve_id_b: str) -> dict[str, Any]:
    """Compare two CVEs side by side: CVSS, EPSS, KEV, exploit availability, CWE and dates, and which one carries more risk."""
    a, b = v.cve_id(cve_id_a, "cve_id_a"), v.cve_id(cve_id_b, "cve_id_b")
    src_a, src_b = await asyncio.gather(_gather_sources(a), _gather_sources(b))

    def view(cve: str, src: dict[str, dict[str, Any]]) -> dict[str, Any]:
        sig = _signals(src, cve)
        record = _data(src["nvd"]) or {}
        score, missing = risk_score(sig["cvss"], sig["epss"], sig["in_kev"], bool(sig["nuclei"] or sig["metasploit"]))
        return {
            "cve_id": cve, "published": record.get("published"), "weaknesses": record.get("weaknesses"),
            "description": clip(record.get("description"), 240), **sig, "risk_score": score, "missing": missing,
            "failed_sources": [n for n, e in src.items() if not e.get("ok")],
        }

    va, vb = view(a, src_a), view(b, src_b)
    diffs = [k for k in ("cvss", "epss", "in_kev", "nuclei", "metasploit", "published") if va.get(k) != vb.get(k)]
    higher = None
    why = "risk_score could not be computed for both CVEs"
    if va["risk_score"] is not None and vb["risk_score"] is not None:
        if va["risk_score"] == vb["risk_score"]:
            higher, why = "equal", "risk scores are equal"
        else:
            higher = a if va["risk_score"] > vb["risk_score"] else b
            why = "higher CVSS x EPSS risk score (with KEV and exploit multipliers)"
    return success("cve-compare", {"a": va, "b": vb, "differing_fields": diffs, "higher_risk": higher, "higher_risk_basis": why})


@tool
async def cve_trending(limit: int = 15, min_epss: float = 0.3) -> dict[str, Any]:
    """CVEs with the highest EPSS scores right now (at least `min_epss`), with CVSS and KEV status. Without an NVD API key each CVE costs about 6 seconds, so keep `limit` small."""
    n = v.bounded_int(limit, "limit", 15, 1, 50)
    floor = v.probability(min_epss, "min_epss")
    top = await epss.epss_top.raw(n, floor)
    if not top.get("found"):
        return top
    rows = top["data"]["results"]
    kev_env = await safe(kev.kev_check.raw(",".join(r["cve"] for r in rows)))
    kev_set = set((_data(kev_env) or {}).get("in_kev", []))
    sem = asyncio.Semaphore(NVD_CONCURRENCY)

    async def detail(r: dict[str, Any]) -> dict[str, Any]:
        async with sem:
            env = await safe(nvd.nvd_get.raw(r["cve"]))
        record = _data(env) or {}
        cvss, version = nvd.best_score(record["cvss"]) if record else (None, None)
        return {
            "cve_id": r["cve"], "epss": r["epss"], "percentile": r["percentile"],
            "in_kev": (r["cve"] in kev_set) if kev_env.get("ok") else None,
            "cvss_score": cvss, "cvss_version": version, "published": record.get("published"),
            "description": clip(record.get("description"), 160), "nvd_lookup": "ok" if env.get("ok") else "failed",
        }

    results = await asyncio.gather(*[detail(r) for r in rows])
    return success("cve-trending", {"min_epss": floor, "returned": len(results), "results": list(results)}, from_cache=bool(top.get("from_cache")))


# ---- source health ---------------------------------------------------------------------------------------------

_PINGS: list[tuple[str, str, str]] = [
    ("nvd", "GET", f"{nvd.API}/cves/2.0?resultsPerPage=1"),
    ("epss", "GET", f"{epss.URL}?cve=CVE-2021-44228"),
    ("cisa-kev", "HEAD", kev.URL),
    ("osv", "HEAD", f"{osv.API}/vulns/GHSA-jfh8-c2jp-5v3q"),
    ("github", "GET", f"{github.API}/rate_limit"),
    ("shodan-cvedb", "HEAD", f"{shodan.CVEDB}/cve/CVE-2021-44228"),
    ("shodan-internetdb", "HEAD", f"{shodan.INTERNETDB}/8.8.8.8"),
    ("circl", "HEAD", f"{circl.API}/CVE-2021-44228"),
    ("nuclei-templates", "HEAD", signals.NUCLEI_RAW.format(year="2021", cve="CVE-2021-44228")),
    ("metasploit", "HEAD", signals.MSF_URL),
    ("mitre-cwe-api", "GET", "https://cwe-api.mitre.org/api/v1/cwe/version"),
]


async def _ping(name: str, method: str, url: str) -> dict[str, Any]:
    started = time.perf_counter()
    limiter = {"shodan-cvedb": "shodan", "shodan-internetdb": "shodan"}.get(name, name)  # share the real source's rate limit
    try:
        resp = await http.request(limiter, url, method=method, retries=0, timeout=8.0,
                                  use_cache=False, parse="none", allow_status=range(100, 500))
        ok, status, err = resp.status < 500, resp.status, None
    except SourceError as exc:
        ok, status, err = False, exc.http_status, exc.message
    row: dict[str, Any] = {"source": name, "reachable": ok, "http_status": status, "latency_ms": round((time.perf_counter() - started) * 1000)}
    if err:
        row["error"] = err
    return row


@tool
async def cve_list_sources() -> dict[str, Any]:
    """Which data sources are reachable right now, and which API keys are configured (names only, never the values)."""
    s = get_settings()
    rows = await asyncio.gather(*[_ping(*p) for p in _PINGS])
    keys = {
        "NVD_API_KEY": bool(s.nvd_api_key), "GITHUB_TOKEN": bool(s.github_token), "VULNCHECK_API_KEY": bool(s.vulncheck_api_key),
        "VULNERS_API_KEY": bool(s.vulners_api_key), "ATTACKERKB_API_KEY": bool(s.attackerkb_api_key),
    }
    data = {
        "reachable": sum(1 for r in rows if r["reachable"]), "checked": len(rows), "sources": list(rows), "keys_configured": keys,
        "keyed_sources": "vulncheck, vulners and attackerkb are not pinged (they need a key and would spend its quota)",
    }
    return success("cve-sources", data)
