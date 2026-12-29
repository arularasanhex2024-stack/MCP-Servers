"""EPSS exploit-prediction scores from FIRST.org."""

from typing import Any

from .. import validation as v
from ..http import http
from ..models import not_found, success
from ..tooling import tool

SOURCE = "epss"
URL = "https://api.first.org/data/v1/epss"


def interpret(score: float) -> str:
    if score >= 0.5:
        return "HIGH exploitation probability"
    if score >= 0.1:
        return "MODERATE exploitation probability"
    return "LOW exploitation probability"


def _row(r: dict[str, Any]) -> dict[str, Any]:
    score = float(r["epss"])
    return {
        "cve": r["cve"],
        "epss": score,
        "percentile": float(r["percentile"]),
        "date": r.get("date"),
        "interpretation": interpret(score),
    }


@tool
async def epss_score(cve_id: str) -> dict[str, Any]:
    """EPSS probability (0-1) and percentile for a CVE, from FIRST.org. Accepts one ID or a comma-separated list (max 50)."""
    ids = v.cve_list(cve_id)
    resp = await http.request(SOURCE, URL, params={"cve": ",".join(ids)})
    rows = [_row(r) for r in (resp.data or {}).get("data", []) if "epss" in r]
    have = {r["cve"].upper() for r in rows}
    missing = [i for i in ids if i not in have]
    if not rows:
        return not_found(
            SOURCE,
            f"FIRST.org has no EPSS score for {', '.join(ids)}. New or reserved CVEs are scored after publication.",
            from_cache=resp.from_cache,
        )
    data: dict[str, Any] = {"scores": rows}
    if missing:
        data["missing"] = missing
    return success(SOURCE, data, from_cache=resp.from_cache)


PAGE_SIZE = 1000
THRESHOLDS = (0.9, 0.5, 0.1)  # tried in turn until enough CVEs come back


@tool
async def epss_top(limit: int = 20, min_score: float = 0.0) -> dict[str, Any]:
    """The CVEs with the highest EPSS scores right now, highest first. `min_score` (0-1) filters out lower scores."""
    n = v.bounded_int(limit, "limit", 20, 1, 100)
    floor = v.probability(min_score, "min_score")
    # FIRST's API ignores `order`/`sort` (checked against the live service), so it cannot return "the top N".
    # Instead ask for everything above a high threshold, then sort here, lowering the threshold only if needed.
    cached = True
    rows: list[dict[str, Any]] = []
    total = 0
    for threshold in dict.fromkeys(max(t, floor) for t in THRESHOLDS):
        resp = await http.request(SOURCE, URL, params={"epss-gt": threshold, "limit": PAGE_SIZE}, max_ttl=3600.0)
        cached = cached and resp.from_cache
        data = resp.data or {}
        rows = [_row(r) for r in data.get("data", []) if "epss" in r]
        total = int(data.get("total", len(rows)))
        if len(rows) >= n:
            break
    if not rows:
        return not_found(SOURCE, f"FIRST.org returned no CVEs with EPSS above {floor}.", from_cache=cached)
    rows.sort(key=lambda r: (r["epss"], r["percentile"]), reverse=True)
    data_out: dict[str, Any] = {"returned": min(n, len(rows)), "results": rows[:n]}
    if total > len(rows):
        data_out["warning"] = f"{total} CVEs matched but only {len(rows)} were fetched; raise min_score for an exact top list."
    return success(SOURCE, data_out, from_cache=cached)
