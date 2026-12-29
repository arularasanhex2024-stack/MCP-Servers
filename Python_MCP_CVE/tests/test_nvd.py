import pytest

from conftest import call, load, nvd_empty, nvd_record
from cve_mcp.sources import nvd

NVD = "services.nvd.nist.gov/rest/json/cves/2.0"
CPES = "services.nvd.nist.gov/rest/json/cpes/2.0"


def test_nvd_get_keeps_every_cvss_version_apart(mock):
    mock.on(NVD, load("nvd_cve_2021_44228.json"))
    out = call(nvd.nvd_get, "CVE-2021-44228")
    d = out["data"]
    assert out["ok"] and out["found"] and d["id"] == "CVE-2021-44228"
    assert d["cvss"]["v3_1"]["score"] == 10.0 and d["cvss"]["v3_1"]["vector"].startswith("CVSS:3.1/")
    assert d["cvss"]["v4_0"] is None and d["cvss"]["v3_0"] is None  # absent versions are explicit nulls, never merged
    assert isinstance(d["cvss"]["v2"]["score"], float)
    assert "Log4j2" in d["description"] and d["published"] and d["last_modified"]
    assert d["has_cpe_configuration"] is True
    assert d["cisa"]["exploit_added"] == "2021-12-10"
    assert d["weaknesses"] and all(w.startswith(("CWE-", "NVD-CWE")) for w in d["weaknesses"])
    assert all("url" in r for r in d["references"]) and len(mock.calls) == 1
    assert dict(mock.calls[0].url.params) == {"cveId": "CVE-2021-44228"}


def test_nvd_get_reports_a_v4_only_cve_without_inventing_a_v31_score(mock):
    mock.on(NVD, nvd_record("CVE-2025-0001", v40=8.7))
    d = call(nvd.nvd_get, "CVE-2025-0001")["data"]
    assert d["cvss"]["v4_0"]["score"] == 8.7 and d["cvss"]["v3_1"] is None


def test_nvd_get_flags_rejected_cves(mock):
    mock.on(NVD, nvd_record("CVE-2020-0001", status="Rejected"))
    d = call(nvd.nvd_get, "CVE-2020-0001")["data"]
    assert d["status"] == "Rejected" and "Rejected" in d["note"]


def test_best_score_prefers_v31_then_v30_then_v40():
    def cvss(**kw):
        return nvd.cvss_block(nvd_record("CVE-2025-0002", **kw)["vulnerabilities"][0]["cve"])
    assert nvd.best_score(cvss(v31=9.8, v30=5.0, v40=7.0)) == (9.8, "v3_1")
    assert nvd.best_score(cvss(v30=7.5, v40=8.1)) == (7.5, "v3_0")  # the old server returned null here
    assert nvd.best_score(cvss(v40=8.1)) == (8.1, "v4_0")
    assert nvd.best_score(cvss()) == (None, None)


def test_cpe_match_returns_nvd_match_objects_exactly_as_given(mock):
    fixture = load("nvd_cve_2021_44228.json")
    mock.on(NVD, fixture)
    out = call(nvd.cpe_match, "CVE-2021-44228", 500)
    expected = [m for c in fixture["vulnerabilities"][0]["cve"]["configurations"] for n in c["nodes"] for m in n["cpeMatch"]]
    got = [r["match"] for r in out["data"]["match_criteria"]]
    assert got == expected and any("versionEndExcluding" in m for m in got)


def test_cpe_match_keeps_all_four_version_range_fields():
    match = {"vulnerable": True, "criteria": "cpe:2.3:o:vendor:device_firmware:*:*:*:*:*:*:*:*", "matchCriteriaId": "ID-1",
             "versionStartExcluding": "1.0", "versionStartIncluding": "1.1", "versionEndExcluding": "2.0", "versionEndIncluding": "1.9"}
    cfg = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [match]}]}]
    import asyncio, json
    from cve_mcp.http import http
    import httpx
    http.configure(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=nvd_record("CVE-2025-0003", configurations=cfg))))
    out = json.loads(asyncio.run(nvd.cpe_match("CVE-2025-0003")))
    row = out["data"]["match_criteria"][0]
    assert row["match"] == match and row["operator"] == "OR" and row["negate"] is False


def test_cpe_match_limit_and_truncation_flag(mock):
    mock.on(NVD, load("nvd_cve_2021_44228.json"))
    data = call(nvd.cpe_match, "CVE-2021-44228", 3)["data"]
    assert data["returned"] == 3 and data["total"] > 3 and data["truncated"] is True and len(data["match_criteria"]) == 3


def test_cpe_match_distinguishes_missing_cve_from_cve_without_configuration(mock):
    mock.on(NVD, nvd_empty())
    assert "no record" in call(nvd.cpe_match, "CVE-2099-99999")["reason"]
    mock.routes.clear()
    mock.on(NVD, nvd_record("CVE-2025-0004", status="Awaiting Analysis"))
    out = call(nvd.cpe_match, "CVE-2025-0004")
    assert out["found"] is False and "no CPE configuration" in out["reason"] and out["data"]["status"] == "Awaiting Analysis"


def test_nvd_search_params_and_truncation(mock):
    mock.on(NVD, load("nvd_search_log4j.json"))
    out = call(nvd.nvd_search, "log4j", limit=2, severity="critical", cwe_id="CWE-502")
    params = dict(mock.calls[0].url.params)
    assert params["keywordSearch"] == "log4j" and params["resultsPerPage"] == "2"
    assert params["cvssV3Severity"] == "CRITICAL" and params["cweId"] == "CWE-502"
    d = out["data"]
    assert d["returned"] == 2 and d["total"] > 2 and d["truncated"] is True
    assert {"id", "published", "cvss_score", "description"} <= set(d["results"][0])


def test_search_with_zero_hits_is_found_false_never_an_empty_list(mock):
    mock.on(NVD, nvd_empty())
    out = call(nvd.nvd_search, "no-such-thing")
    assert out["ok"] and out["found"] is False and out["data"] == {"total": 0}
    assert "not proof" in out["reason"] and "results" not in out.get("data", {})


@pytest.mark.parametrize("kwargs", [
    {"start_date": "2024-01-01"},                       # one end only
    {"end_date": "2024-01-31"},
    {"start_date": "last week", "end_date": "2024-01-31"},
    {"start_date": "2024-01-01", "end_date": "2024-12-31"},  # over 120 days
    {"limit": 0}, {"limit": 101}, {"severity": "urgent"}, {"cwe_id": "../x"},
])
def test_nvd_search_rejects_bad_input_before_any_request(mock, kwargs):
    out = call(nvd.nvd_search, "log4j", **kwargs)
    assert out["ok"] is False and out["error"]["kind"] == "invalid_input" and mock.calls == []


def test_nvd_search_accepts_a_valid_date_range(mock):
    mock.on(NVD, load("nvd_search_log4j.json"))
    call(nvd.nvd_search, "log4j", start_date="2024-01-01", end_date="2024-03-01")
    params = dict(mock.calls[0].url.params)
    assert params["pubStartDate"] == "2024-01-01T00:00:00.000" and params["pubEndDate"] == "2024-03-01T00:00:00.000"


def test_nvd_recent_sends_both_dates_inside_the_window_and_sorts_newest_first(mock):
    from datetime import datetime
    mock.on(NVD, load("nvd_recent_window.json"))
    out = call(nvd.nvd_recent, days=7, limit=2)
    params = dict(mock.calls[0].url.params)
    start, end = (datetime.fromisoformat(params[k]) for k in ("pubStartDate", "pubEndDate"))
    assert 6.99 < (end - start).total_seconds() / 86400 < 7.01
    dates = [r["published"] for r in out["data"]["results"]]
    assert dates == sorted(dates, reverse=True)


@pytest.mark.parametrize("days", [0, 121, 200])
def test_nvd_recent_enforces_the_120_day_maximum(mock, days):
    out = call(nvd.nvd_recent, days=days)
    assert out["ok"] is False and "between 1 and 120" in out["error"]["message"] and mock.calls == []


def test_cpe_search_returns_vendor_product_and_exact_cpe_string(mock):
    mock.on(CPES, load("nvd_cpe_search_log4j.json"))
    out = call(nvd.cpe_search, "log4j", 3)
    rows = out["data"]["results"]
    assert rows and all(r["cpe"].startswith("cpe:2.3:") for r in rows)
    for r in rows:
        parts = nvd.parse_cpe23(r["cpe"])
        assert (r["vendor"], r["product"], r["version"]) == (parts["vendor"], parts["product"], parts["version"])
    assert dict(mock.calls[0].url.params)["keywordSearch"] == "log4j"


def test_cpe_search_zero_hits_is_found_false(mock):
    mock.on(CPES, {"resultsPerPage": 0, "totalResults": 0, "products": []})
    out = call(nvd.cpe_search, "zzz")
    assert out["found"] is False and "no product" in out["reason"]


def test_parse_cpe23_handles_escaped_colons():
    parts = nvd.parse_cpe23(r"cpe:2.3:a:vendor:prod\:uct:1.0:*:*:*:*:*:*:*")
    assert parts["vendor"] == "vendor" and parts["product"] == r"prod\:uct" and parts["version"] == "1.0"


def test_cve_by_product_uses_virtual_match_string_not_keywords(mock):
    mock.on(NVD, load("nvd_by_product_log4j.json"))
    out = call(nvd.cve_by_product, "Apache", "log4j", 2)
    params = dict(mock.calls[0].url.params)
    assert params["virtualMatchString"] == "cpe:2.3:*:apache:log4j:*:*:*:*:*:*:*:*" and "keywordSearch" not in params
    assert out["found"] and out["data"]["returned"] == 2


def test_cve_by_product_zero_hits_points_to_cpe_search(mock):
    mock.on(NVD, nvd_empty())
    out = call(nvd.cve_by_product, "nosuch", "thing")
    assert out["found"] is False and "cpe_search" in out["reason"]
    assert call(nvd.cve_by_product, "apache:log4j", "x")["error"]["kind"] == "invalid_input"
