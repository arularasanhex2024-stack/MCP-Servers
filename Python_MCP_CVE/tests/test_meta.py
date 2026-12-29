"""cve_enrich, cve_prioritize, cve_report, cve_compare, cve_trending, cve_list_sources."""

import json

import pytest

from conftest import call, load, nvd_empty, nvd_record
from cve_mcp.sources import meta

LOG4J = "CVE-2021-44228"


def route_log4shell(mock, *, shodan_status: int = 200, nvd_status: int = 200):
    """Every source answers with a saved real response for Log4Shell."""
    mock.on("services.nvd.nist.gov/rest/json/cves/2.0", load("nvd_cve_2021_44228.json"), status=nvd_status)
    mock.on("api.first.org/data/v1/epss", load("epss_log4shell.json"))
    mock.on("known_exploited_vulnerabilities.json", load("kev_catalog_sample.json"))
    mock.on("api.github.com/advisories", load("ghsa_advisory_cve_2021_44228.json"))
    mock.on("api.osv.dev/v1/vulns/", load("osv_vuln_ghsa_jfh8.json"))
    mock.on("cvedb.shodan.io/cve/", load("shodan_cve_2021_44228.json"), status=shodan_status)
    mock.on("nuclei-templates/main/http/cves/2021/", text=load("nuclei_CVE-2021-44228.yaml"))
    mock.on("modules_metadata_base.json", load("msf_metadata_sample.json"))


def test_enrich_combines_eight_sources_and_scores_the_risk(mock):
    route_log4shell(mock)
    out = call(meta.cve_enrich, LOG4J)
    d = out["data"]
    assert out["ok"] and out["found"] and set(d["sources"]) == {"nvd", "epss", "kev", "ghsa", "osv", "shodan", "nuclei", "metasploit"}
    assert all(e["ok"] and e["found"] for e in d["sources"].values()) and "failed_sources" not in d
    sig = d["signals"]
    assert (sig["cvss"], sig["cvss_version"], sig["in_kev"], sig["nuclei"], sig["metasploit"]) == (10.0, "v3_1", True, True, True)
    assert d["risk_score"] == pytest.approx(10.0 * 0.99999 * 2 * 1.5, rel=1e-6)
    assert all(e["source"] and e["retrieved_at"] for e in d["sources"].values())


def test_enrich_survives_one_failing_source_and_names_it(mock):
    route_log4shell(mock, shodan_status=500)
    out = call(meta.cve_enrich, LOG4J)
    d = out["data"]
    assert out["ok"] is True and out["found"] is True
    assert d["failed_sources"] == ["shodan"]
    assert d["sources"]["shodan"]["ok"] is False and d["sources"]["shodan"]["error"]["http_status"] == 500
    assert d["sources"]["nvd"]["found"] is True and d["risk_score"] is not None


def test_enrich_without_cvss_gives_no_risk_score_and_says_why(mock):
    route_log4shell(mock, nvd_status=503)
    d = call(meta.cve_enrich, LOG4J)["data"]
    assert d["risk_score"] is None and "no cvss" in d["risk_score_note"] and "nvd" in d["failed_sources"]


def test_enrich_of_an_unknown_cve_is_found_false(mock):
    mock.on("services.nvd.nist.gov", nvd_empty())
    mock.on("api.first.org", load("epss_none.json"))
    mock.on("known_exploited_vulnerabilities.json", load("kev_catalog_sample.json"))
    mock.on("api.github.com", [])
    mock.on("api.osv.dev", status=404)
    mock.on("cvedb.shodan.io", status=404)
    mock.on("raw.githubusercontent.com/projectdiscovery", status=404, text="404")
    mock.on("modules_metadata_base.json", load("msf_metadata_sample.json"))
    out = call(meta.cve_enrich, "CVE-2099-99999")
    assert out["ok"] is True and out["found"] is False and "No source has a record" in out["reason"]


def test_enrich_rejects_bad_ids_without_any_request(mock):
    assert call(meta.cve_enrich, "log4shell")["error"]["kind"] == "invalid_input" and mock.calls == []


def test_risk_score_formula():
    assert meta.risk_score(9.8, 0.0004, False, False) == (pytest.approx(0.00392), [])
    assert meta.risk_score(9.8, 0.0004, True, False)[0] == pytest.approx(0.00784)
    assert meta.risk_score(9.8, 0.0004, False, True)[0] == pytest.approx(0.00588)
    assert meta.risk_score(None, 0.5, False, False) == (None, ["cvss"])
    assert meta.risk_score(None, None, True, True) == (None, ["cvss", "epss"])


def route_ranking(mock):
    """Four CVEs where the old 2-decimal rounding would have scored three of them 0."""
    mock.on("cveId=CVE-2021-0001", nvd_record("CVE-2021-0001", v31=9.8))
    mock.on("cveId=CVE-2021-0002", nvd_record("CVE-2021-0002", v31=9.8))
    mock.on("cveId=CVE-2021-0003", nvd_record("CVE-2021-0003", v30=5.0))      # v3.0 only: the old code had no score here
    mock.on("cveId=CVE-2021-0004", nvd_record("CVE-2021-0004", v31=9.8))
    mock.on("cveId=CVE-2021-0005", nvd_empty())                               # not in NVD
    rows = [{"cve": "CVE-2021-0001", "epss": "0.0004", "percentile": "0.1", "date": "2026-12-29"},
            {"cve": "CVE-2021-0002", "epss": "0.0003", "percentile": "0.1", "date": "2026-12-29"},
            {"cve": "CVE-2021-0003", "epss": "0.9", "percentile": "0.99", "date": "2026-12-29"},
            {"cve": "CVE-2021-0004", "epss": "0.0004", "percentile": "0.1", "date": "2026-12-29"},
            {"cve": "CVE-2021-0005", "epss": "0.5", "percentile": "0.9", "date": "2026-12-29"}]
    mock.on("api.first.org", {"status": "OK", "data": rows})
    mock.on("known_exploited_vulnerabilities.json", load("kev_catalog_sample.json"))
    mock.on("raw.githubusercontent.com/projectdiscovery", status=404, text="404")
    mock.on("modules_metadata_base.json", {"exploit/x": {"fullname": "exploit/x", "name": "x", "type": "exploit", "rank": 600,
                                                          "disclosure_date": "2021-01-01", "references": ["CVE-2021-0004"]}})


def test_prioritize_ranks_on_the_unrounded_score_with_all_multipliers(mock):
    route_ranking(mock)
    ids = [f"CVE-2021-000{i}" for i in (1, 2, 3, 4, 5)]
    out = call(meta.cve_prioritize, ids)
    ranked = out["data"]["ranked"]
    assert [r["cve_id"] for r in ranked] == ["CVE-2021-0003", "CVE-2021-0004", "CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0005"]
    by = {r["cve_id"]: r for r in ranked}
    assert by["CVE-2021-0003"]["risk_score"] == pytest.approx(4.5) and by["CVE-2021-0003"]["cvss_version"] == "v3_0"
    assert by["CVE-2021-0001"]["risk_score"] == pytest.approx(0.00392) and by["CVE-2021-0002"]["risk_score"] == pytest.approx(0.00294)
    assert by["CVE-2021-0004"]["risk_score"] == pytest.approx(0.00588)  # the Metasploit module's 1.5x
    assert by["CVE-2021-0004"]["exploit_available"]["metasploit"] is True
    missing = by["CVE-2021-0005"]
    assert missing["risk_score"] is None and missing["missing"] == ["cvss"] and missing["epss"] == 0.5
    assert len(mock.urls("api.first.org")) == 1  # EPSS and KEV are fetched once for the whole list


def test_prioritize_limits_and_validation(mock):
    assert call(meta.cve_prioritize, [f"CVE-2021-{n:04d}" for n in range(1000, 1051)])["error"]["kind"] == "invalid_input"
    assert call(meta.cve_prioritize, ["CVE-2021-1000", "nope"])["error"]["kind"] == "invalid_input"
    assert mock.calls == []


def test_prioritize_flags_incomplete_data_when_kev_is_down(mock):
    route_ranking(mock)
    mock.routes = [r for r in mock.routes if r["contains"] != "known_exploited_vulnerabilities.json"]
    mock.on("known_exploited_vulnerabilities.json", status=500)
    out = call(meta.cve_prioritize, ["CVE-2021-0001"])
    assert out["ok"] and "incomplete" in out["data"]["warning"]
    row = out["data"]["ranked"][0]
    assert row["in_kev"] is None and "kev" in row["unavailable_sources"]


def test_report_is_markdown_with_a_gaps_section(mock):
    route_ranking(mock)
    out = call(meta.cve_report, ["CVE-2021-0001", "CVE-2021-0005"], title="Firmware review")
    md = out["data"]["markdown"]
    assert md.startswith("# Firmware review") and "| 1 | CVE-2021-0001 |" in md and "## Gaps" in md
    assert "CVE-2021-0005: no risk score (cvss unavailable)" in md and "\n" in md


def test_compare_names_the_riskier_cve(mock):
    route_ranking(mock)
    mock.on("api.github.com", [])
    mock.on("api.osv.dev", status=404)
    mock.on("cvedb.shodan.io", status=404)
    d = call(meta.cve_compare, "CVE-2021-0001", "CVE-2021-0004")["data"]
    assert d["higher_risk"] == "CVE-2021-0004" and "metasploit" in d["differing_fields"]
    assert d["a"]["risk_score"] == pytest.approx(0.00392) and d["b"]["risk_score"] == pytest.approx(0.00588)


def test_trending_attaches_cvss_and_kev(mock):
    mock.on("api.first.org", {"status": "OK", "data": [{"cve": LOG4J, "epss": "0.99999", "percentile": "1.0", "date": "2026-12-29"}]})
    mock.on("known_exploited_vulnerabilities.json", load("kev_catalog_sample.json"))
    mock.on("services.nvd.nist.gov", load("nvd_cve_2021_44228.json"))
    out = call(meta.cve_trending, limit=5, min_epss=0.5)
    row = out["data"]["results"][0]
    assert row["cve_id"] == LOG4J and row["in_kev"] is True and row["cvss_score"] == 10.0 and row["nvd_lookup"] == "ok"
    assert dict(mock.calls[0].url.params)["epss-gt"] == "0.9"  # never below the requested min_epss
    assert call(meta.cve_trending, limit=0)["error"]["kind"] == "invalid_input"


def test_trending_with_nothing_above_the_threshold_is_found_false(mock):
    mock.on("api.first.org", {"status": "OK", "data": []})
    out = call(meta.cve_trending, min_epss=0.99)
    assert out["ok"] and out["found"] is False


def test_list_sources_reports_reachability_and_never_the_keys(mock, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "SECRET-NVD-KEY")
    mock.on("circl.lu", status=500)
    mock.on("services.nvd", {})
    mock.on("", {})
    out = call(meta.cve_list_sources)
    d = out["data"]
    by = {s["source"]: s for s in d["sources"]}
    assert d["checked"] == 11 and by["circl"]["reachable"] is False and by["circl"]["http_status"] == 500
    assert by["nvd"]["reachable"] is True and "latency_ms" in by["nvd"]
    assert d["keys_configured"]["NVD_API_KEY"] is True and d["keys_configured"]["GITHUB_TOKEN"] is False
    assert "SECRET" not in json.dumps(out)
    assert len(mock.urls("circl.lu")) == 1  # pings never retry
