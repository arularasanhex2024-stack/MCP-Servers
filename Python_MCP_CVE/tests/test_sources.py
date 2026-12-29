"""EPSS, KEV, OSV, GitHub, Shodan, CIRCL, Nuclei, Metasploit, CWE, ATT&CK, CVSS and the keyed sources."""

import json

import pytest

from conftest import call, load
from cve_mcp.sources import attack, circl, commercial, cvss, cwe, epss, github, kev, osv, shodan, signals

EPSS = "api.first.org/data/v1/epss"
KEV = "known_exploited_vulnerabilities.json"


# ---- EPSS ------------------------------------------------------------------------------------------------------

def test_epss_score(mock):
    mock.on(EPSS, load("epss_log4shell.json"))
    out = call(epss.epss_score, "cve-2021-44228")
    row = out["data"]["scores"][0]
    assert row["epss"] == pytest.approx(0.99999) and row["percentile"] == pytest.approx(1.0)
    assert row["interpretation"].startswith("HIGH") and dict(mock.calls[0].url.params)["cve"] == "CVE-2021-44228"


def test_epss_missing_cve_is_found_false(mock):
    mock.on(EPSS, load("epss_none.json"))
    out = call(epss.epss_score, "CVE-2099-99999")
    assert out["ok"] and out["found"] is False and "no EPSS score" in out["reason"]


def test_epss_list_reports_which_ids_are_missing(mock):
    mock.on(EPSS, load("epss_log4shell.json"))
    data = call(epss.epss_score, "CVE-2021-44228,CVE-2099-99999")["data"]
    assert [r["cve"] for r in data["scores"]] == ["CVE-2021-44228"] and data["missing"] == ["CVE-2099-99999"]
    assert dict(mock.calls[0].url.params)["cve"] == "CVE-2021-44228,CVE-2099-99999"


def epss_rows(*scores):
    return {"status": "OK", "total": len(scores), "data": [
        {"cve": f"CVE-2026-{1000 + i}", "epss": str(s), "percentile": str(s), "date": "2026-12-29"} for i, s in enumerate(scores)]}


def test_epss_top_sorts_here_because_first_ignores_order(mock):
    mock.on(EPSS, epss_rows(0.91, 0.99, 0.95, 0.92))  # arbitrary order, as the real API returns it
    out = call(epss.epss_top, limit=3)
    assert [r["epss"] for r in out["data"]["results"]] == [0.99, 0.95, 0.92]
    params = dict(mock.calls[0].url.params)
    assert params["epss-gt"] == "0.9" and "order" not in params and len(mock.calls) == 1


def test_epss_top_min_score_raises_the_threshold(mock):
    mock.on(EPSS, epss_rows(0.97, 0.99))
    call(epss.epss_top, limit=2, min_score=0.95)
    assert dict(mock.calls[0].url.params)["epss-gt"] == "0.95"
    assert call(epss.epss_top, min_score=2)["error"]["kind"] == "invalid_input"


def test_epss_top_lowers_the_threshold_only_when_too_few_come_back(mock):
    mock.sequence(EPSS, [(200, epss_rows(0.95), None, None), (200, epss_rows(0.95, 0.7, 0.6), None, None)])
    out = call(epss.epss_top, limit=3)
    assert [r["epss"] for r in out["data"]["results"]] == [0.95, 0.7, 0.6]
    assert [dict(c.url.params)["epss-gt"] for c in mock.calls] == ["0.9", "0.5"]


def test_epss_top_warns_when_more_matched_than_were_fetched(mock):
    body = epss_rows(0.95, 0.96)
    body["total"] = 5000
    mock.on(EPSS, body)
    assert "5000 CVEs matched" in call(epss.epss_top, limit=2)["data"]["warning"]
    mock.routes.clear()
    mock.on(EPSS, {"status": "OK", "total": 0, "data": []})
    assert call(epss.epss_top, limit=2, min_score=0.99)["found"] is False


# ---- KEV -------------------------------------------------------------------------------------------------------

def test_kev_check_reports_dates_and_catalog_version(mock):
    mock.on(KEV, load("kev_catalog_sample.json"))
    out = call(kev.kev_check, "CVE-2021-44228")
    d = out["data"]
    assert d["in_kev"] == ["CVE-2021-44228"] and d["not_in_kev"] == []
    entry = d["entries"]["CVE-2021-44228"]
    assert entry["date_added"] == "2021-12-10" and entry["due_date"] and entry["vendor_project"] == "Apache"
    assert d["catalog"]["catalog_version"] and d["catalog"]["total"] > 1000


def test_kev_not_in_catalog_is_a_normal_answer_not_an_error(mock):
    mock.on(KEV, load("kev_catalog_sample.json"))
    out = call(kev.kev_check, "CVE-2099-0001,CVE-2021-44228")
    assert out["ok"] and out["found"] and out["data"]["in_kev"] == ["CVE-2021-44228"] and out["data"]["not_in_kev"] == ["CVE-2099-0001"]


def test_kev_catalog_failure_is_an_error_not_a_negative_answer(mock):
    mock.on(KEV, status=500)
    out = call(kev.kev_check, "CVE-2021-44228")
    assert out["ok"] is False and out["error"]["http_status"] == 500 and "in_kev" not in json.dumps(out)


def test_kev_search_and_recent(mock):
    mock.on(KEV, load("kev_catalog_sample.json"))
    hits = call(kev.kev_search, vendor="apache")["data"]
    assert hits["total"] >= 1 and hits["results"][0]["cve_id"] == "CVE-2021-44228"
    assert call(kev.kev_search, query="no such text anywhere")["found"] is False
    assert call(kev.kev_search)["error"]["kind"] == "invalid_input"
    recent = call(kev.kev_recent, days=3650)["data"]["results"]
    assert [r["date_added"] for r in recent] == sorted((r["date_added"] for r in recent), reverse=True)
    assert call(kev.kev_recent, days=0)["error"]["kind"] == "invalid_input"


# ---- OSV -------------------------------------------------------------------------------------------------------

def test_osv_query_sends_package_ecosystem_and_version(mock):
    mock.on("api.osv.dev/v1/query", load("osv_query_lodash.json"), method="POST")
    out = call(osv.osv_query, "lodash", "npm", "4.17.15")
    assert json.loads(mock.calls[0].content) == {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.15"}
    d = out["data"]
    assert d["count"] == 3 and d["vulnerabilities"][0]["id"] and "fixed_versions" in d["vulnerabilities"][0]


def test_osv_no_vulns_is_found_false_with_a_reason_that_is_not_an_all_clear(mock):
    mock.on("api.osv.dev/v1/query", load("osv_query_none.json"), method="POST")
    out = call(osv.osv_query, "left-pad", "npm", "1.0.0")
    assert out["ok"] and out["found"] is False and "not proof of safety" in out["reason"]


def test_osv_query_follows_pagination(mock):
    mock.sequence("api.osv.dev/v1/query", [(200, {"vulns": [{"id": "A-1"}], "next_page_token": "t1"}, None, None),
                                           (200, {"vulns": [{"id": "B-2"}]}, None, None)], method="POST")
    d = call(osv.osv_query, "pkg", "PyPI", "1.0")["data"]
    assert [x["id"] for x in d["vulnerabilities"]] == ["A-1", "B-2"]
    assert json.loads(mock.calls[1].content)["page_token"] == "t1"


def test_osv_get_found_and_missing(mock):
    mock.on("api.osv.dev/v1/vulns/GHSA-jfh8", load("osv_vuln_ghsa_jfh8.json"))
    out = call(osv.osv_get, "GHSA-jfh8-c2jp-5v3q")
    assert out["data"]["id"] == "GHSA-jfh8-c2jp-5v3q" and out["data"]["aliases"] and out["data"]["affected"]
    mock.on("api.osv.dev/v1/vulns/GHSA-zzzz", {"code": 5, "message": "Bug not found"}, status=404)
    assert call(osv.osv_get, "GHSA-zzzz-zzzz-zzzz")["found"] is False
    assert call(osv.osv_get, "../query")["error"]["kind"] == "invalid_input"


def test_osv_batch(mock):
    mock.on("api.osv.dev/v1/querybatch", load("osv_querybatch.json"), method="POST")
    queries = [{"package": "lodash", "ecosystem": "npm", "version": "4.17.15"},
               {"package": "zzz-nonexistent-pkg-xyz", "ecosystem": "npm", "version": "1.0.0"}]
    d = call(osv.osv_batch, queries)["data"]
    assert d["total_packages"] == 2 and d["packages_with_vulns"] == 1
    assert d["results"][0]["vuln_count"] == 3 and d["results"][1]["vuln_count"] == 0


def test_osv_batch_rejects_over_1000_and_bad_entries(mock):
    many = [{"package": "p", "ecosystem": "npm", "version": "1"}] * 1001
    assert "at most 1000" in call(osv.osv_batch, many)["error"]["message"]
    assert call(osv.osv_batch, [])["error"]["kind"] == "invalid_input"
    assert call(osv.osv_batch, [{"package": "p", "ecosystem": "npm"}])["error"]["kind"] == "invalid_input"
    assert call(osv.osv_batch, ["lodash"])["error"]["kind"] == "invalid_input"
    assert mock.calls == []


def test_osv_batch_follows_page_tokens_and_zero_is_found_false(mock):
    mock.sequence("api.osv.dev/v1/querybatch", [
        (200, {"results": [{"vulns": [{"id": "A"}], "next_page_token": "tok"}]}, None, None),
        (200, {"results": [{"vulns": [{"id": "B"}]}]}, None, None)], method="POST")
    d = call(osv.osv_batch, [{"package": "p", "ecosystem": "npm", "version": "1"}])["data"]
    assert d["results"][0]["vuln_ids"] == ["A", "B"]
    assert json.loads(mock.calls[1].content)["queries"][0]["page_token"] == "tok"
    mock.routes.clear()
    mock.on("api.osv.dev/v1/querybatch", {"results": [{}]}, method="POST")
    out = call(osv.osv_batch, [{"package": "q", "ecosystem": "npm", "version": "2"}])
    assert out["found"] is False and out["data"]["total_packages"] == 1


# ---- GitHub ----------------------------------------------------------------------------------------------------

def test_ghsa_get_by_cve_and_by_ghsa_id(mock):
    advisories = load("ghsa_advisory_cve_2021_44228.json")
    mock.on("api.github.com/advisories?", advisories)
    out = call(github.ghsa_get, "cve-2021-44228")
    assert dict(mock.calls[0].url.params) == {"cve_id": "CVE-2021-44228", "per_page": "1"}
    d = out["data"]
    assert d["ghsa_id"].startswith("GHSA-") and d["cve_id"] == "CVE-2021-44228" and d["vulnerabilities"]
    mock.on("api.github.com/advisories/GHSA-jfh8-c2jp-5v3q", advisories[0])
    assert call(github.ghsa_get, "GHSA-JFH8-C2JP-5V3Q")["data"]["ghsa_id"] == advisories[0]["ghsa_id"]


def test_ghsa_ids_cannot_reach_other_api_endpoints(mock, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_token_value")
    for bad in ("GHSA-x/../../user", "../user", "GHSA-jfh8-c2jp-5v3q/../../user"):
        assert call(github.ghsa_get, bad)["error"]["kind"] == "invalid_input"
    assert mock.calls == []  # the token never left the machine


def test_ghsa_search_rejects_free_text(mock):
    out = call(github.ghsa_search, "log4j")
    assert out["ok"] is False and "free text" in out["error"]["message"] and mock.calls == []


def test_ghsa_search_filters_and_lowercase_ids(mock):
    mock.on("api.github.com/advisories", load("ghsa_advisory_cve_2021_44228.json"))
    out = call(github.ghsa_search, "cve-2021-44228", ecosystem="Maven", severity="CRITICAL")
    params = dict(mock.calls[0].url.params)
    assert params["cve_id"] == "CVE-2021-44228" and params["ecosystem"] == "maven" and params["severity"] == "critical"
    assert out["data"]["returned"] == 1


def test_github_token_goes_in_a_header_only(mock, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_token_value")
    mock.on("api.github.com/advisories", [])
    call(github.ghsa_search, "CVE-2021-44228")
    assert mock.calls[0].headers["authorization"] == "Bearer ghp_secret_token_value"
    assert "ghp_" not in str(mock.calls[0].url)


def test_github_rate_limit_without_token_explains_itself(mock):
    mock.on("api.github.com", status=403)
    out = call(github.ghsa_get, "CVE-2021-44228")
    assert out["error"]["http_status"] == 403 and "GITHUB_TOKEN" in out["error"]["message"]


def test_exploit_search(mock):
    mock.on("api.github.com/search/repositories", {"total_count": 1, "items": [
        {"full_name": "a/poc", "html_url": "https://github.com/a/poc", "description": "x" * 400, "stargazers_count": 9, "language": "Python", "pushed_at": "2024-01-01"}]})
    out = call(github.exploit_search, "CVE-2021-44228")
    assert out["data"]["results"][0]["repo"] == "a/poc" and len(out["data"]["results"][0]["description"]) <= 200
    assert "untrusted" in out["note"]
    assert "CVE-2021-44228" in dict(mock.calls[0].url.params)["q"]
    mock.routes.clear()
    mock.on("api.github.com/search/repositories", {"total_count": 0, "items": []})
    assert call(github.exploit_search, "CVE-2099-0001")["found"] is False


# ---- Shodan ----------------------------------------------------------------------------------------------------

def test_shodan_cve_found_and_missing(mock):
    mock.on("cvedb.shodan.io/cve/CVE-2021-44228", load("shodan_cve_2021_44228.json"))
    out = call(shodan.shodan_cve, "CVE-2021-44228")
    assert out["data"]["cve_id"] == "CVE-2021-44228" and out["data"]["kev"] is True
    mock.on("cvedb.shodan.io/cve/CVE-2099-99999", {"detail": "No information available"}, status=404)
    assert call(shodan.shodan_cve, "CVE-2099-99999")["found"] is False


def test_shodan_ip_vulns(mock):
    mock.on("internetdb.shodan.io/8.8.8.8", load("shodan_internetdb_8_8_8_8.json"))
    d = call(shodan.shodan_ip_vulns, "8.8.8.8")["data"]
    assert d["ip"] == "8.8.8.8" and 53 in d["ports"]
    mock.on("internetdb.shodan.io/1.2.3.4", {"detail": "No information available"}, status=404)
    assert call(shodan.shodan_ip_vulns, "1.2.3.4")["found"] is False
    for bad in ("10.0.0.5", "../cves", "127.0.0.1"):
        assert call(shodan.shodan_ip_vulns, bad)["error"]["kind"] == "invalid_input"


def test_shodan_product(mock):
    mock.on("cvedb.shodan.io/cves", {"cves": [{"cve_id": "CVE-2021-44228", "summary": "s", "cvss": 10.0, "epss": 0.9, "kev": True, "published_time": "2021-12-10"}]})
    out = call(shodan.shodan_product, "log4j", limit=5, is_kev=True)
    params = dict(mock.calls[0].url.params)
    assert params == {"product": "log4j", "limit": "5", "is_kev": "true"} and out["data"]["results"][0]["kev"] is True
    mock.routes.clear()
    mock.on("cvedb.shodan.io/cves", {"cves": []})
    assert call(shodan.shodan_product, "nothing")["found"] is False


# ---- CIRCL, Nuclei, Metasploit ---------------------------------------------------------------------------------

def test_circl_cve_is_condensed(mock):
    mock.on("cve.circl.lu/api/cve/CVE-2021-44228", load("circl_cve_2021_44228.json"))
    d = call(circl.circl_cve, "CVE-2021-44228")["data"]
    assert d["cve_id"] == "CVE-2021-44228" and d["state"] == "PUBLISHED" and d["description"] and d["references"]
    assert any(m["provider"] == "CISA-ADP" for m in d["adp_metrics"])


def test_circl_empty_answer_is_found_false(mock):
    mock.on("cve.circl.lu/api/cve/", None, status=200, text="null")
    assert call(circl.circl_cve, "CVE-2099-0001")["found"] is False


def test_nuclei_check(mock):
    mock.on("nuclei-templates/main/http/cves/2021/CVE-2021-44228.yaml", text=load("nuclei_CVE-2021-44228.yaml"))
    d = call(signals.nuclei_check, "CVE-2021-44228")["data"]
    assert d["has_template"] is True and d["severity"] == "critical" and d["name"] == "Apache Log4j2 Remote Code Injection"
    assert "log4j" in d["tags"] and d["template_url"].endswith("/CVE-2021-44228.yaml")
    mock.on("nuclei-templates/main/http/cves/2099/", text="404: Not Found", status=404)
    out = call(signals.nuclei_check, "CVE-2099-99999")
    assert out["ok"] and out["found"] and out["data"]["has_template"] is False


def test_msf_check_builds_one_index_and_reuses_it(mock):
    mock.on("modules_metadata_base.json", load("msf_metadata_sample.json"))
    hit = call(signals.msf_check, "CVE-2021-44228")["data"]
    assert hit["has_module"] and len(hit["modules"]) == 5 and hit["modules"][0]["fullname"]
    miss = call(signals.msf_check, "CVE-2099-0001")
    assert miss["data"]["has_module"] is False and miss["from_cache"] is True and len(mock.calls) == 1


# ---- CWE -------------------------------------------------------------------------------------------------------

def test_cwe_lookup_is_offline(mock):
    assert call(cwe.cwe_lookup, id="CWE-79")["data"]["name"].startswith("Cross-site Scripting")
    assert call(cwe.cwe_lookup, id="79")["data"]["id"] == "CWE-79"
    assert call(cwe.cwe_lookup, query="injection")["data"]["total"] >= 5
    assert call(cwe.cwe_lookup, id="CWE-99999")["found"] is False
    assert call(cwe.cwe_lookup)["error"]["kind"] == "invalid_input"
    assert call(cwe.cwe_lookup, id="79", query="x")["error"]["kind"] == "invalid_input"
    assert mock.calls == []


def test_cwe_get_parses_the_real_api_shape(mock):
    mock.on("cwe-api.mitre.org/api/v1/cwe/weakness/79", load("cwe_weakness_79.json"))
    d = call(cwe.cwe_get, "CWE-79")["data"]
    assert d["id"] == "CWE-79" and d["name"].startswith("Improper Neutralization") and d["abstraction"] == "Base"
    assert {"nature": "ChildOf", "cwe_id": "CWE-74"} in d["related_weaknesses"]
    assert len([r for r in d["related_weaknesses"] if r["cwe_id"] == "CWE-74"]) == 1  # view 1003 duplicate dropped
    assert d["common_consequences"] and d["detection_methods"] and d["mitigations"] and d["applicable_platforms"]


def test_cwe_get_missing_and_api_down(mock):
    mock.on("cwe-api.mitre.org/api/v1/cwe/weakness/99999", "for weakness: cwe (99999) not found", status=404)
    assert call(cwe.cwe_get, "99999")["found"] is False
    mock.on("cwe-api.mitre.org/api/v1/cwe/weakness/89", status=500)
    out = call(cwe.cwe_get, "CWE-89")  # known weakness: falls back to the built-in summary and says so
    assert out["ok"] and out["source"] == "cwe-static" and "unavailable" in out["note"]
    mock.on("cwe-api.mitre.org/api/v1/cwe/weakness/5", status=500)
    assert call(cwe.cwe_get, "5")["ok"] is False  # not built in: a real error


def test_cwe_ids_cannot_change_the_request_path(mock):
    for tool in (cwe.cwe_get, cwe.cwe_hierarchy):
        for bad in ("../cwe/top25", "79/../../x", "CWE-abc"):
            assert call(tool, bad)["error"]["kind"] == "invalid_input"
    assert mock.calls == []


def test_cwe_hierarchy(mock):
    mock.on("/cwe/weakness/79", load("cwe_weakness_79.json"))
    mock.on("/cwe/79/children", load("cwe_79_children.json"))
    kids = [int(c["ID"]) for c in load("cwe_79_children.json")]
    mock.on("/cwe/weakness/74,", {"Weaknesses": [{"ID": "74", "Name": "Injection"}] + [{"ID": str(k), "Name": f"Kid {k}"} for k in kids]})
    d = call(cwe.cwe_hierarchy, "79")["data"]
    assert d["cwe"]["id"] == "CWE-79" and d["parents"] == [{"id": "CWE-74", "name": "Injection"}]
    assert [c["id"] for c in d["children"]] == [f"CWE-{k}" for k in sorted(kids)] and d["children"][0]["name"].startswith("Kid")


def test_cwe_top25_is_built_in():
    d = call(cwe.cwe_top25)["data"]
    assert d["year"] == 2024 and len(d["results"]) == 25 and d["results"][0]["id"] == "CWE-79" and d["results"][0]["rank"] == 1
    assert call(cwe.cwe_top25, year=2023)["data"]["results"][0]["id"] == "CWE-787"
    assert call(cwe.cwe_top25, year=1999)["error"]["kind"] == "invalid_input"


# ---- ATT&CK and CVSS (offline) ---------------------------------------------------------------------------------

def test_cve_to_attack():
    out = call(attack.cve_to_attack, ["CWE-79", "cwe-787", "CWE-99999", "79"])
    ids = [t["id"] for t in out["data"]["techniques"]]
    assert "T1189" in ids and "T1203" in ids and len(ids) == len(set(ids))
    assert out["data"]["unmapped"] == ["CWE-99999"] and "heuristic" in out["note"].lower()
    assert out["data"]["techniques"][0]["url"].startswith("https://attack.mitre.org/techniques/")
    assert call(attack.cve_to_attack, ["CWE-99999"])["found"] is False
    assert call(attack.cve_to_attack, [])["error"]["kind"] == "invalid_input"


@pytest.mark.parametrize("vector,score,sev", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "CRITICAL"),   # Log4Shell
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "HIGH"),        # Heartbleed
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "MEDIUM"),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "LOW"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "NONE"),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL"),
])
def test_cvss_v3_scores_match_the_published_values(vector, score, sev):
    d = call(cvss.cvss_parse, vector)["data"]
    assert d["base_score"] == score and d["severity"] == sev and len(d["metrics"]) == 8


def test_cvss_v4_is_explained_but_not_scored():
    d = call(cvss.cvss_parse, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")["data"]
    assert d["version"] == "4.0" and d["base_score"] is None and "not built in" in d["score_note"] and len(d["metrics"]) == 11


@pytest.mark.parametrize("bad", [
    "AV:N/AC:L", "CVSS:2.0/AV:N", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",           # missing A
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "",
])
def test_cvss_rejects_malformed_vectors(bad):
    assert call(cvss.cvss_parse, bad)["error"]["kind"] == "invalid_input"


# ---- keyed sources ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("tool,args", [
    (commercial.vulncheck_kev, ("CVE-2021-44228",)), (commercial.vulncheck_cpe, ("cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",)),
    (commercial.vulncheck_purl, ("pkg:npm/lodash@4.17.15",)), (commercial.vulners_lookup, ("CVE-2021-44228",)),
    (commercial.vulners_search, ("log4j",)), (commercial.attackerkb_assess, ("CVE-2021-44228",)),
])
def test_keyed_tools_without_a_key_return_not_configured_and_make_no_request(mock, tool, args):
    out = call(tool, *args)
    assert out["ok"] is False and out["error"]["kind"] == "not_configured" and "API_KEY" in out["error"]["message"]
    assert mock.calls == []


def test_keyed_tools_send_keys_in_headers_only(mock, monkeypatch):
    for var, value in (("VULNCHECK_API_KEY", "vc-SECRET"), ("VULNERS_API_KEY", "vn-SECRET"), ("ATTACKERKB_API_KEY", "kb-SECRET")):
        monkeypatch.setenv(var, value)
    mock.on("api.vulncheck.com", {"data": [{"cve": ["CVE-2021-44228"]}]})
    mock.on("vulners.com/api/v3/search/id", {"result": "OK", "data": {"documents": {"CVE-2021-44228": {"id": "CVE-2021-44228", "title": "t", "cvss": {"score": 10.0}}}}})
    mock.on("vulners.com/api/v3/search/lucene", {"result": "OK", "data": {"search": [{"_source": {"id": "X", "title": "t"}}], "total": 1}})
    mock.on("api.attackerkb.com", {"data": [{"id": "topic-1", "name": "CVE-2021-44228", "score": {"attackerValue": 5, "exploitability": 4}}]})
    outs = [call(commercial.vulncheck_kev, "CVE-2021-44228"), call(commercial.vulners_lookup, "CVE-2021-44228"),
            call(commercial.vulners_search, "log4j"), call(commercial.attackerkb_assess, "CVE-2021-44228")]
    assert all(o["ok"] and o["found"] for o in outs)
    assert outs[1]["data"]["results"][0]["cvss_score"] == 10.0 and outs[3]["data"]["attacker_value"] == 5
    headers = {c.url.host: c.headers for c in mock.calls}
    assert headers["api.vulncheck.com"]["authorization"] == "Bearer vc-SECRET"
    assert headers["vulners.com"]["x-api-key"] == "vn-SECRET" and headers["api.attackerkb.com"]["authorization"] == "basic kb-SECRET"
    for c in mock.calls:
        assert "SECRET" not in str(c.url) and b"SECRET" not in c.content
    assert "SECRET" not in json.dumps(outs)


def test_vulncheck_zero_rows_is_found_false(mock, monkeypatch):
    monkeypatch.setenv("VULNCHECK_API_KEY", "k")
    mock.on("api.vulncheck.com", {"data": []})
    assert call(commercial.vulncheck_kev, "CVE-2021-44228")["found"] is False
    assert call(commercial.vulncheck_cpe, "not-a-cpe")["error"]["kind"] == "invalid_input"
