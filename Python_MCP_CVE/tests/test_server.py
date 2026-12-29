"""The MCP surface: all 41 tools are registered, schemas are right, and results travel as one compact text block."""

import asyncio
import json

import pytest

from conftest import load
from cve_mcp.server import EXPECTED_TOOL_COUNT, build_server
from cve_mcp.tooling import TOOLS

EXPECTED = {
    "nvd_get", "nvd_search", "nvd_recent", "cpe_search", "cpe_match", "cve_by_product",                       # NVD (6)
    "epss_score", "epss_top", "kev_check", "kev_search", "kev_recent",                                       # EPSS, KEV (5)
    "ghsa_search", "ghsa_get", "osv_query", "osv_get", "osv_batch", "exploit_search",                        # GitHub, OSV (6)
    "cve_enrich", "cve_prioritize", "cve_list_sources", "cve_report", "cve_trending", "cve_compare",         # combined (6)
    "cwe_lookup", "cwe_get", "cwe_hierarchy", "cwe_top25", "cve_to_attack", "cvss_parse",                    # CWE, ATT&CK, CVSS (6)
    "shodan_cve", "shodan_product", "shodan_ip_vulns",                                                       # Shodan (3)
    "vulncheck_kev", "vulncheck_cpe", "vulncheck_purl", "vulners_lookup", "vulners_search",                  # keyed (5)
    "nuclei_check", "msf_check", "circl_cve", "attackerkb_assess",                                           # signals (4)
}


def test_all_41_tools_are_registered_with_the_expected_names():
    assert len(EXPECTED) == EXPECTED_TOOL_COUNT == 41
    assert set(TOOLS) == EXPECTED


def test_the_server_lists_every_tool_with_a_description_and_no_output_schema():
    tools = asyncio.run(build_server().list_tools())
    assert {t.name for t in tools} == EXPECTED
    for t in tools:
        assert t.description and len(t.description) > 20, t.name
        assert t.outputSchema is None, f"{t.name} would send results twice"


def test_the_ten_spec_tools_have_the_parameters_the_spec_names():
    schemas = {t.name: t.inputSchema for t in asyncio.run(build_server().list_tools())}
    props = {name: set(s["properties"]) for name, s in schemas.items()}
    required = {name: set(s.get("required", [])) for name, s in schemas.items()}
    assert props["nvd_get"] == {"cve_id"} and required["nvd_get"] == {"cve_id"}
    assert {"keyword", "limit"} <= props["nvd_search"] and schemas["nvd_search"]["properties"]["limit"]["default"] == 20
    assert {"days", "limit"} <= props["nvd_recent"] and schemas["nvd_recent"]["properties"]["days"]["default"] == 7
    assert schemas["nvd_recent"]["properties"]["limit"]["default"] == 50
    assert props["cpe_search"] == {"keyword", "limit"}
    assert props["cpe_match"] == {"cve_id", "limit"} and schemas["cpe_match"]["properties"]["limit"]["default"] == 50
    assert props["cve_by_product"] == {"vendor", "product", "limit"} and required["cve_by_product"] == {"vendor", "product"}
    assert props["epss_score"] == {"cve_id"} and props["kev_check"] == {"cve_id"} and props["cve_enrich"] == {"cve_id"}
    assert props["osv_query"] == {"package", "ecosystem", "version"} and required["osv_query"] == {"package", "ecosystem", "version"}


def text_of(result) -> str:
    content = result[0] if isinstance(result, tuple) else result
    return content[0].text


def test_a_tool_call_returns_one_compact_json_text_block():
    result = asyncio.run(build_server().call_tool("cvss_parse", {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}))
    text = text_of(result)
    assert "\n" not in text and ": " not in text.split('"summary"')[0]  # no pretty-printing
    out = json.loads(text)
    assert out["ok"] and out["data"]["base_score"] == 10.0 and out["source"] == "cvss-local"
    assert not isinstance(result, tuple) or not result[1], "no duplicate structured copy"


def test_a_failing_tool_call_still_returns_a_structured_error_not_an_exception(mock):
    mock.on("services.nvd", status=502)
    text = text_of(asyncio.run(build_server().call_tool("nvd_get", {"cve_id": "CVE-2021-44228"})))
    out = json.loads(text)
    assert out["ok"] is False and out["error"]["http_status"] == 502 and out["error"]["source"] == "nvd"


def test_bad_input_through_the_server_is_a_clear_message(mock):
    text = text_of(asyncio.run(build_server().call_tool("nvd_get", {"cve_id": "'; DROP TABLE cves;--"})))
    out = json.loads(text)
    assert out["ok"] is False and "expected CVE-YYYY-NNNN" in out["error"]["message"] and mock.calls == []


def test_the_tools_are_read_only_no_tool_name_suggests_a_write():
    assert not [n for n in TOOLS if n.split("_")[-1] in {"create", "delete", "update", "post", "set", "write"}]
