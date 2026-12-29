"""Retry/backoff, caching, and the not-found vs failed distinction every tool must keep."""

import asyncio
import json
import logging
import re

import httpx
import pytest

from conftest import call, load
from cve_mcp import shaping
from cve_mcp.http import SourceError, http
from cve_mcp.sources import nvd

NVD_URL = "services.nvd.nist.gov/rest/json/cves/2.0"
ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def fetch(url="https://example.test/x", **kw):
    return asyncio.run(http.request("example", url, **kw))


# ---- retries ---------------------------------------------------------------------------------------------------

def test_429_is_retried_with_exponential_backoff_then_succeeds(mock):
    mock.sequence("example.test", [(429, None, None, None), (503, None, None, None), (200, {"ok": 1}, None, None)])
    resp = fetch()
    assert resp.data == {"ok": 1} and len(mock.calls) == 3
    assert mock.sleeps == [1.0, 2.0]


def test_gives_up_after_three_retries_with_status_and_source(mock):
    mock.on("example.test", status=500)
    with pytest.raises(SourceError) as err:
        fetch()
    assert len(mock.calls) == 4  # first try + 3 retries, no more
    assert mock.sleeps == [1.0, 2.0, 4.0]
    assert (err.value.source, err.value.kind, err.value.http_status) == ("example", "http_error", 500)


def test_retry_after_header_is_honoured_and_capped(mock):
    mock.sequence("example.test", [(429, None, None, {"Retry-After": "7"}), (429, None, None, {"Retry-After": "9999"}), (200, {}, None, None)])
    fetch()
    assert mock.sleeps == [7.0, 30.0]


def test_other_4xx_is_not_retried(mock):
    mock.on("example.test", status=400)
    with pytest.raises(SourceError) as err:
        fetch()
    assert len(mock.calls) == 1 and err.value.http_status == 400


def test_404_is_returned_not_raised_so_tools_can_say_not_found(mock):
    mock.on("example.test", status=404)
    resp = fetch()
    assert resp.status == 404 and resp.data is None


def test_network_errors_are_retried_then_reported(mock):
    mock.raises("example.test", httpx.ConnectError("boom"))
    with pytest.raises(SourceError) as err:
        fetch()
    assert err.value.kind == "network_error" and len(mock.calls) == 4
    assert "ConnectError" in err.value.message


def test_timeouts_are_reported_as_timeouts(mock):
    mock.raises("example.test", httpx.ReadTimeout("slow"))
    with pytest.raises(SourceError) as err:
        fetch(retries=0)
    assert err.value.kind == "timeout"


def test_invalid_json_is_a_parse_error(mock):
    mock.on("example.test", text="<html>not json</html>")
    with pytest.raises(SourceError) as err:
        fetch()
    assert err.value.kind == "parse_error"


# ---- cache -----------------------------------------------------------------------------------------------------

def test_success_is_cached_and_flagged(mock):
    mock.on("example.test", {"n": 1})
    first, second = fetch(), fetch()
    assert (first.from_cache, second.from_cache) == (False, True)
    assert second.data == {"n": 1} and len(mock.calls) == 1


def test_errors_and_not_found_are_never_cached(mock):
    mock.sequence("example.test", [(500, None, None, None)] * 4 + [(200, {"fine": True}, None, None)])
    with pytest.raises(SourceError):
        fetch()
    assert fetch().data == {"fine": True}  # a fresh request, not a cached failure
    mock.routes.clear()
    mock.sequence("example.test/other", [(404, None, None, None), (200, {"now": "there"}, None, None)])
    other = "https://example.test/other"
    assert fetch(other).status == 404
    assert fetch(other).data == {"now": "there"}  # the 404 was not remembered


def test_ttl_comes_from_the_environment(mock, monkeypatch):
    monkeypatch.setenv("CVE_MCP_CACHE_TTL_HOURS", "0")
    mock.on("example.test", {"n": 1})
    fetch(), fetch()
    assert len(mock.calls) == 2  # ttl 0 disables caching


def test_max_ttl_caps_the_configured_ttl(mock):
    from cve_mcp.cache import get_cache
    mock.on("example.test", {"n": 1})
    fetch(max_ttl=60)
    row = get_cache()._db.execute("SELECT expires_at - ? FROM cache", (__import__("time").time(),)).fetchone()
    assert 0 < row[0] <= 61


def test_different_params_are_different_cache_entries(mock):
    mock.on("example.test", {"n": 1})
    fetch(params={"q": "a"}), fetch(params={"q": "b"}), fetch(params={"q": "a"})
    assert len(mock.calls) == 2


# ---- keys never leak -------------------------------------------------------------------------------------------

def test_api_keys_stay_in_headers_and_out_of_urls_logs_and_errors(mock, monkeypatch, caplog):
    monkeypatch.setenv("NVD_API_KEY", "SECRET-NVD-KEY-123")
    mock.on(NVD_URL, load("nvd_cve_2021_44228.json"))
    with caplog.at_level(logging.DEBUG, logger="cve_mcp"):
        call(nvd.nvd_get, "CVE-2021-44228")
    request = mock.calls[0]
    assert request.headers["apiKey"] == "SECRET-NVD-KEY-123"
    assert "SECRET" not in str(request.url)
    assert "SECRET" not in caplog.text and "cveId" not in caplog.text  # no keys, no query strings in logs
    mock.routes.clear()
    mock.on(NVD_URL, status=403, headers={"message": "Invalid apiKey."})
    out = call(nvd.nvd_get, "CVE-2021-44229")
    assert out["ok"] is False and "SECRET" not in json.dumps(out)


# ---- the not-found vs failed distinction -----------------------------------------------------------------------

def test_not_found_is_ok_true_found_false_with_a_reason(mock):
    mock.on(NVD_URL, load("nvd_not_found.json"))
    out = call(nvd.nvd_get, "CVE-2099-99999")
    assert out["ok"] is True and out["found"] is False
    assert "no record" in out["reason"] and "error" not in out


def test_failed_lookup_is_ok_false_with_status_and_source_never_found_false(mock):
    mock.on(NVD_URL, status=503)
    out = call(nvd.nvd_get, "CVE-2021-44228")
    assert out["ok"] is False and "found" not in out
    assert out["error"] == {"source": "nvd", "kind": "http_error", "message": "nvd returned HTTP 503", "http_status": 503}


def test_nvd_404_with_message_header_is_an_error_not_a_missing_cve(mock):
    mock.on(NVD_URL, status=404, headers={"message": "Invalid apiKey."})
    out = call(nvd.nvd_get, "CVE-2021-44228")
    assert out["ok"] is False and out["error"]["http_status"] == 404 and "Invalid apiKey" in out["error"]["message"]


def test_invalid_input_is_a_structured_error_and_makes_no_request(mock):
    out = call(nvd.nvd_get, "CVE-2021-44228/../../x")
    assert out["ok"] is False and out["error"]["kind"] == "invalid_input" and out["error"]["source"] == "validation"
    assert mock.calls == []


def test_every_success_has_source_retrieved_at_and_from_cache(mock):
    mock.on(NVD_URL, load("nvd_cve_2021_44228.json"))
    first, second = call(nvd.nvd_get, "CVE-2021-44228"), call(nvd.nvd_get, "cve-2021-44228")
    for out in (first, second):
        assert out["source"] == "nvd" and ISO_UTC.match(out["retrieved_at"])
    assert (first["from_cache"], second["from_cache"]) == (False, True)


def test_no_tool_can_raise_even_when_the_code_inside_crashes(mock, monkeypatch):
    async def boom(*a, **k):
        raise RuntimeError("secret internals")

    monkeypatch.setattr(nvd.http, "request", boom)
    out = call(nvd.nvd_get, "CVE-2021-44228")
    assert out["ok"] is False and out["error"]["kind"] == "internal_error"
    assert "secret internals" not in json.dumps(out)


# ---- compact output --------------------------------------------------------------------------------------------

def test_output_is_compact_json():
    text = shaping.dumps({"a": [1, 2], "b": {"c": "d"}})
    assert text == '{"a":[1,2],"b":{"c":"d"}}'


def test_long_lists_are_cut_with_a_count_and_result_lists_are_not():
    out = shaping.trim({"cpes": [f"c{i}" for i in range(80)], "references": [{"url": str(i)} for i in range(40)],
                        "results": [{"id": i} for i in range(80)]})
    assert len(out["cpes"]) == 50 and out["cpes_omitted"] == 30
    assert len(out["references"]) == 25 and out["references_omitted"] == 15
    assert len(out["results"]) == 80 and "results_omitted" not in out


def test_huge_strings_are_truncated_but_markdown_is_not():
    out = shaping.trim({"description": "x" * 9000, "markdown": "y" * 9000})
    assert len(out["description"]) < 8100 and "truncated" in out["description"]
    assert len(out["markdown"]) == 9000
