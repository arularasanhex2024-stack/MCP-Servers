"""One optional live smoke test. It talks to the real NVD, so it only runs when NVD_API_KEY is set."""

import asyncio
import json
import os

import pytest

from cve_mcp.sources import nvd


@pytest.mark.skipif(not os.environ.get("NVD_API_KEY"), reason="set NVD_API_KEY to run the live NVD smoke test")
def test_live_nvd_get_log4shell(monkeypatch, tmp_path):
    # The autouse fixture removed the key and the rate limiter; put both back for the real service.
    from cve_mcp import ratelimit
    monkeypatch.setenv("NVD_API_KEY", _KEY)
    monkeypatch.setattr(ratelimit, "ENABLED", True)
    out = json.loads(asyncio.run(nvd.nvd_get("CVE-2021-44228")))
    assert out["ok"] and out["found"] and out["data"]["id"] == "CVE-2021-44228"
    assert out["data"]["cvss"]["v3_1"]["score"] == 10.0 and out["source"] == "nvd"


_KEY = os.environ.get("NVD_API_KEY", "")
