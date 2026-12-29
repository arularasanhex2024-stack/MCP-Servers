"""Shared test helpers: isolated cache/limiter state and a mock HTTP transport (no real network)."""

import asyncio
import json
import pathlib
from typing import Any

import httpx
import pytest

from cve_mcp import cache as cache_mod
from cve_mcp import ratelimit
from cve_mcp.http import http

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
KEY_VARS = ("NVD_API_KEY", "GITHUB_TOKEN", "VULNCHECK_API_KEY", "VULNERS_API_KEY", "ATTACKERKB_API_KEY",
            "CVE_MCP_CACHE_TTL_HOURS")


def load(name: str) -> Any:
    """A saved real upstream response (long lists truncated when it was saved)."""
    text = (FIXTURES / name).read_text(encoding="utf-8")
    return json.loads(text) if name.endswith(".json") else text


def call(tool: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """Run a tool the way an MCP client would and parse its JSON text."""
    return json.loads(asyncio.run(tool(*args, **kwargs)))


def nvd_record(cve_id: str, *, v31: float | None = None, v30: float | None = None, v40: float | None = None,
               status: str = "Analyzed", configurations: list | None = None, published: str = "2024-01-01T00:00:00.000") -> dict:
    """A minimal NVD API 2.0 response for one CVE, shaped like the real one (see fixtures/nvd_cve_2021_44228.json)."""
    metrics: dict[str, list] = {}
    for key, version, score in (("cvssMetricV31", "3.1", v31), ("cvssMetricV30", "3.0", v30), ("cvssMetricV40", "4.0", v40)):
        if score is not None:
            metrics[key] = [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
                "version": version, "vectorString": f"CVSS:{version}/AV:N", "baseScore": score, "baseSeverity": "HIGH"}}]
    cve = {"id": cve_id, "vulnStatus": status, "published": published, "lastModified": published, "metrics": metrics,
           "descriptions": [{"lang": "en", "value": f"Description of {cve_id}"}], "references": [], "weaknesses": []}
    if configurations is not None:
        cve["configurations"] = configurations
    return {"resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "vulnerabilities": [{"cve": cve}]}


def nvd_empty() -> dict:
    return load("nvd_not_found.json")


class Mock:
    """Routes requests by URL substring. The last response of a route repeats; earlier ones are consumed in order."""

    def __init__(self, sleeps: list[float]) -> None:
        self.routes: list[dict[str, Any]] = []
        self.calls: list[httpx.Request] = []
        self.sleeps = sleeps

    def on(self, contains: str, json_body: Any = None, *, status: int = 200, text: str | None = None,
           headers: dict[str, str] | None = None, method: str | None = None) -> "Mock":
        return self.sequence(contains, [(status, json_body, text, headers)], method=method)

    def sequence(self, contains: str, responses: list[tuple[int, Any, str | None, dict[str, str] | None]],
                 *, method: str | None = None) -> "Mock":
        self.routes.append({"contains": contains, "method": method, "queue": list(responses)})
        return self

    def raises(self, contains: str, exc: Exception) -> "Mock":
        self.routes.append({"contains": contains, "method": None, "queue": [exc]})
        return self

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        for route in self.routes:
            if route["contains"] in str(request.url) and route["method"] in (None, request.method):
                queue = route["queue"]
                item = queue.pop(0) if len(queue) > 1 else queue[0]
                if isinstance(item, Exception):
                    raise item
                status, body, text, headers = item
                if text is not None:
                    return httpx.Response(status, text=text, headers=headers)
                if body is None:
                    return httpx.Response(status, content=b"", headers=headers)
                return httpx.Response(status, json=body, headers=headers)
        return httpx.Response(418, text=f"unrouted in test: {request.method} {request.url}")

    def urls(self, contains: str = "") -> list[str]:
        return [str(c.url) for c in self.calls if contains in str(c.url)]


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Every test: no keys in the environment, a throw-away cache file, no rate-limit waits, no real sleeping."""
    for var in KEY_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("CVE_MCP_CACHE_PATH", str(tmp_path / "cache.db"))
    cache_mod.reset_cache()
    ratelimit.reset_limiters()
    monkeypatch.setattr(ratelimit, "ENABLED", False)
    http.configure()
    yield
    http.configure()
    cache_mod.reset_cache()


@pytest.fixture
def mock() -> Mock:
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    m = Mock(sleeps)
    http.configure(transport=httpx.MockTransport(m.handler), sleep=fake_sleep)
    return m
