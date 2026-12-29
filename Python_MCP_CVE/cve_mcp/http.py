"""The one place that talks to the network.

* timeouts on every request
* up to 3 retries on 429 / 5xx / network errors, exponential backoff (honours Retry-After)
* per-source token bucket before each attempt
* successful responses cached in SQLite (errors and not-found are never cached)
* API keys travel in headers or bodies only, and nothing logs query strings or headers
"""

import asyncio
import hashlib
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable

import httpx

from . import ratelimit
from .cache import get_cache
from .config import get_settings

log = logging.getLogger("cve_mcp.http")

USER_AGENT = "cve-mcp/0.3 (read-only CVE lookups)"
MAX_RETRIES = 3
BACKOFF_BASE = 1.0
BACKOFF_CAP = 20.0
RETRY_AFTER_CAP = 30.0
DEFAULT_TIMEOUT = httpx.Timeout(30.0, connect=10.0)


class SourceError(Exception):
    """An upstream lookup failed. Becomes a structured error, never an unhandled exception."""

    def __init__(self, source: str, kind: str, message: str, http_status: int | None = None) -> None:
        super().__init__(message)
        self.source = source
        self.kind = kind
        self.message = message
        self.http_status = http_status


@dataclass
class Resp:
    status: int
    data: Any = None
    from_cache: bool = False
    headers: dict[str, str] = field(default_factory=dict)


def _cache_key(source: str, method: str, url: str, params: Any, body: Any, parse: str) -> str:
    raw = json.dumps([method, url, params, body, parse], sort_keys=True, default=str)
    return f"{source}:{hashlib.sha256(raw.encode()).hexdigest()}"


def _where(url: str) -> str:
    u = httpx.URL(url)
    return f"{u.host}{u.path}"  # never the query string


class Http:
    def __init__(self) -> None:
        self._client: httpx.AsyncClient | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._transport: httpx.AsyncBaseTransport | None = None
        self.sleep: Callable[[float], Awaitable[None]] = asyncio.sleep

    def configure(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        """Swap the transport / sleep function (tests use httpx.MockTransport)."""
        self._client = None
        self._loop = None
        self._transport = transport
        self.sleep = sleep or asyncio.sleep

    async def _get_client(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if self._client is None or self._loop is not loop:
            self._client = httpx.AsyncClient(
                timeout=DEFAULT_TIMEOUT,
                transport=self._transport,
                follow_redirects=True,
                headers={"User-Agent": USER_AGENT},
            )
            self._loop = loop
        return self._client

    async def request(
        self,
        source: str,
        url: str,
        *,
        method: str = "GET",
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
        max_ttl: float | None = None,
        use_cache: bool = True,
        allow_status: Iterable[int] = (404,),
        parse: str = "json",  # json | text | none
        timeout: float | None = None,
        retries: int = MAX_RETRIES,
    ) -> Resp:
        """Fetch `url`. Statuses in `allow_status` come back as Resp (data=None); other 4xx raise SourceError."""
        allowed = frozenset(allow_status)
        ttl = get_settings().cache_ttl_seconds
        if max_ttl is not None:
            ttl = min(ttl, max_ttl)
        key = None
        if use_cache and ttl > 0 and method in ("GET", "POST") and parse != "none":
            key = _cache_key(source, method, url, params, json_body, parse)
            hit, value = get_cache().get(key)
            if hit:
                return Resp(200, value, True)

        attempt = 0
        while True:
            await ratelimit.acquire(source, self.sleep)
            retry_after: float | None = None
            try:
                client = await self._get_client()
                r = await client.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    headers=headers,
                    timeout=timeout if timeout is not None else DEFAULT_TIMEOUT,
                )
            except httpx.TimeoutException:
                err = SourceError(source, "timeout", f"Request to {source} timed out")
            except httpx.HTTPError as exc:
                err = SourceError(source, "network_error", f"{type(exc).__name__} while contacting {source}")
            else:
                status = r.status_code
                log.debug("%s %s -> %s", method, _where(url), status)
                lowered = {k.lower(): v for k, v in r.headers.items()}
                if status in allowed:
                    return Resp(status, None, False, lowered)
                if status < 400:
                    return self._finish(source, r, lowered, parse, key, ttl)
                reason = lowered.get("message")  # NVD explains 403/404s here
                suffix = f" ({reason.strip()[:120]})" if reason else ""
                err = SourceError(source, "http_error", f"{source} returned HTTP {status}{suffix}", status)
                if not (status == 429 or status >= 500):
                    raise err
                try:
                    retry_after = float(lowered["retry-after"])
                except (KeyError, ValueError):
                    retry_after = None
            if attempt >= retries:
                raise err
            delay = min(BACKOFF_CAP, BACKOFF_BASE * (2**attempt))
            if retry_after is not None:
                delay = min(max(delay, retry_after), RETRY_AFTER_CAP)
            await self.sleep(delay)
            attempt += 1

    @staticmethod
    def _finish(source: str, r: httpx.Response, headers: dict[str, str], parse: str, key: str | None, ttl: float) -> Resp:
        data: Any = None
        if parse == "json":
            try:
                data = r.json()
            except ValueError:
                raise SourceError(source, "parse_error", f"{source} returned a response that is not valid JSON", r.status_code)
        elif parse == "text":
            data = r.text
        if key is not None:
            get_cache().set(key, data, ttl)
        return Resp(r.status_code, data, False, headers)


http = Http()
