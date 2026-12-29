"""Per-source token-bucket rate limiting."""

import asyncio
import threading
import time
from typing import Awaitable, Callable

from .config import get_settings

ENABLED = True  # tests switch this off


class TokenBucket:
    """`capacity` tokens, refilled evenly so a full bucket takes `period` seconds to refill."""

    def __init__(self, capacity: float, period: float, *, clock: Callable[[], float] = time.monotonic) -> None:
        if capacity <= 0 or period <= 0:
            raise ValueError("capacity and period must be positive")
        self.capacity = float(capacity)
        self.rate = capacity / period
        self._tokens = float(capacity)
        self._clock = clock
        self._updated = clock()
        self._lock = threading.Lock()

    def try_acquire(self) -> float:
        """Take a token and return 0.0, or return how many seconds until one is available."""
        with self._lock:
            now = self._clock()
            self._tokens = min(self.capacity, self._tokens + (now - self._updated) * self.rate)
            self._updated = now
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return 0.0
            return (1.0 - self._tokens) / self.rate

    async def acquire(self, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        while True:
            wait = self.try_acquire()
            if wait <= 0:
                return
            await sleep(wait)


def limits_for(source: str) -> tuple[float, float]:
    """(capacity, period seconds). Capacity 1 keeps us under NVD's rolling-window limit with no burst."""
    s = get_settings()
    if source == "nvd":
        # NVD: 5 requests / rolling 30 s without a key, 50 with one.
        return (1, 30 / 50) if s.nvd_api_key else (1, 30 / 5)
    if source == "github":
        return (5, 5.0) if s.github_token else (1, 6.0)  # unauthenticated search is 10/min
    if source in ("shodan", "circl"):
        return (2, 2.0)
    return (5, 5.0)


_limiters: dict[tuple[str, float, float], TokenBucket] = {}
_lock = threading.Lock()


def get_limiter(source: str) -> TokenBucket:
    capacity, period = limits_for(source)
    key = (source, capacity, period)
    with _lock:
        bucket = _limiters.get(key)
        if bucket is None:
            bucket = _limiters[key] = TokenBucket(capacity, period)
        return bucket


def reset_limiters() -> None:
    with _lock:
        _limiters.clear()


async def acquire(source: str, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
    if ENABLED:
        await get_limiter(source).acquire(sleep)
