import asyncio

import pytest

from cve_mcp import ratelimit
from cve_mcp.cache import Cache, cached_compute, get_cache, reset_cache


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


# ---- cache ----------------------------------------------------------------------------------------------------

def test_cache_ttl_expiry(tmp_path):
    clock = FakeClock()
    cache = Cache(str(tmp_path / "c.db"), clock=clock)
    cache.set("k", {"a": [1, 2]}, ttl_seconds=60)
    assert cache.get("k") == (True, {"a": [1, 2]})
    clock.now += 59
    assert cache.get("k")[0] is True
    clock.now += 2  # 61 s: expired
    assert cache.get("k") == (False, None)


def test_cache_distinguishes_a_stored_null_from_a_miss(tmp_path):
    cache = Cache(str(tmp_path / "c.db"))
    cache.set("k", None, 60)
    assert cache.get("k") == (True, None)
    assert cache.get("other") == (False, None)


def test_cache_zero_ttl_stores_nothing_and_clear_works(tmp_path):
    cache = Cache(str(tmp_path / "c.db"))
    cache.set("k", 1, 0)
    assert cache.get("k")[0] is False
    cache.set("k", 1, 60)
    cache.clear()
    assert cache.get("k")[0] is False


def test_cache_survives_a_restart(tmp_path):
    path = str(tmp_path / "c.db")
    first = Cache(path)
    first.set("k", "v", 3600)
    first.close()
    assert Cache(path).get("k") == (True, "v")


def test_cache_creates_missing_directories(tmp_path):
    path = tmp_path / "deep" / "er" / "c.db"
    Cache(str(path)).set("k", 1, 60)
    assert path.exists()


def test_unusable_cache_path_falls_back_to_memory(tmp_path, capsys):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    cache = Cache(str(blocker / "sub" / "c.db"))  # a file used as a directory
    cache.set("k", 1, 60)
    assert cache.get("k") == (True, 1)
    assert "using memory only" in capsys.readouterr().err


def test_cached_compute_computes_once():
    calls = []

    async def produce():
        calls.append(1)
        return {"n": len(calls)}

    first = asyncio.run(cached_compute("key", 60, produce))
    second = asyncio.run(cached_compute("key", 60, produce))
    assert first == ({"n": 1}, False) and second == ({"n": 1}, True) and len(calls) == 1


def test_get_cache_uses_env_path(tmp_path, monkeypatch):
    target = tmp_path / "from-env.db"
    monkeypatch.setenv("CVE_MCP_CACHE_PATH", str(target))
    reset_cache()
    get_cache().set("k", 1, 60)
    assert target.exists()


# ---- token bucket ---------------------------------------------------------------------------------------------

def test_bucket_allows_burst_then_refills():
    clock = FakeClock()
    bucket = ratelimit.TokenBucket(capacity=5, period=30, clock=clock)  # NVD without a key: 5 requests / 30 s
    assert [bucket.try_acquire() for _ in range(5)] == [0.0] * 5
    wait = bucket.try_acquire()
    assert wait == pytest.approx(6.0)  # one token every 6 s
    clock.now += 6.0
    assert bucket.try_acquire() == 0.0
    assert bucket.try_acquire() > 0


def test_bucket_never_exceeds_capacity():
    clock = FakeClock()
    bucket = ratelimit.TokenBucket(2, 10, clock=clock)
    clock.now += 1000
    assert [bucket.try_acquire() for _ in range(3)] == [0.0, 0.0, pytest.approx(5.0)]


def test_bucket_rejects_nonsense():
    with pytest.raises(ValueError):
        ratelimit.TokenBucket(0, 10)


def test_async_acquire_waits_for_the_refill():
    clock = FakeClock()
    bucket = ratelimit.TokenBucket(1, 6, clock=clock)
    slept = []

    async def fake_sleep(delay):
        slept.append(delay)
        clock.now += delay

    async def go():
        await bucket.acquire(fake_sleep)
        await bucket.acquire(fake_sleep)

    asyncio.run(go())
    assert slept == [pytest.approx(6.0)]


def test_nvd_limits_follow_the_documented_rates(monkeypatch):
    assert ratelimit.limits_for("nvd") == (1, pytest.approx(6.0))  # 5 per 30 s -> one per 6 s
    monkeypatch.setenv("NVD_API_KEY", "k")
    assert ratelimit.limits_for("nvd") == (1, pytest.approx(0.6))  # 50 per 30 s


def test_limiters_are_per_source():
    assert ratelimit.get_limiter("nvd") is ratelimit.get_limiter("nvd")
    assert ratelimit.get_limiter("nvd") is not ratelimit.get_limiter("epss")


def test_acquire_is_a_noop_when_disabled():
    asyncio.run(ratelimit.acquire("nvd"))
    asyncio.run(ratelimit.acquire("nvd"))  # would have waited 6 s if enabled
