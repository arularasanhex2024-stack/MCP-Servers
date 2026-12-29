"""SQLite response cache with a per-entry TTL. The only thing this server ever writes."""

import json
import logging
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

from .config import get_settings

log = logging.getLogger("cve_mcp.cache")


class Cache:
    def __init__(self, path: str, *, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self.path = path
        self._db = self._open(path)

    @staticmethod
    def _open(path: str) -> sqlite3.Connection:
        try:
            if path != ":memory:":
                Path(path).expanduser().parent.mkdir(parents=True, exist_ok=True)
            db = sqlite3.connect(path if path == ":memory:" else str(Path(path).expanduser()),
                                 check_same_thread=False, timeout=5)
        except (OSError, sqlite3.Error) as exc:
            print(f"cve-mcp: cache path {path!r} unusable ({type(exc).__name__}); using memory only", file=sys.stderr)
            db = sqlite3.connect(":memory:", check_same_thread=False)
        db.execute("CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, expires_at REAL NOT NULL)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_cache_expires ON cache (expires_at)")
        db.commit()
        return db

    def get(self, key: str) -> tuple[bool, Any]:
        """Return (hit, value). Expired entries count as a miss."""
        now = self._clock()
        with self._lock:
            row = self._db.execute("SELECT value, expires_at FROM cache WHERE key = ?", (key,)).fetchone()
            if row is None:
                return False, None
            if row[1] <= now:
                self._db.execute("DELETE FROM cache WHERE key = ?", (key,))
                self._db.commit()
                return False, None
        try:
            return True, json.loads(row[0])["v"]
        except (ValueError, KeyError, TypeError):
            return False, None

    def set(self, key: str, value: Any, ttl_seconds: float) -> None:
        if ttl_seconds <= 0:
            return
        now = self._clock()
        payload = json.dumps({"v": value}, default=str)
        with self._lock:
            self._db.execute("DELETE FROM cache WHERE expires_at <= ?", (now,))
            self._db.execute(
                "INSERT OR REPLACE INTO cache (key, value, expires_at) VALUES (?, ?, ?)",
                (key, payload, now + ttl_seconds),
            )
            self._db.commit()

    def clear(self) -> None:
        with self._lock:
            self._db.execute("DELETE FROM cache")
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()


_cache: Cache | None = None


def get_cache() -> Cache:
    global _cache
    if _cache is None:
        _cache = Cache(get_settings().cache_path)
    return _cache


def reset_cache(cache: Cache | None = None) -> None:
    """Replace (or drop) the process-wide cache. Used by tests."""
    global _cache
    if _cache is not None and _cache is not cache:
        try:
            _cache.close()
        except sqlite3.Error:
            pass
    _cache = cache


async def cached_compute(
    key: str, ttl_seconds: float, producer: Callable[[], Awaitable[Any]]
) -> tuple[Any, bool]:
    """Return (value, from_cache), computing and storing the value on a miss."""
    cache = get_cache()
    hit, value = cache.get(key)
    if hit:
        return value, True
    value = await producer()
    cache.set(key, value, ttl_seconds)
    return value, False
