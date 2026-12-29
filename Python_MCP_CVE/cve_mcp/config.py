"""Configuration, read from environment variables on every call (never hardcoded)."""

import os
from dataclasses import dataclass

DEFAULT_CACHE_PATH = "./cache/cve_mcp.db"
DEFAULT_TTL_HOURS = 24.0


@dataclass(frozen=True)
class Settings:
    nvd_api_key: str | None
    github_token: str | None
    vulncheck_api_key: str | None
    vulners_api_key: str | None
    attackerkb_api_key: str | None
    cache_path: str
    cache_ttl_seconds: float


def _env(name: str) -> str | None:
    value = os.environ.get(name)
    if value is None:
        return None
    value = value.strip()
    return value or None


def _ttl_hours() -> float:
    raw = _env("CVE_MCP_CACHE_TTL_HOURS")
    if raw is None:
        return DEFAULT_TTL_HOURS
    try:
        hours = float(raw)
    except ValueError:
        return DEFAULT_TTL_HOURS
    if hours != hours or hours < 0:  # NaN or negative
        return DEFAULT_TTL_HOURS
    return hours


def get_settings() -> Settings:
    return Settings(
        nvd_api_key=_env("NVD_API_KEY"),
        github_token=_env("GITHUB_TOKEN"),
        vulncheck_api_key=_env("VULNCHECK_API_KEY"),
        vulners_api_key=_env("VULNERS_API_KEY"),
        attackerkb_api_key=_env("ATTACKERKB_API_KEY"),
        cache_path=_env("CVE_MCP_CACHE_PATH") or DEFAULT_CACHE_PATH,
        cache_ttl_seconds=_ttl_hours() * 3600.0,
    )
