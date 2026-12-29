"""Response envelope shared by every tool.

Three outcomes, never mixed up:
  * success    -> ok=True,  found=True,  data=...
  * not found  -> ok=True,  found=False, reason=...   (the lookup worked; nothing matched)
  * failure    -> ok=False, error={source, kind, message, http_status}  (the lookup did not work)
"""

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ErrorInfo(BaseModel):
    source: str
    kind: str  # invalid_input | http_error | timeout | network_error | parse_error | not_configured | internal_error
    message: str
    http_status: int | None = None


class ToolResponse(BaseModel):
    ok: bool
    found: bool | None = None
    source: str
    retrieved_at: str
    from_cache: bool = False
    reason: str | None = None
    note: str | None = None
    data: Any = None
    error: ErrorInfo | None = None

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


def success(source: str, data: Any, *, from_cache: bool = False, note: str | None = None) -> dict[str, Any]:
    return ToolResponse(
        ok=True, found=True, source=source, retrieved_at=utc_now_iso(), from_cache=from_cache, data=data, note=note
    ).to_dict()


def not_found(
    source: str, reason: str, *, from_cache: bool = False, data: Any = None, note: str | None = None
) -> dict[str, Any]:
    return ToolResponse(
        ok=True,
        found=False,
        source=source,
        retrieved_at=utc_now_iso(),
        from_cache=from_cache,
        reason=reason,
        data=data,
        note=note,
    ).to_dict()


def failure(
    source: str, kind: str, message: str, *, http_status: int | None = None
) -> dict[str, Any]:
    return ToolResponse(
        ok=False,
        source=source,
        retrieved_at=utc_now_iso(),
        error=ErrorInfo(source=source, kind=kind, message=message, http_status=http_status),
    ).to_dict()
