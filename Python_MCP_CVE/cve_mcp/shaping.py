"""Keep tool output compact: no pretty-printing, long lists cut with an explicit count."""

import json
from typing import Any

STRING_LIST_LIMIT = 50
REFERENCES_LIMIT = 25
STRING_MAX_CHARS = 8000
_NO_TRUNCATE_KEYS = {"markdown"}


def trim(obj: Any, _key: str | None = None) -> Any:
    """Cut long string lists (50) and `references` lists (25), recording `<key>_omitted`.

    Lists of result objects (search hits and so on) are left alone so `limit` keeps its meaning.
    """
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for key, value in obj.items():
            value = trim(value, key)
            limit = REFERENCES_LIMIT if key == "references" else None
            if limit is None and isinstance(value, list) and all(isinstance(x, str) for x in value):
                limit = STRING_LIST_LIMIT
            if limit is not None and isinstance(value, list) and len(value) > limit:
                out[f"{key}_omitted"] = len(value) - limit
                value = value[:limit]
            out[key] = value
        return out
    if isinstance(obj, list):
        return [trim(x, _key) for x in obj]
    if isinstance(obj, str) and _key not in _NO_TRUNCATE_KEYS and len(obj) > STRING_MAX_CHARS:
        return obj[:STRING_MAX_CHARS] + f"...[truncated {len(obj) - STRING_MAX_CHARS} chars]"
    return obj


def dumps(obj: Any) -> str:
    return json.dumps(trim(obj), ensure_ascii=False, separators=(",", ":"), default=str)


def clip(text: str | None, limit: int) -> str | None:
    """Shorten a description for list views."""
    if text is None or len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"
