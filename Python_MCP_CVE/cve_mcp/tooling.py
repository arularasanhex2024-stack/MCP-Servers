"""Tool registry and the guard that keeps every tool from raising.

Each tool is an async function that returns an envelope dict. `@tool` wraps it so the MCP client
always gets a compact JSON string: invalid input and upstream failures become structured errors.
The undecorated function stays available as `wrapper.raw` for tools that compose other tools.
"""

import functools
import logging
import os
from typing import Any, Awaitable, Callable

from .http import SourceError
from .models import failure
from .shaping import dumps
from .validation import ValidationError

log = logging.getLogger("cve_mcp.tools")

TOOLS: dict[str, Callable[..., Awaitable[str]]] = {}


def tool(fn: Callable[..., Awaitable[dict[str, Any]]]) -> Callable[..., Awaitable[str]]:
    name = fn.__name__

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> str:
        try:
            result = await fn(*args, **kwargs)
        except ValidationError as exc:
            result = failure("validation", "invalid_input", str(exc))
        except SourceError as exc:
            result = failure(exc.source, exc.kind, exc.message, http_status=exc.http_status)
        except Exception as exc:  # last line of defence: never raise to the client
            log.error("tool %s crashed with %s", name, type(exc).__name__, exc_info=bool(os.environ.get("CVE_MCP_DEBUG")))
            result = failure("internal", "internal_error", f"Unexpected {type(exc).__name__} in {name}")
        return dumps(result)

    wrapper.raw = fn  # type: ignore[attr-defined]
    if name in TOOLS:
        raise RuntimeError(f"duplicate tool name {name}")
    TOOLS[name] = wrapper
    return wrapper


async def safe(call: Awaitable[dict[str, Any]]) -> dict[str, Any]:
    """Await a tool's `.raw(...)` coroutine and turn any failure into an error envelope.

    Combined tools use this so one broken source never fails the whole call.
    """
    try:
        return await call
    except ValidationError as exc:
        return failure("validation", "invalid_input", str(exc))
    except SourceError as exc:
        return failure(exc.source, exc.kind, exc.message, http_status=exc.http_status)
    except Exception as exc:
        log.error("source call crashed with %s", type(exc).__name__)
        return failure("internal", "internal_error", f"Unexpected {type(exc).__name__}")
