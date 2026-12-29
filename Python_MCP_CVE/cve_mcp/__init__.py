"""cve-mcp: a read-only MCP server for CVE and vulnerability data."""

from importlib import metadata as _metadata

try:
    __version__ = _metadata.version("cve-mcp")
except _metadata.PackageNotFoundError:  # running from a source checkout
    __version__ = "0.3.0"
