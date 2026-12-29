# Changelog

## 0.3.0 - Python rewrite

The server was rewritten in Python (FastMCP, httpx, sqlite3, pytest) and the TypeScript implementation was removed. All 41 tools are kept. Start it with `python -m cve_mcp.server`.

### Changed for every tool
- Responses carry `source`, `retrieved_at` (UTC) and `from_cache`.
- Three outcomes: found (`ok: true, found: true`), not found (`ok: true, found: false, reason`), failed (`ok: false, error {source, kind, http_status, message}`). A failed source never looks like "no CVEs", and `cve_enrich` reports each source separately.
- Retries on 429/5xx/network errors (3 times, exponential backoff), a token bucket per source, a SQLite cache (`CVE_MCP_CACHE_PATH`, `CVE_MCP_CACHE_TTL_HOURS`), input validation on every parameter, no keys in URLs or logs.
- Parameters are `snake_case` (`cve_id`, not `cveId`/`cve`).

### Fixed compared with the TypeScript version
- `cpe_match` keeps all four version-range fields (it dropped `versionStartExcluding`) and returns NVD's objects unchanged.
- `nvd_get` keeps CVSS v3.1, v3.0, v4.0 and v2 apart; before, only v3.1 was read, then a merged field.
- `cve_by_product` matches on NVD CPE data instead of keywords.
- `cwe_get` and `cwe_hierarchy` read MITRE's real field names (the old code read names that do not exist, so most details were empty); `cwe_top25` no longer calls an endpoint that does not exist.
- `epss_top` sorts locally: FIRST's API ignores `order`/`sort`, so the old call returned arbitrary CVEs, not the top ones.
- `risk_score` is not rounded and uses the same formula everywhere; a missing input gives `null` with a reason instead of 0.
- `cvss_parse` no longer reports an invented CVSS 4.0 score.
- `cve_enrich` and `cve_prioritize` fetch NVD, EPSS and KEV once per call where possible.

### Tools and parameters
| Tool | Parameters (default) |
|---|---|
| `nvd_get` | `cve_id` |
| `nvd_search` | `keyword`, `limit` (20, max 100), `severity`, `cwe_id`, `start_date` + `end_date` (together, max 120 days) |
| `nvd_recent` | `days` (7, max 120), `limit` (50, max 200), `severity` |
| `cpe_search` | `keyword`, `limit` (20, max 100) |
| `cpe_match` | `cve_id`, `limit` (50, max 500) |
| `cve_by_product` | `vendor`, `product`, `limit` (20, max 100) |
| `epss_score` | `cve_id` (one ID or a comma-separated list, max 50) |
| `epss_top` | `limit` (20, max 100), `min_score` (0) |
| `kev_check` | `cve_id` (one or a comma-separated list) |
| `kev_search` | `query`, `vendor`, `product` (at least one), `limit` (50) |
| `kev_recent` | `days` (30), `limit` (20) |
| `osv_query` | `package`, `ecosystem`, `version` |
| `osv_get` | `id` |
| `osv_batch` | `queries` = list of `{package, ecosystem, version}` (max 1000) |
| `ghsa_search` | `keyword` (a GHSA or CVE ID only), `ecosystem`, `severity`, `limit` (20) |
| `ghsa_get` | `id` (GHSA or CVE) |
| `exploit_search` | `cve_id` |
| `cve_enrich` | `cve_id` |
| `cve_prioritize` | `cves` (list, max 50) |
| `cve_report` | `cves` (list, max 50), `title` |
| `cve_compare` | `cve_id_a`, `cve_id_b` |
| `cve_trending` | `limit` (15, max 50), `min_epss` (0.3) |
| `cve_list_sources` | none |
| `cwe_lookup` | `id` or `query` |
| `cwe_get` | `id` |
| `cwe_hierarchy` | `id` |
| `cwe_top25` | `year` (2024; 2023 and 2024 are built in) |
| `cve_to_attack` | `cwe_ids` (list) |
| `cvss_parse` | `vector` |
| `shodan_cve` | `cve_id` |
| `shodan_product` | `product`, `limit` (20), `is_kev` (false) |
| `shodan_ip_vulns` | `ip` (public addresses only) |
| `nuclei_check` | `cve_id` |
| `msf_check` | `cve_id` |
| `circl_cve` | `cve_id` |
| `vulncheck_kev` | `cve_id` (needs `VULNCHECK_API_KEY`) |
| `vulncheck_cpe` | `cpe` (needs `VULNCHECK_API_KEY`) |
| `vulncheck_purl` | `purl` (needs `VULNCHECK_API_KEY`) |
| `vulners_lookup` | `cve_id` (needs `VULNERS_API_KEY`) |
| `vulners_search` | `query`, `limit` (20), `type` (needs `VULNERS_API_KEY`) |
| `attackerkb_assess` | `cve_id` (needs `ATTACKERKB_API_KEY`) |

### Deployment
`CVE-Validator/` (the systemd and Caddy kit) still targets the TypeScript server and has not been updated for this Python server.

## Earlier (TypeScript, 0.2.0 and before)
See the git history before the Python rewrite.
