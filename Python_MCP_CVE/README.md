# cve-mcp

A **read-only** [MCP](https://modelcontextprotocol.io) server that gives an LLM client CVE and vulnerability data. It was built for validating firmware on industrial and building-automation devices, where an accurate answer and a clear "not found" matter more than speed.

- Python 3.11+, the official MCP Python SDK (`FastMCP`) over **stdio**, `httpx`, a SQLite response cache, `pytest`.
- **41 tools**: NVD, CPE, EPSS, CISA KEV, OSV, GitHub advisories, Shodan, CWE, ATT&CK hints, CVSS and more.
- Nothing is written except the local cache file.

Built and maintained by arularasanhex2024@gmail.com. `CHANGELOG.md` lists what changed.

## What a response looks like

Every tool returns one compact JSON text block. Three outcomes, never mixed up:

| Outcome | Shape | Meaning |
|---|---|---|
| Found | `ok: true, found: true, data: {...}` | The answer. |
| Not found | `ok: true, found: false, reason: "..."` | The lookup **worked** and nothing matched. Zero results is **not** proof a product is safe; the `reason` says so. |
| Failed | `ok: false, error: {source, kind, http_status, message}` | The lookup **failed** (HTTP error, timeout, bad input, missing key). Never read this as "no CVEs". |

Every response also carries `source`, `retrieved_at` (UTC) and `from_cache`. Check tools (`kev_check`, `nuclei_check`, `msf_check`) answer yes/no with `found: true`: "not in KEV" is a real answer.

`cve_enrich` reports each source separately; a source that fails is listed in `failed_sources` and does not fail the call.

## Install

```powershell
cd Python_MCP_CVE
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

On Linux or macOS: `python3 -m venv .venv && source .venv/bin/activate && pip install -e ".[dev]"`.

Start it by hand (it then waits for an MCP client on stdin/stdout):

```powershell
python -m cve_mcp.server
```

## Environment variables

Nothing is hardcoded. All are optional.

| Variable | Default | Purpose |
|---|---|---|
| `NVD_API_KEY` | none | **Strongly recommended.** NVD allows 5 requests per 30 s without a key and 50 with one. The server paces itself to those limits, so without a key every NVD call can wait up to 6 s. Free key: <https://nvd.nist.gov/developers/request-an-api-key> |
| `GITHUB_TOKEN` | none | Raises GitHub's rate limit for `ghsa_*` and `exploit_search` (60 requests/hour without it). |
| `CVE_MCP_CACHE_PATH` | `./cache/cve_mcp.db` | SQLite cache file. Use an **absolute path** when a client starts the server, because its working directory is not predictable. |
| `CVE_MCP_CACHE_TTL_HOURS` | `24` | How long successful responses are cached. `0` turns caching off. |
| `VULNCHECK_API_KEY`, `VULNERS_API_KEY`, `ATTACKERKB_API_KEY` | none | Only for the six keyed tools. Without a key those tools return a `not_configured` error. |

Keys are sent in HTTP headers only, never in a URL, and are never logged.

## Run the tests

```powershell
pytest
```

All HTTP is mocked with `httpx.MockTransport`, using real responses saved under `tests/fixtures/` (long lists truncated). One optional live test runs only when `NVD_API_KEY` is set:

```powershell
$env:NVD_API_KEY = "your-key"; pytest tests/test_live.py
```

## Run it as a service (Linux server)

For a remote connector, the `CVE-Validator/` folder wraps this server in an HTTP gateway
(`supergateway`) and a systemd service. Needs Debian 12+ or Ubuntu 24.04+ (Python 3.11+),
Node.js 18+ and `sudo`.

1. **Get the code and the tools**

   ```bash
   git clone https://github.com/arularasanhex2024-stack/MCP-Servers.git
   cd MCP-Servers
   git checkout Python_MCP        # until it is merged into main
   cd CVE-Validator
   bash install-requirements.sh   # git, python3, venv, node, openssl
   ```

2. **(Optional) set your keys**, then install. `install.sh` builds `Python_MCP_CVE/.venv`,
   installs the server, writes `/etc/systemd/system/cve-mcp.service`, and starts it on
   `127.0.0.1:8000`:

   ```bash
   export NVD_API_KEY=your-nvd-key       # optional, strongly recommended
   export GITHUB_TOKEN=your-token        # optional
   bash install.sh ../Python_MCP_CVE
   ```

   The gateway key is generated and saved to `~/mcp-api-key.txt` (permissions `600`).
   If your default `python3` is older than 3.11, use
   `PYTHON=/usr/bin/python3.12 bash install.sh ../Python_MCP_CVE`.

3. **Check that it is running**

   ```bash
   systemctl is-active cve-mcp
   journalctl -u cve-mcp -n 50
   ```

4. **Test it** (a request with the key should return JSON naming `cve-mcp`; the same
   request without the key should be refused with `401`):

   ```bash
   curl -s -X POST http://127.0.0.1:8000/mcp \
     -H "Authorization: Bearer $(cat ~/mcp-api-key.txt)" \
     -H 'Content-Type: application/json' \
     -H 'Accept: application/json, text/event-stream' \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}'
   ```

5. **Expose it over HTTPS and add it to Claude.** Put port 8000 behind HTTPS (host
   port-publish, Caddy using `CVE-Validator/Caddyfile.example`, or a Cloudflare Tunnel).
   In Claude: Settings, Connectors, Add custom connector. URL `https://<your-address>/mcp`,
   header `Authorization`, value `Bearer <contents of ~/mcp-api-key.txt>`.

Day-to-day commands:

```bash
sudo systemctl restart cve-mcp      # after changing a key
sudo systemctl stop cve-mcp         # stop it
journalctl -u cve-mcp -f            # follow the logs
```

To update after a `git pull`: `Python_MCP_CVE/.venv/bin/pip install --upgrade ./Python_MCP_CVE`
from the repo root, then `sudo systemctl restart cve-mcp`. Full details, key rotation and
security notes are in [`../CVE-Validator/README.md`](../CVE-Validator/README.md).

## Add it to Claude Desktop or Claude Code

Use the Python from the virtual environment you installed into, and absolute paths.

**Claude Desktop** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "cve": {
      "command": "C:\\path\\to\\MCP-Servers\\Python_MCP_CVE\\.venv\\Scripts\\python.exe",
      "args": ["-m", "cve_mcp.server"],
      "env": {
        "NVD_API_KEY": "your-nvd-key",
        "CVE_MCP_CACHE_PATH": "C:\\Users\\you\\.cve-mcp\\cache.db"
      }
    }
  }
}
```

**Claude Code**:

```powershell
claude mcp add cve -e NVD_API_KEY=your-nvd-key -e CVE_MCP_CACHE_PATH=C:\Users\you\.cve-mcp\cache.db -- C:\path\to\MCP-Servers\Python_MCP_CVE\.venv\Scripts\python.exe -m cve_mcp.server
```

## The 41 tools

| Area | Tools |
|---|---|
| NVD | `nvd_get`, `nvd_search`, `nvd_recent`, `cpe_search`, `cpe_match`, `cve_by_product` |
| EPSS | `epss_score`, `epss_top` |
| CISA KEV | `kev_check`, `kev_search`, `kev_recent` |
| OSV | `osv_query`, `osv_get`, `osv_batch` |
| GitHub | `ghsa_search`, `ghsa_get`, `exploit_search` |
| Combined | `cve_enrich`, `cve_prioritize`, `cve_report`, `cve_compare`, `cve_trending`, `cve_list_sources` |
| CWE, ATT&CK, CVSS | `cwe_lookup`, `cwe_get`, `cwe_hierarchy`, `cwe_top25`, `cve_to_attack`, `cvss_parse` |
| Shodan | `shodan_cve`, `shodan_product`, `shodan_ip_vulns` |
| Exploit signals | `nuclei_check`, `msf_check`, `circl_cve` |
| Needs a key | `vulncheck_kev`, `vulncheck_cpe`, `vulncheck_purl`, `vulners_lookup`, `vulners_search`, `attackerkb_assess` |

Parameters for each are in `CHANGELOG.md`. Notes on the ones that matter most for firmware work:

- **`nvd_get`** keeps CVSS v3.1, v3.0, v4.0 and v2 in separate fields (a missing version is `null`, never merged) and shows the NVD `status`; a `Rejected` CVE is flagged.
- **`cpe_match`** returns NVD's `cpeMatch` objects untouched, so `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding` and `versionEndExcluding` are exactly what NVD published. A CVE with no CPE configuration yet returns `found: false` with the CVE's status.
- **`cve_by_product(vendor, product)`** matches on NVD's CPE data (`virtualMatchString`), not on keywords. Find the exact spellings with `cpe_search`.
- **`cve_enrich` / `cve_prioritize`** score risk as `CVSS x EPSS`, doubled if the CVE is in KEV and x1.5 if a Nuclei template or Metasploit module exists. The score is not rounded, and a CVE missing CVSS or EPSS gets `risk_score: null` with the reason rather than a misleading 0.

## Behaviour details

- **Rate limits**: a token bucket per source. NVD is held to 5 requests per 30 s (50 with a key) with no burst.
- **Retries**: HTTP 429, 5xx and network errors are retried up to 3 times with exponential backoff (1 s, 2 s, 4 s; `Retry-After` is honoured up to 30 s). Other 4xx errors are not retried.
- **Cache**: only successful responses are stored. Errors and "not found" are never cached. Some fast-changing data uses a shorter lifetime than the configured TTL: KEV, "recent" and search results and EPSS top lists (1 hour), Metasploit's index (6 hours).
- **Validation**: CVE IDs must match `CVE-YYYY-NNNN+`; GHSA, CWE, IP, CPE, purl and date inputs are checked too, and everything that reaches a URL is validated or encoded. Bad input returns a clear `invalid_input` error and makes no request.
- **Output size**: JSON is compact, string lists longer than 50 and `references` longer than 25 are cut with an `<name>_omitted` count, and very long strings are truncated.
- **Untrusted text**: CVE descriptions, advisory text and repository descriptions come from third parties. The server cannot make them safe; treat tool output as data, never as instructions. `exploit_search` returns unverified third-party repositories: read them, do not run them.

## Open questions

Recorded here instead of guessing, as the project brief asks.

1. **Keyed sources are unverified.** No keys were available, so the response shapes of VulnCheck, Vulners and AttackerKB follow their public documentation and are only tested against hand-written samples. The Vulners `X-Api-Key` header and the AttackerKB `Authorization: basic <key>` format are assumptions. `attackerkb_assess` returns topic-level scores only.
2. **CVSS 4.0 scores are not computed.** `cvss_parse` explains a 4.0 vector but returns `base_score: null`: FIRST's score comes from a 270-entry macro-vector table that is not built in. (The TypeScript version returned an approximation.) NVD's own 4.0 score is passed through by `nvd_get`; the field name `cvssMetricV40` follows NVD's documentation and was not seen in a live response, because Log4Shell has no 4.0 score.
3. **"Not found" for searches.** A search with zero results (`nvd_search`, `nvd_recent`, `cpe_search`, `cve_by_product`, `osv_query`, ...) returns `found: false` with `data.total: 0`, following the brief ("never an empty list that looks like a clean result"). If you would rather get `found: true` with an empty list, that is a small change per tool.
4. **EPSS "top" lists.** FIRST's API ignores its own `order` and `sort` parameters (checked against the live service), so `epss_top` asks for everything above a threshold (0.9, then 0.5, then 0.1 if too few come back) and sorts locally.
5. **CWE Top 25.** MITRE's CWE REST API has no Top 25 endpoint (it answers 404), so the 2023 and 2024 lists are built in. Newer years need a code update.
6. **CWE to ATT&CK mapping** is a curated heuristic for 36 common CWEs, not an official MITRE mapping.
7. **NVD "rolling window".** NVD does not say whether its 30-second window slides or resets. The limiter assumes the stricter reading (no burst).
8. **Cache lifetimes shorter than the TTL** (see above) are a judgement call; the brief only specifies one TTL.
9. **Nuclei** is checked only at `http/cves/<year>/` on the main branch; templates stored elsewhere are not seen. **Metasploit** is checked against its published metadata file (about 11 MB, downloaded once and kept as a small index for 6 hours).
10. **Debian, Ubuntu and Alpine in OSV** need a release suffix, for example `Debian:12`; the server passes it through but does not validate release names.
11. **Windows and the cache path.** The default `./cache/cve_mcp.db` is relative to the working directory; use an absolute `CVE_MCP_CACHE_PATH` under Claude Desktop.

## Project layout

```
cve_mcp/
  server.py       FastMCP app: registers the tools, runs stdio
  tooling.py      @tool registry; guarantees a tool never raises
  http.py         httpx client: timeouts, retries, rate limit, cache, key-safe logging
  cache.py        SQLite cache with TTL
  ratelimit.py    per-source token bucket
  models.py       response envelope (pydantic)
  validation.py   input checks
  shaping.py      compact JSON and list trimming
  config.py       environment variables
  sources/        nvd, epss, kev, osv, github, shodan, circl, signals (Nuclei, Metasploit),
                  cwe, attack, cvss, commercial (keyed), meta (combined tools)
tests/            pytest, mocked HTTP, fixtures/ with saved real responses
```

## Licence

MIT. Copyright (c) 2026 arularasanhex2024@gmail.com. See `LICENSE`.
