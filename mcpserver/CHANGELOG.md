# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- `cwe_get` and `cwe_hierarchy` accept only numeric CWE IDs before building the request path, and `osv_batch` accepts at most 1000 queries per call
- CVE, GHSA and IP inputs are validated and URL-encoded before they are put in a request path. Previously `ghsa_get` could be made to send `GITHUB_TOKEN` to other GitHub API endpoints, and the Shodan, CIRCL and Nuclei lookups accepted path traversal input

### Fixed
- CVEs that only have a CVSS v3.0 or v4.0 score no longer show a null score (NVD parsing is shared between `nvd/index.ts` and `nvd/cpe.ts`)
- `cve_prioritize` sorts on the unrounded risk score and applies the same exploit multiplier as `cve_enrich`
- `ghsa_search` rejects free-text keywords instead of returning unfiltered results, and matches `ghsa-`/`cve-` in any case
- `nvd_search` validates dates, requires both ends of the range and caps it at 120 days; `nvd_recent` caps `days` at 120
- `osv_batch` splits large inputs into chunks of 1000 and follows `next_page_token`
- CVE IDs are trimmed and upper-cased before cache lookups, so different spellings share one cache entry

### Changed
- Tool results use compact JSON, and long lists are cut: lists of strings (CPEs, links, IDs) to 50 and `references` to 25, with the number left out in a `<name>Omitted` field. Lists of result objects are not cut. For Log4Shell this shrinks `nvd_get`, `shodan_cve` and `cve_enrich` results by about 84% in total (estimated from characters, not measured tokens)
- All outbound requests have a timeout (15s, 90s for the Metasploit download) and retry once on a network error
- NVD requests wait 0.7s instead of 6s when `NVD_API_KEY` is set
- `cve_prioritize` accepts at most 50 CVEs and `cve_trending` returns at most 50
- `shodan_ip_vulns` requires a valid IP address

### Added
- Offline tests for the ID validators and NVD date checks (33 tests in total)
- Test suite (`bun test`, 15 tests) for the CVSS parser, TTL cache and rate limiter, in `test/`
- `bun.lock` committed so installs are pinned and reproducible
- CI now installs with `--frozen-lockfile`, builds, and runs the tests

### Changed
- The server now reports its version from `package.json` (it was hardcoded as `0.1.0` while the package was `0.2.0`)
- Package author, repository, security contact and issue-template links now point to this repository
- Only the English `README.md` is kept; the translated READMEs and the language switcher were removed
- CI uses Bun instead of npm

### Removed
- `.github/FUNDING.yml`
- Translated `README.*.md` files

### Notes
- Original MIT copyright (Orhan Yildirim, 2025) is retained in `LICENSE`; the current maintainer is added below it
- CVSS v4.0 base scores are an approximation, not the official calculator; the tests only check the range


### Added
- **Shodan CVEDB** — `shodan_cve`, `shodan_product`, `shodan_ip_vulns` (zero-auth CVE + IP vulnerability lookup)
- **VulnCheck** — `vulncheck_kev`, `vulncheck_cpe`, `vulncheck_purl` (extended KEV, CPE/PURL search)
- **Vulners** — `vulners_lookup`, `vulners_search` (200+ vulnerability sources)
- **Nuclei Templates** — `nuclei_check` (detect if CVE has a Nuclei detection template)
- **Metasploit** — `msf_check` (detect if CVE has a Metasploit exploit module)
- **NVD CPE** — `cpe_search`, `cpe_match` (CPE dictionary search, CVE-to-CPE mapping)
- **CIRCL** — `circl_cve` (CAPEC mapping, alternative references, impact vectors)
- **AttackerKB** — `attackerkb_assess` (community attacker value + exploitability ratings)
- **ATT&CK** — `cve_to_attack` (CWE-to-MITRE ATT&CK technique mapping)
- **CWE API** — `cwe_get`, `cwe_hierarchy`, `cwe_top25` (full MITRE CWE REST API, 1000+ CWEs)
- CVSS v4.0 support in `cvss_parse` (auto-detects v3.1 vs v4.0, MacroVector scoring)
- Exploit multiplier in risk score (1.5x when Nuclei/MSF module exists)
- Weaponization detection in `cve_enrich` (Shodan + Nuclei + Metasploit signals)
- 11 data source health checks in `cve_list_sources`
- MSF module metadata cache (loaded once, 1hr TTL, indexed by CVE)

### Changed
- Tool count: 23 → 41
- Data sources: 5 → 11 (+ Shodan, VulnCheck, Vulners, Nuclei, Metasploit, CIRCL, AttackerKB, ATT&CK, CWE API)
- `cve_enrich` now queries 8 sources in parallel (was 5)
- Risk formula: `CVSS × EPSS × KEV × Exploit` (was `CVSS × EPSS × KEV`)
- CWE module: API-first with static fallback (was static-only)
- CVSS parser: v3.1 + v4.0 (was v3.1 only)

### Environment Variables
- `VULNCHECK_API_KEY` — Optional. VulnCheck extended KEV, CPE, PURL search
- `VULNERS_API_KEY` — Optional. Vulners vulnerability search across 200+ sources
- `ATTACKERKB_API_KEY` — Optional. AttackerKB community assessments

## [0.1.0] — 2025-03-15

### Added
- Initial release with 23 tools across 5 data sources
- NVD API v2 integration (search, get, recent, product search)
- EPSS exploitation probability scores
- CISA KEV catalog checking and search
- GitHub Advisory Database search
- OSV vulnerability queries (single + batch)
- Exploit PoC search via GitHub repositories
- CWE weakness lookup (40+ embedded entries)
- CVSS v3.1 vector parser with full score calculation
- Meta tools: enrich, prioritize, trending, compare, report
- Rate limiter for NVD API compliance
- TTL cache for NVD results and KEV catalog
- CLI with --help, --list, --tool support
