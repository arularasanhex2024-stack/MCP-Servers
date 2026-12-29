import { safeFetch } from "../utils/http.js";
import type { NVDCVEResponse, NVDVulnerability } from "../types/index.js";
import { RateLimiter } from "../utils/rate-limiter.js";
import { TTLCache } from "../utils/cache.js";
import { normalizeCveId } from "../utils/validate.js";

const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";

// Shared rate limiter: NVD allows ~5 req/30s without a key and ~50 req/30s with one
// Exported so cpe.ts uses the same instance — prevents NVD 429s
export const nvdLimiter = new RateLimiter(process.env.NVD_API_KEY ? 700 : 6000);

// Cache CVE lookups for 10 minutes
const cveCache = new TTLCache<SimpleCVE>(10 * 60 * 1000);

export interface SimpleCVE {
  id: string;
  description: string;
  published: string;
  lastModified: string;
  status: string;
  cvssV3Score: number | null;
  cvssV3Severity: string | null;
  cvssV3Vector: string | null;
  cvssV2Score: number | null;
  cweIds: string[];
  affectedProducts: string[];
  references: { url: string; tags?: string[] }[];
}

export function simplify(v: NVDVulnerability): SimpleCVE {
  const cve = v.cve;

  const enDesc = cve.descriptions.find(d => d.lang === "en");
  const description = enDesc?.value ?? cve.descriptions[0]?.value ?? "";

  // Prefer v3.1, then fall back to v3.0 and v4.0 so older/newer CVEs are not left without a score
  const v3 = cve.metrics.cvssMetricV31?.[0] ?? cve.metrics.cvssMetricV30?.[0] ?? cve.metrics.cvssMetricV40?.[0];
  const v2 = cve.metrics.cvssMetricV2?.[0];

  const cweIds: string[] = [];
  if (cve.weaknesses) {
    for (const w of cve.weaknesses) {
      for (const d of w.description) {
        if (d.value && d.value !== "NVD-CWE-noinfo" && d.value !== "NVD-CWE-Other") {
          cweIds.push(d.value);
        }
      }
    }
  }

  const affectedProducts: string[] = [];
  if (cve.configurations) {
    for (const config of cve.configurations) {
      for (const node of config.nodes) {
        for (const match of node.cpeMatch) {
          if (match.vulnerable) {
            affectedProducts.push(match.criteria);
          }
        }
      }
    }
  }

  return {
    id: cve.id,
    description,
    published: cve.published,
    lastModified: cve.lastModified,
    status: cve.vulnStatus,
    cvssV3Score: v3?.cvssData.baseScore ?? null,
    cvssV3Severity: v3?.cvssData.baseSeverity ?? null,
    cvssV3Vector: v3?.cvssData.vectorString ?? null,
    cvssV2Score: v2?.cvssData.baseScore ?? null,
    cweIds,
    affectedProducts,
    references: cve.references.map(r => ({ url: r.url, tags: r.tags })),
  };
}

export async function nvdSearch(
  args: {
    keyword?: string;
    severity?: string;
    cweId?: string;
    startDate?: string;
    endDate?: string;
    limit?: number;
  },
  apiKey?: string,
): Promise<{ total: number; cves: SimpleCVE[] }> {
  const params = new URLSearchParams();

  if (args.keyword) params.set("keywordSearch", args.keyword);
  if (args.severity) params.set("cvssV3Severity", args.severity.toUpperCase());
  if (args.cweId) params.set("cweId", args.cweId);
  if (args.startDate || args.endDate) {
    // NVD needs both ends of the range, and rejects ranges longer than 120 days
    if (!args.startDate || !args.endDate) throw new Error("startDate and endDate must be provided together");
    const start = new Date(args.startDate);
    const end = new Date(args.endDate);
    if (isNaN(start.getTime()) || isNaN(end.getTime())) throw new Error("startDate/endDate must be valid ISO dates");
    if (end < start) throw new Error("endDate must not be before startDate");
    if (end.getTime() - start.getTime() > 120 * 24 * 60 * 60 * 1000) throw new Error("Date range must be 120 days or less");
    params.set("lastModStartDate", start.toISOString());
    params.set("lastModEndDate", end.toISOString());
  }

  params.set("resultsPerPage", String(Math.min(args.limit ?? 20, 100)));

  const headers: Record<string, string> = {};
  if (apiKey) headers["apiKey"] = apiKey;

  await nvdLimiter.acquire();
  const res = await safeFetch(`${NVD_BASE}?${params}`, { headers });
  if (!res.ok) throw new Error(`NVD API error: ${res.status} ${res.statusText}`);
  const data: NVDCVEResponse = await res.json();

  const cves = data.vulnerabilities.map(v => simplify(v));
  // Cache individual CVEs from search results
  for (const cve of cves) cveCache.set(cve.id, cve);

  return { total: data.totalResults, cves };
}

export async function nvdGet(
  rawCveId: string,
  apiKey?: string,
): Promise<SimpleCVE | null> {
  const cveId = normalizeCveId(rawCveId);
  // Check cache first
  const cached = cveCache.get(cveId);
  if (cached) return cached;

  const params = new URLSearchParams({ cveId });
  const headers: Record<string, string> = {};
  if (apiKey) headers["apiKey"] = apiKey;

  await nvdLimiter.acquire();
  const res = await safeFetch(`${NVD_BASE}?${params}`, { headers });
  if (!res.ok) {
    if (res.status === 404) return null;
    throw new Error(`NVD API error: ${res.status}`);
  }
  const data: NVDCVEResponse = await res.json();
  if (data.vulnerabilities.length === 0) return null;

  const result = simplify(data.vulnerabilities[0]);
  cveCache.set(cveId, result);
  return result;
}

export async function nvdRecent(
  args: {
    days?: number;
    severity?: string;
    limit?: number;
  },
  apiKey?: string,
): Promise<{ total: number; cves: SimpleCVE[] }> {
  const days = Math.min(Math.max(args.days ?? 7, 1), 120);
  const end = new Date();
  const start = new Date(end.getTime() - days * 24 * 60 * 60 * 1000);

  return nvdSearch(
    {
      startDate: start.toISOString(),
      endDate: end.toISOString(),
      severity: args.severity,
      limit: args.limit ?? 20,
    },
    apiKey,
  );
}
