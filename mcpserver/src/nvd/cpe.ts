import { safeFetch } from "../utils/http.js";
import type { NVDCVEResponse } from "../types/index.js";
import type { SimpleCVE } from "./index.js";
import { nvdLimiter, simplify } from "./index.js";

const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";

export async function searchByProduct(
  args: {
    keyword: string;
    limit?: number;
  },
  apiKey?: string,
): Promise<{ total: number; cves: SimpleCVE[] }> {
  // NVD v2 supports keywordSearch which matches against CPE dictionary entries
  // and vulnerability descriptions
  const params = new URLSearchParams({
    keywordSearch: args.keyword,
    keywordExactMatch: "",
    resultsPerPage: String(Math.min(args.limit ?? 20, 100)),
  });

  const headers: Record<string, string> = {};
  if (apiKey) headers["apiKey"] = apiKey;

  await nvdLimiter.acquire();
  const res = await safeFetch(`${NVD_BASE}?${params}`, { headers });
  if (!res.ok) throw new Error(`NVD API error: ${res.status} ${res.statusText}`);
  const data: NVDCVEResponse = await res.json();

  const cves: SimpleCVE[] = data.vulnerabilities.map(simplify);

  return { total: data.totalResults, cves };
}
