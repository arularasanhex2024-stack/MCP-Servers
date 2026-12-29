import { safeFetch } from "../utils/http.js";
import { normalizeCveId, parseGhsaId } from "../utils/validate.js";
import type { GHSAAdvisory } from "../types/index.js";

const GHSA_BASE = "https://api.github.com/advisories";

function ghHeaders(token?: string): Record<string, string> {
  const h: Record<string, string> = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (token) h["Authorization"] = `Bearer ${token}`;
  return h;
}

export async function ghsaSearch(args: {
  keyword?: string;
  ecosystem?: string;
  severity?: string;
  type?: string;
  limit?: number;
}, token?: string): Promise<GHSAAdvisory[]> {
  const params = new URLSearchParams();

  if (args.keyword) {
    const ghsaId = parseGhsaId(args.keyword);
    if (ghsaId) {
      params.set("ghsa_id", ghsaId);
    } else if (/^CVE-/i.test(args.keyword.trim())) {
      params.set("cve_id", normalizeCveId(args.keyword));
    } else {
      // The REST API has no free-text search; fail loudly instead of returning unfiltered results
      throw new Error("keyword must be a GHSA ID (GHSA-xxxx-xxxx-xxxx) or a CVE ID (CVE-YYYY-NNNN)");
    }
  }

  if (args.ecosystem) params.set("ecosystem", args.ecosystem);
  if (args.severity) params.set("severity", args.severity);
  params.set("type", args.type ?? "reviewed");
  params.set("per_page", String(Math.min(args.limit ?? 20, 100)));

  const res = await safeFetch(`${GHSA_BASE}?${params}`, { headers: ghHeaders(token) });
  if (!res.ok) throw new Error(`GitHub Advisory API error: ${res.status} ${res.statusText}`);
  return await res.json();
}

export async function ghsaGet(id: string, token?: string): Promise<GHSAAdvisory | null> {
  const ghsaId = parseGhsaId(id);
  if (ghsaId) {
    const res = await safeFetch(`${GHSA_BASE}/${encodeURIComponent(ghsaId)}`, { headers: ghHeaders(token) });
    if (!res.ok) {
      if (res.status === 404) return null;
      throw new Error(`GitHub Advisory API error: ${res.status}`);
    }
    return await res.json();
  }

  const params = new URLSearchParams({ cve_id: normalizeCveId(id), per_page: "1" });
  const res = await safeFetch(`${GHSA_BASE}?${params}`, { headers: ghHeaders(token) });
  if (!res.ok) throw new Error(`GitHub Advisory API error: ${res.status}`);
  const advisories: GHSAAdvisory[] = await res.json();
  return advisories.length > 0 ? advisories[0] : null;
}
