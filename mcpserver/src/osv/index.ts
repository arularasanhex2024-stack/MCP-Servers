import { safeFetch } from "../utils/http.js";
import type { OSVVulnerability, OSVQueryResponse, OSVBatchResponse } from "../types/index.js";

const OSV_BASE = "https://api.osv.dev/v1";

export async function osvQuery(args: {
  package: string;
  version: string;
  ecosystem: string;
}): Promise<OSVVulnerability[]> {
  const res = await safeFetch(`${OSV_BASE}/query`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      package: { name: args.package, ecosystem: args.ecosystem },
      version: args.version,
    }),
  });
  if (!res.ok) throw new Error(`OSV API error: ${res.status}`);
  const data: OSVQueryResponse = await res.json();
  return data.vulns ?? [];
}

export async function osvGet(id: string): Promise<OSVVulnerability | null> {
  const res = await safeFetch(`${OSV_BASE}/vulns/${encodeURIComponent(id)}`);
  if (!res.ok) {
    if (res.status === 404) return null;
    throw new Error(`OSV API error: ${res.status}`);
  }
  return await res.json();
}

const OSV_BATCH_LIMIT = 1000; // max queries per /querybatch request
const OSV_MAX_PAGES = 20; // safety stop when following next_page_token

export async function osvBatch(queries: {
  package: string;
  version: string;
  ecosystem: string;
}[]): Promise<{ package: string; version: string; ecosystem: string; vulns: OSVVulnerability[] }[]> {
  const out = queries.map(q => ({ ...q, vulns: [] as OSVVulnerability[] }));

  for (let start = 0; start < queries.length; start += OSV_BATCH_LIMIT) {
    // Each pending item is a query index plus the page token to resume from (if any)
    let pending: { idx: number; token?: string }[] = queries
      .slice(start, start + OSV_BATCH_LIMIT)
      .map((_, i) => ({ idx: start + i }));

    for (let page = 0; pending.length > 0 && page < OSV_MAX_PAGES; page++) {
      const body = {
        queries: pending.map(p => ({
          package: { name: queries[p.idx].package, ecosystem: queries[p.idx].ecosystem },
          version: queries[p.idx].version,
          ...(p.token ? { page_token: p.token } : {}),
        })),
      };

      const res = await safeFetch(`${OSV_BASE}/querybatch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error(`OSV API error: ${res.status}`);
      const data: OSVBatchResponse = await res.json();

      const next: { idx: number; token?: string }[] = [];
      data.results.forEach((r, i) => {
        out[pending[i].idx].vulns.push(...(r.vulns ?? []));
        if (r.next_page_token) next.push({ idx: pending[i].idx, token: r.next_page_token });
      });
      pending = next;
    }
  }

  return out;
}