import { nvdGet } from "../nvd/index.js";
import { epssScore } from "../epss/index.js";
import { kevCheck } from "../kev/index.js";
import { nucleiCheck } from "../nuclei/index.js";
import { msfCheck } from "../metasploit/index.js";
import type { ToolContext, KEVEntry, MSFModule } from "../types/index.js";

export interface PrioritizedCVE {
  cveId: string;
  cvssScore: number | null;
  cvssSeverity: string | null;
  epssScore: number | null;
  epssPercentile: number | null;
  inKev: boolean;
  riskScore: number;
}

export async function prioritizeCVEs(
  rawCves: string[],
  ctx: ToolContext,
): Promise<PrioritizedCVE[]> {
  // Normalise once so cache keys and lookups agree (trim + upper-case)
  const cves = rawCves.map((c) => c.trim().toUpperCase());

  // Fetch EPSS scores in bulk (comma-separated)
  const [epssResult, kevCatalog, msfResult] = await Promise.allSettled([
    epssScore(cves.join(",")),
    ctx.kevCache(),
    ctx.msfCache(),
  ]);
  const msfModules: MSFModule[] = msfResult.status === "fulfilled" ? msfResult.value : [];

  const epssMap = new Map<string, { score: number; percentile: number }>();
  if (epssResult.status === "fulfilled") {
    for (const entry of epssResult.value) {
      epssMap.set(entry.cve.toUpperCase(), {
        score: parseFloat(entry.epss),
        percentile: parseFloat(entry.percentile),
      });
    }
  }

  let kevSet = new Set<string>();
  if (kevCatalog.status === "fulfilled") {
    const catalog = kevCatalog.value as KEVEntry[];
    const check = kevCheck(catalog, cves);
    kevSet = new Set(check.found.map((e) => e.cveID.toUpperCase()));
  }

  // Fetch NVD data for each CVE (sequential to respect rate limits)
  const scored: { item: PrioritizedCVE; raw: number }[] = [];
  for (const cveId of cves) {
    const upper = cveId.toUpperCase();
    let cvssScore: number | null = null;
    let cvssSeverity: string | null = null;

    try {
      const nvd = await nvdGet(cveId, ctx.config.nvdApiKey);
      if (nvd) {
        cvssScore = nvd.cvssV3Score;
        cvssSeverity = nvd.cvssV3Severity;
      }
    } catch {
      // Continue with null CVSS
    }

    const epss = epssMap.get(upper);
    const inKev = kevSet.has(upper);

    // Weaponization signals, same as cve_enrich
    let hasExploit = msfCheck(upper, msfModules).hasModule;
    if (!hasExploit) {
      try {
        hasExploit = (await nucleiCheck(upper, ctx.config.githubToken)).hasTemplate;
      } catch {
        // Nuclei lookup failed, treat as no template
      }
    }

    // Risk score formula (same as cve_enrich): CVSS * EPSS * KEV multiplier * exploit multiplier
    const cvssVal = cvssScore ?? 0;
    const epssVal = epss?.score ?? 0;
    const kevMultiplier = inKev ? 2 : 1;
    const exploitMultiplier = hasExploit ? 1.5 : 1;
    const raw = cvssVal * epssVal * kevMultiplier * exploitMultiplier;
    // Show 4 decimals, but sort on the unrounded value so small scores still order correctly
    const riskScore = Math.round(raw * 10000) / 10000;

    scored.push({
      raw,
      item: {
        cveId: upper,
        cvssScore,
        cvssSeverity,
        epssScore: epss?.score ?? null,
        epssPercentile: epss?.percentile ?? null,
        inKev,
        riskScore,
      },
    });
  }

  // Sort by unrounded risk score, descending
  scored.sort((a, b) => b.raw - a.raw);
  return scored.map((s) => s.item);
}
