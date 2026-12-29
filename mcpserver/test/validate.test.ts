import { describe, expect, test } from "bun:test";
import { normalizeCveId, normalizeIp, parseGhsaId } from "../src/utils/validate.js";
import { ghsaGet, ghsaSearch } from "../src/ghsa/index.js";
import { nvdGet, nvdSearch } from "../src/nvd/index.js";
import { shodanCVE, shodanIpVulns } from "../src/shodan/index.js";
import { nucleiCheck } from "../src/nuclei/index.js";
import { cweGet, cweHierarchy } from "../src/cwe/index.js";

describe("normalizeCveId", () => {
  test("trims and upper-cases", () => {
    expect(normalizeCveId("  cve-2021-44228 ")).toBe("CVE-2021-44228");
  });

  for (const bad of ["x/../cves?product=y", "CVE-2021-1/../../../x", "CVE-21-1", "", "GHSA-xxxx"]) {
    test(`rejects ${JSON.stringify(bad)}`, () => {
      expect(() => normalizeCveId(bad)).toThrow(/Invalid CVE ID/);
    });
  }
});

describe("parseGhsaId", () => {
  test("accepts a real GHSA id in any case", () => {
    expect(parseGhsaId("GHSA-jfh8-c2jp-5v3q")).toBe("GHSA-jfh8-c2jp-5v3q");
    expect(parseGhsaId(" ghsa-jfh8-c2jp-5v3q ")).toBe("GHSA-jfh8-c2jp-5v3q");
  });

  test("rejects path traversal", () => {
    expect(parseGhsaId("GHSA-x/../../user")).toBeNull();
  });
});

describe("normalizeIp", () => {
  test("accepts IPv4 and IPv6", () => {
    expect(normalizeIp("8.8.8.8")).toBe("8.8.8.8");
    expect(normalizeIp("2001:4860:4860::8888")).toBe("2001:4860:4860::8888");
  });

  test("rejects non-IP input", () => {
    expect(() => normalizeIp("../cves")).toThrow(/Invalid IP/);
  });
});

// These all fail validation before any network request is made.
describe("inputs are rejected before a request is sent", () => {
  test("ghsaGet with a traversal id", async () => {
    await expect(ghsaGet("GHSA-x/../../user", "token")).rejects.toThrow(/Invalid CVE ID/);
  });
  test("ghsaSearch with a free-text keyword", async () => {
    await expect(ghsaSearch({ keyword: "log4j" })).rejects.toThrow(/GHSA ID/);
  });
  test("shodanCVE and shodanIpVulns", async () => {
    await expect(shodanCVE("x/../cves?product=y")).rejects.toThrow(/Invalid CVE ID/);
    await expect(shodanIpVulns("../cves")).rejects.toThrow(/Invalid IP/);
  });
  test("nvdGet", async () => {
    await expect(nvdGet("not-a-cve")).rejects.toThrow(/Invalid CVE ID/);
  });
  test("nucleiCheck returns no template without a request", async () => {
    const r = await nucleiCheck("CVE-2021-1/../../../x");
    expect(r.hasTemplate).toBe(false);
  });
});

describe("CWE ids", () => {
  for (const bad of ["../cwe/top25", "79/../../x", "CWE-abc", "123456"]) {
    test(`cweGet and cweHierarchy reject ${JSON.stringify(bad)}`, async () => {
      await expect(cweGet(bad)).rejects.toThrow(/Invalid CWE ID/);
      await expect(cweHierarchy(bad)).rejects.toThrow(/Invalid CWE ID/);
    });
  }
});

describe("nvdSearch date checks", () => {
  test("needs both dates", async () => {
    await expect(nvdSearch({ startDate: "2024-01-01" })).rejects.toThrow(/together/);
  });
  test("rejects invalid dates", async () => {
    await expect(nvdSearch({ startDate: "last week", endDate: "2024-01-01" })).rejects.toThrow(/valid ISO/);
  });
  test("rejects ranges over 120 days", async () => {
    await expect(nvdSearch({ startDate: "2024-01-01", endDate: "2024-12-31" })).rejects.toThrow(/120 days/);
  });
});
