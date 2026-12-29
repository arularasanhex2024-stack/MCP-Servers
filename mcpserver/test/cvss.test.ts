import { describe, expect, test } from "bun:test";
import { parseCVSS } from "../src/cvss/index.js";

describe("parseCVSS v3.x", () => {
  // Reference scores are the published NVD base scores for these vectors.
  const cases: Array<[string, string, number, string]> = [
    ["Log4Shell", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "CRITICAL"],
    ["unauthenticated RCE", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL"],
    ["reflected XSS", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "MEDIUM"],
    ["local privilege escalation", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "HIGH"],
  ];

  for (const [name, vector, score, severity] of cases) {
    test(`${name}: ${score} ${severity}`, () => {
      const r = parseCVSS(vector);
      expect(r.version).toBe("3.1");
      expect(r.baseScore).toBe(score);
      expect(r.severity).toBe(severity);
    });
  }

  test("no impact scores 0 and NONE", () => {
    const r = parseCVSS("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N");
    expect(r.baseScore).toBe(0);
    expect(r.severity).toBe("NONE");
  });

  test("lists every metric and writes a summary", () => {
    const r = parseCVSS("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expect(r.metrics).toHaveLength(8);
    expect(r.summary).toContain("remotely exploitable");
    expect(r.summary).toContain("no privileges needed");
  });

  test("incomplete vector gives a null score instead of throwing", () => {
    const r = parseCVSS("CVSS:3.1/AV:N/AC:L");
    expect(r.baseScore).toBeNull();
    expect(r.severity).toBeNull();
  });
});

describe("parseCVSS v4.0", () => {
  test("is detected and reports version 4.0", () => {
    const r = parseCVSS("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N");
    expect(r.version).toBe("4.0");
    expect(r.metrics.length).toBe(11);
  });

  test("score stays within 0-10", () => {
    const r = parseCVSS("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H");
    expect(r.baseScore).not.toBeNull();
    expect(r.baseScore!).toBeGreaterThan(0);
    expect(r.baseScore!).toBeLessThanOrEqual(10);
  });

  test("incomplete vector gives a null score", () => {
    expect(parseCVSS("CVSS:4.0/AV:N/AC:L").baseScore).toBeNull();
  });
});
