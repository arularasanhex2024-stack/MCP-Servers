import { describe, expect, test } from "bun:test";
import { json, trimLists, MAX_REFERENCES, MAX_STRING_LIST } from "../src/types/index.js";

const strings = (n: number) => Array.from({ length: n }, (_, i) => `cpe:2.3:a:vendor:product:${i}`);
const objects = (n: number) => Array.from({ length: n }, (_, i) => ({ url: `https://example.com/${i}` }));

describe("trimLists", () => {
  test("cuts long string lists and reports how many were left out", () => {
    const out = trimLists({ affectedProducts: strings(200) }) as any;
    expect(out.affectedProducts).toHaveLength(MAX_STRING_LIST);
    expect(out.affectedProductsOmitted).toBe(200 - MAX_STRING_LIST);
  });

  test("leaves short lists untouched and adds no Omitted key", () => {
    const out = trimLists({ cpes: strings(10) }) as any;
    expect(out.cpes).toHaveLength(10);
    expect("cpesOmitted" in out).toBe(false);
  });

  test("cuts long references lists", () => {
    const out = trimLists({ references: objects(100) }) as any;
    expect(out.references).toHaveLength(MAX_REFERENCES);
    expect(out.referencesOmitted).toBe(100 - MAX_REFERENCES);
  });

  test("does not cut other lists of objects, so a requested limit still works", () => {
    const out = trimLists({ cves: objects(100) }) as any;
    expect(out.cves).toHaveLength(100);
  });

  test("works on nested objects and top-level arrays", () => {
    const out = trimLists({ nvd: { affectedProducts: strings(80) }, rows: [{ cpes: strings(60) }] }) as any;
    expect(out.nvd.affectedProducts).toHaveLength(MAX_STRING_LIST);
    expect(out.rows[0].cpes).toHaveLength(MAX_STRING_LIST);
    expect(out.rows[0].cpesOmitted).toBe(10);
  });

  test("keeps primitives, null and empty lists", () => {
    expect(trimLists({ a: 1, b: null, c: "x", d: [] })).toEqual({ a: 1, b: null, c: "x", d: [] });
  });
});

describe("json", () => {
  test("is compact, not pretty printed", () => {
    const text = json({ a: 1, b: [1, 2] }).content[0].text;
    expect(text).toBe('{"a":1,"b":[1,2]}');
  });
});
