import { describe, expect, test } from "bun:test";
import { TTLCache } from "../src/utils/cache.js";
import { RateLimiter } from "../src/utils/rate-limiter.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("TTLCache", () => {
  test("returns a stored value", () => {
    const c = new TTLCache<string>(1000);
    c.set("a", "1");
    expect(c.get("a")).toBe("1");
    expect(c.has("a")).toBe(true);
  });

  test("returns undefined for a missing key", () => {
    const c = new TTLCache<string>(1000);
    expect(c.get("nope")).toBeUndefined();
    expect(c.has("nope")).toBe(false);
  });

  test("drops entries after the TTL", async () => {
    const c = new TTLCache<string>(30);
    c.set("a", "1");
    await sleep(60);
    expect(c.get("a")).toBeUndefined();
    expect(c.size).toBe(0);
  });

  test("clear empties the cache", () => {
    const c = new TTLCache<number>(1000);
    c.set("a", 1);
    c.set("b", 2);
    expect(c.size).toBe(2);
    c.clear();
    expect(c.size).toBe(0);
  });
});

describe("RateLimiter", () => {
  test("spaces calls by at least the minimum delay", async () => {
    const limiter = new RateLimiter(40);
    const times: number[] = [];
    await Promise.all(
      [0, 1, 2].map(async () => {
        await limiter.acquire();
        times.push(Date.now());
      }),
    );
    expect(times).toHaveLength(3);
    // Timers can fire a hair early, so allow 5 ms of slack.
    expect(times[1] - times[0]).toBeGreaterThanOrEqual(35);
    expect(times[2] - times[1]).toBeGreaterThanOrEqual(35);
  });
});
