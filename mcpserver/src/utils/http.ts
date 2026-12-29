const DEFAULT_TIMEOUT_MS = 15_000;

/**
 * fetch with a timeout and one retry on a network error or timeout.
 * HTTP error statuses are returned as-is so callers keep handling them.
 */
export async function safeFetch(
  url: string,
  init: RequestInit = {},
  timeoutMs: number = DEFAULT_TIMEOUT_MS,
): Promise<Response> {
  let lastErr: unknown;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      return await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
    } catch (err) {
      lastErr = err;
    }
  }
  throw new Error(`Request to ${new URL(url).host} failed: ${(lastErr as Error).message}`);
}
