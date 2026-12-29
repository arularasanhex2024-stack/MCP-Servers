import { isIP } from "node:net";

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const GHSA_RE = /^GHSA(-[2-9cfghjmpqrvwx]{4}){3}$/i;

/** Trim and upper-case a CVE ID; throws if it is not a well-formed CVE ID. */
export function normalizeCveId(id: string): string {
  const v = id.trim().toUpperCase();
  if (!CVE_RE.test(v)) throw new Error(`Invalid CVE ID: ${JSON.stringify(id)} (expected CVE-YYYY-NNNN)`);
  return v;
}

/** Returns a normalised GHSA ID (GHSA-xxxx-xxxx-xxxx), or null if it is not one. */
export function parseGhsaId(id: string): string | null {
  const v = id.trim().toLowerCase();
  return GHSA_RE.test(v) ? `GHSA${v.slice(4)}` : null;
}

/** Trim and validate an IPv4/IPv6 address; throws otherwise. */
export function normalizeIp(ip: string): string {
  const v = ip.trim();
  if (!isIP(v)) throw new Error(`Invalid IP address: ${JSON.stringify(ip)}`);
  return v;
}
