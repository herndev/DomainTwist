// Fast, reliable domain availability checking.
// Two strategies:
//   - "dns":  NS-record lookup (very fast, good signal; NXDOMAIN => available)
//   - "rdap": authoritative registry lookup via rdap.org bootstrap (slower, definitive)
import { promises as dns } from "node:dns";

export type Availability = "available" | "taken" | "unknown" | "error";
export type CheckMethod = "dns" | "rdap" | "hybrid";

export interface CheckResult {
  domain: string;
  status: Availability;
  method: CheckMethod;
  ms: number;
  detail?: string;
}

// Convert a possibly-unicode (homoglyph) domain to ASCII punycode.
function toAscii(domain: string): string {
  try {
    return new URL(`http://${domain}`).hostname;
  } catch {
    return domain;
  }
}

export async function checkDns(domain: string): Promise<CheckResult> {
  const start = Date.now();
  const ascii = toAscii(domain);
  try {
    const ns = await dns.resolveNs(ascii);
    return { domain, status: ns.length > 0 ? "taken" : "available", method: "dns", ms: Date.now() - start };
  } catch (e: any) {
    const code = e?.code;
    if (code === "ENOTFOUND" || code === "NXDOMAIN") {
      return { domain, status: "available", method: "dns", ms: Date.now() - start };
    }
    if (code === "ENODATA" || code === "SERVFAIL") {
      // Zone exists but no NS answer — fall back to an A/AAAA probe.
      try {
        await dns.resolve4(ascii);
        return { domain, status: "taken", method: "dns", ms: Date.now() - start };
      } catch {
        return { domain, status: "unknown", method: "dns", ms: Date.now() - start, detail: code };
      }
    }
    return { domain, status: "error", method: "dns", ms: Date.now() - start, detail: code || "error" };
  }
}

const UA = "DomainTwist/1.0 (+domain availability research)";

// IANA RDAP bootstrap: authoritative map of TLD -> registry RDAP base URL.
// Cached in-process. We query the registry directly instead of the rdap.org
// redirector, which sits behind a Cloudflare challenge that blocks server-side
// fetch. The "no RDAP endpoint" marker lets the hybrid checker fall back.
export const NO_RDAP = "no-rdap-endpoint";
let bootstrapCache: { map: Map<string, string>; at: number } | null = null;
const BOOTSTRAP_TTL = 24 * 60 * 60 * 1000;

async function getRdapBase(tld: string, signal?: AbortSignal): Promise<string | null> {
  const now = Date.now();
  if (!bootstrapCache || now - bootstrapCache.at > BOOTSTRAP_TTL) {
    const res = await fetch("https://data.iana.org/rdap/dns.json", {
      headers: { "User-Agent": UA, Accept: "application/json" },
      signal,
    });
    if (!res.ok) throw new Error(`bootstrap http ${res.status}`);
    const data: { services: [string[], string[]][] } = await res.json();
    const map = new Map<string, string>();
    for (const [tlds, urls] of data.services) {
      const base = urls.find((u) => u.startsWith("https://")) || urls[0];
      if (!base) continue;
      for (const t of tlds) map.set(t.toLowerCase(), base.endsWith("/") ? base : base + "/");
    }
    bootstrapCache = { map, at: now };
  }
  return bootstrapCache.map.get(tld) || null;
}

export async function checkRdap(domain: string, signal?: AbortSignal): Promise<CheckResult> {
  const start = Date.now();
  const ascii = toAscii(domain);
  const tld = ascii.split(".").pop() || "";
  try {
    const base = await getRdapBase(tld, signal);
    if (!base) {
      return { domain, status: "unknown", method: "rdap", ms: Date.now() - start, detail: NO_RDAP };
    }
    const res = await fetch(`${base}domain/${encodeURIComponent(ascii)}`, {
      redirect: "follow",
      headers: { "User-Agent": UA, Accept: "application/rdap+json" },
      signal,
    });
    if (res.status === 404) return { domain, status: "available", method: "rdap", ms: Date.now() - start };
    if (res.ok) return { domain, status: "taken", method: "rdap", ms: Date.now() - start };
    if (res.status === 429)
      return { domain, status: "unknown", method: "rdap", ms: Date.now() - start, detail: "rate-limited" };
    return { domain, status: "unknown", method: "rdap", ms: Date.now() - start, detail: `http ${res.status}` };
  } catch (e: any) {
    if (e?.name === "AbortError") throw e;
    return { domain, status: "error", method: "rdap", ms: Date.now() - start, detail: e?.message || "fetch failed" };
  }
}

export async function checkOne(
  domain: string,
  method: CheckMethod,
  signal?: AbortSignal
): Promise<CheckResult> {
  if (method === "rdap") return checkRdap(domain, signal);
  if (method === "hybrid") return checkHybrid(domain, signal);
  return checkDns(domain);
}

// Hybrid: trust DNS when it finds the domain delegated ("taken" ⇒ NS records
// exist ⇒ definitely registered), but confirm anything DNS can't see with the
// authoritative RDAP registry. This catches registered-but-parked/held domains
// (e.g. "client hold") that have no DNS and would otherwise look available.
export async function checkHybrid(domain: string, signal?: AbortSignal): Promise<CheckResult> {
  const d = await checkDns(domain);
  if (d.status === "taken") return { ...d, method: "hybrid" };

  // DNS said available/unknown/error — verify authoritatively.
  const r = await checkRdap(domain, signal);
  if (r.status === "available" || r.status === "taken") {
    return { ...r, method: "hybrid", ms: d.ms + r.ms };
  }
  // No authoritative RDAP registry for this TLD (e.g. some ccTLDs): DNS is the
  // best source we have, so keep its answer but note it's unconfirmed.
  if (r.detail === NO_RDAP && d.status === "available") {
    return { ...d, method: "hybrid", ms: d.ms + r.ms, detail: "dns-only (no rdap for tld)" };
  }
  // RDAP inconclusive (rate-limited, network error): report "unknown" rather
  // than a DNS guess we know can be wrong.
  return { domain, status: "unknown", method: "hybrid", ms: d.ms + r.ms, detail: r.detail || d.detail };
}

// Bounded-concurrency map that yields results as they complete.
export async function* checkMany(
  domains: string[],
  method: CheckMethod,
  concurrency: number,
  signal?: AbortSignal
): AsyncGenerator<CheckResult> {
  const queue = [...domains];
  const workers: Promise<void>[] = [];
  const out: CheckResult[] = [];
  let resolveNext: (() => void) | null = null;
  let done = 0;

  const notify = () => {
    if (resolveNext) {
      const r = resolveNext;
      resolveNext = null;
      r();
    }
  };

  const worker = async () => {
    while (queue.length) {
      if (signal?.aborted) return;
      const d = queue.shift()!;
      const r = await checkOne(d, method, signal);
      out.push(r);
      done++;
      notify();
    }
  };

  const n = Math.max(1, Math.min(concurrency, 64));
  for (let i = 0; i < n; i++) workers.push(worker());

  let emitted = 0;
  const total = domains.length;
  while (emitted < total) {
    if (signal?.aborted) return;
    if (emitted < out.length) {
      yield out[emitted++];
    } else {
      await new Promise<void>((r) => (resolveNext = r));
    }
  }
  await Promise.all(workers);
  void done;
}
