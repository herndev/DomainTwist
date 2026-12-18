// Domain permutation engine for typosquatting / brand-protection detection.
// Inspired by the algorithms used in dnstwist and similar defensive tooling.

export type FuzzerId =
  | "omission"
  | "repetition"
  | "transposition"
  | "replacement"
  | "insertion"
  | "vowel-swap"
  | "bitsquatting"
  | "homoglyph"
  | "hyphenation"
  | "addition"
  | "subdomain"
  | "tld-swap"
  | "combo"
  | "plural";

export interface FuzzResult {
  // The registrable, ASCII/punycode form (what you search at a registrar and
  // what availability is checked against).
  domain: string;
  fuzzer: FuzzerId;
  // For IDN/homoglyph variants, the human-readable Unicode look-alike.
  // Present only when it differs from `domain`.
  display?: string;
}

export interface FuzzOptions {
  fuzzers?: FuzzerId[];
  extraTlds?: string[];
  comboWords?: string[];
  maxResults?: number;
}

const KEYBOARD: Record<string, string> = {
  q: "wa", w: "qeas", e: "wrsd", r: "etdf", t: "rygf", y: "tuhg",
  u: "yijh", i: "uokj", o: "iplk", p: "ol",
  a: "qwsz", s: "awedxz", d: "serfcx", f: "drtgvc", g: "ftyhbv",
  h: "gyujnb", j: "huikmn", k: "jiolm", l: "kop",
  z: "asx", x: "zsdc", c: "xdfv", v: "cfgb", b: "vghn", n: "bhjm", m: "njk",
  "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t",
  "6": "57y", "7": "68u", "8": "79i", "9": "80o", "0": "9p",
};

const HOMOGLYPHS: Record<string, string[]> = {
  a: ["à", "á", "â", "ã", "ä", "å", "ą", "ɑ"],
  b: ["d", "lb", "ib", "ʙ", "6"],
  c: ["ç", "ć", "č", "ⅽ"],
  d: ["b", "cl", "dl", "ɗ"],
  e: ["è", "é", "ê", "ë", "ē", "ė", "ę", "ℯ"],
  g: ["q", "9", "ɢ", "ǵ"],
  h: ["lh", "ĥ", "ħ"],
  i: ["1", "l", "í", "ï", "ı", "ɩ"],
  k: ["lk", "ik", "ќ"],
  l: ["1", "i", "ł", "ĺ", "ľ"],
  m: ["n", "nn", "rn", "rr", "ṁ"],
  n: ["m", "r", "ń", "ñ"],
  o: ["0", "ò", "ó", "ô", "õ", "ö", "ø", "օ", "ο"],
  p: ["ρ", "þ", "ƥ"],
  q: ["g", "9"],
  r: ["ŕ", "ř", "ɼ"],
  s: ["5", "ś", "š", "ʂ"],
  t: ["ț", "ţ", "ṫ"],
  u: ["ù", "ú", "û", "ü", "µ", "ʉ"],
  v: ["ν", "ѵ"],
  w: ["vv", "ŵ", "ω", "ѡ"],
  x: ["×", "ҳ"],
  y: ["ý", "ÿ", "ŷ", "ʏ"],
  z: ["ź", "ž", "ż", "2"],
};

const VOWELS = ["a", "e", "i", "o", "u"];

const COMMON_TLDS = [
  "com", "net", "org", "info", "biz", "io", "co", "app", "dev", "xyz",
  "online", "site", "shop", "store", "tech", "cloud", "ai", "me", "us",
  "uk", "de", "cn", "ru", "in", "tv", "cc", "live", "life", "world",
];

const DEFAULT_COMBO = [
  "login", "secure", "account", "verify", "support", "help", "mail",
  "www", "web", "app", "my", "portal", "auth", "signin", "update",
  "online", "pay", "billing", "admin", "service",
];

const ALL: FuzzerId[] = [
  "omission", "repetition", "transposition", "replacement", "insertion",
  "vowel-swap", "bitsquatting", "homoglyph", "hyphenation", "addition",
  "subdomain", "tld-swap", "combo", "plural",
];

// Split a hostname into second-level label and the remaining TLD suffix.
// Handles common multi-part public suffixes (co.uk, com.au, ...).
const MULTI_SUFFIX = new Set([
  "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk",
  "com.au", "net.au", "org.au",
  "co.nz", "co.za", "com.br", "co.jp", "co.in", "com.cn",
]);

export function splitDomain(input: string): { sld: string; tld: string; sub: string } {
  let host = input.trim().toLowerCase();
  host = host.replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
  host = host.replace(/\.$/, "");
  const parts = host.split(".").filter(Boolean);
  if (parts.length < 2) return { sld: host, tld: "", sub: "" };

  const lastTwo = parts.slice(-2).join(".");
  const lastThree = parts.slice(-3).join(".");
  let tldParts = 1;
  if (parts.length >= 3 && MULTI_SUFFIX.has(parts.slice(-2).join("."))) tldParts = 2;

  const tld = parts.slice(parts.length - tldParts).join(".");
  const domainParts = parts.slice(0, parts.length - tldParts);
  const sld = domainParts[domainParts.length - 1];
  const sub = domainParts.slice(0, -1).join(".");
  void lastTwo; void lastThree;
  return { sld, tld, sub };
}

// Convert a (possibly Unicode/IDN) hostname to its ASCII/punycode form via the
// WHATWG URL IDNA pipeline. Returns "" if it can't be represented as a host.
export function asciiForm(host: string): string {
  try {
    const h = new URL("http://" + host).hostname;
    // Reject anything still carrying characters invalid in a DNS hostname
    // (e.g. a stray "!" or "$" that isn't a real homoglyph).
    if (!/^[a-z0-9.-]+$/i.test(h)) return "";
    return h;
  } catch {
    return "";
  }
}

function omission(d: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < d.length; i++) out.push(d.slice(0, i) + d.slice(i + 1));
  return out;
}

function repetition(d: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < d.length; i++) out.push(d.slice(0, i) + d[i] + d.slice(i));
  return out;
}

function transposition(d: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < d.length - 1; i++) {
    if (d[i] === d[i + 1]) continue;
    out.push(d.slice(0, i) + d[i + 1] + d[i] + d.slice(i + 2));
  }
  return out;
}

function replacement(d: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < d.length; i++) {
    const neighbors = KEYBOARD[d[i]] || "";
    for (const c of neighbors) out.push(d.slice(0, i) + c + d.slice(i + 1));
  }
  return out;
}

function insertion(d: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < d.length; i++) {
    const neighbors = KEYBOARD[d[i]] || "";
    for (const c of neighbors) {
      out.push(d.slice(0, i) + c + d.slice(i));
      out.push(d.slice(0, i + 1) + c + d.slice(i + 1));
    }
  }
  return out;
}

function vowelSwap(d: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < d.length; i++) {
    if (!VOWELS.includes(d[i])) continue;
    for (const v of VOWELS) {
      if (v === d[i]) continue;
      out.push(d.slice(0, i) + v + d.slice(i + 1));
    }
  }
  return out;
}

function bitsquatting(d: string): string[] {
  const out: string[] = [];
  const masks = [1, 2, 4, 8, 16, 32, 64, 128];
  for (let i = 0; i < d.length; i++) {
    const code = d.charCodeAt(i);
    for (const m of masks) {
      const b = code ^ m;
      const ch = String.fromCharCode(b);
      if (/[a-z0-9-]/.test(ch) && ch !== d[i]) out.push(d.slice(0, i) + ch + d.slice(i + 1));
    }
  }
  return out;
}

function homoglyph(d: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < d.length; i++) {
    const subs = HOMOGLYPHS[d[i]] || [];
    for (const s of subs) out.push(d.slice(0, i) + s + d.slice(i + 1));
  }
  return out;
}

function hyphenation(d: string): string[] {
  const out: string[] = [];
  for (let i = 1; i < d.length; i++) {
    if (d[i] === "-" || d[i - 1] === "-") continue;
    out.push(d.slice(0, i) + "-" + d.slice(i));
  }
  return out;
}

function addition(d: string): string[] {
  const out: string[] = [];
  for (let c = 97; c <= 122; c++) out.push(d + String.fromCharCode(c));
  for (let n = 0; n <= 9; n++) out.push(d + n);
  return out;
}

function pluralize(d: string): string[] {
  const out = [d + "s"];
  if (!d.endsWith("s")) out.push(d + "es");
  return out;
}

export function fuzz(inputDomain: string, opts: FuzzOptions = {}): FuzzResult[] {
  const { sld, tld, sub } = splitDomain(inputDomain);
  if (!sld || !tld) return [];

  const fuzzers = opts.fuzzers?.length ? opts.fuzzers : ALL;
  const comboWords = opts.comboWords?.length ? opts.comboWords : DEFAULT_COMBO;
  const tldList = Array.from(new Set([...COMMON_TLDS, ...(opts.extraTlds || [])]));

  const seen = new Set<string>();
  const results: FuzzResult[] = [];
  const original = `${sld}.${tld}`;
  seen.add(original);

  const add = (sldVariant: string, tldVariant: string, fuzzer: FuzzerId) => {
    const clean = sldVariant.replace(/^-+|-+$/g, "");
    if (!clean) return;
    const unicode = `${clean}.${tldVariant}`;
    // Canonicalize to the registrable ASCII/punycode form. IDN look-alikes
    // (homoglyphs) become xn--… — that's what you actually register and what
    // we check for availability. Dedupe on this canonical identity.
    const ascii = asciiForm(unicode);
    if (!ascii) return;
    if (seen.has(ascii)) return;
    seen.add(ascii);
    const res: FuzzResult = { domain: ascii, fuzzer };
    if (ascii !== unicode) res.display = unicode;
    results.push(res);
  };

  const run = (f: FuzzerId) => {
    switch (f) {
      case "omission": omission(sld).forEach((v) => add(v, tld, f)); break;
      case "repetition": repetition(sld).forEach((v) => add(v, tld, f)); break;
      case "transposition": transposition(sld).forEach((v) => add(v, tld, f)); break;
      case "replacement": replacement(sld).forEach((v) => add(v, tld, f)); break;
      case "insertion": insertion(sld).forEach((v) => add(v, tld, f)); break;
      case "vowel-swap": vowelSwap(sld).forEach((v) => add(v, tld, f)); break;
      case "bitsquatting": bitsquatting(sld).forEach((v) => add(v, tld, f)); break;
      case "homoglyph": homoglyph(sld).forEach((v) => add(v, tld, f)); break;
      case "hyphenation": hyphenation(sld).forEach((v) => add(v, tld, f)); break;
      case "addition": addition(sld).forEach((v) => add(v, tld, f)); break;
      case "plural": pluralize(sld).forEach((v) => add(v, tld, f)); break;
      case "subdomain": {
        for (let i = 1; i < sld.length; i++) {
          if (sld[i] === "-" || sld[i - 1] === "-") continue;
          add(sld.slice(0, i) + "." + sld.slice(i), tld, f);
        }
        break;
      }
      case "tld-swap": {
        for (const t of tldList) if (t !== tld) add(sld, t, f);
        break;
      }
      case "combo": {
        for (const w of comboWords) {
          add(`${w}-${sld}`, tld, f);
          add(`${sld}-${w}`, tld, f);
          add(`${w}${sld}`, tld, f);
          add(`${sld}${w}`, tld, f);
        }
        break;
      }
    }
  };

  for (const f of fuzzers) run(f);

  const limited = opts.maxResults ? results.slice(0, opts.maxResults) : results;
  void sub;
  return limited;
}

export const FUZZER_META: { id: FuzzerId; label: string; desc: string }[] = [
  { id: "omission", label: "Omission", desc: "Drops a character (gogle.com)" },
  { id: "repetition", label: "Repetition", desc: "Doubles a character (gooogle.com)" },
  { id: "transposition", label: "Transposition", desc: "Swaps adjacent characters (gogole.com)" },
  { id: "replacement", label: "Replacement", desc: "Keyboard-adjacent key (googlr.com)" },
  { id: "insertion", label: "Insertion", desc: "Inserts an adjacent key (googhle.com)" },
  { id: "vowel-swap", label: "Vowel swap", desc: "Swaps vowels (gaagle.com)" },
  { id: "bitsquatting", label: "Bitsquatting", desc: "Single bit-flip errors" },
  { id: "homoglyph", label: "Homoglyph", desc: "Look-alike Unicode chars (gооgle.com)" },
  { id: "hyphenation", label: "Hyphenation", desc: "Inserts a hyphen (goo-gle.com)" },
  { id: "addition", label: "Addition", desc: "Appends a char (googlea.com)" },
  { id: "subdomain", label: "Subdomain", desc: "Inserts a dot (goo.gle.com)" },
  { id: "tld-swap", label: "TLD swap", desc: "Different TLDs (google.net)" },
  { id: "combo", label: "Combosquatting", desc: "Adds keywords (google-login.com)" },
  { id: "plural", label: "Plural", desc: "Pluralizes (googles.com)" },
];
