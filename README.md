# DomainTwist

**Typo & Look-alike Domain Finder** (v0.1.0)

Find the typo, homoglyph, and look-alike domains that target a brand. Enter one domain and DomainTwist generates hundreds of realistic permutations — missing letters, swapped keys, Unicode look-alikes, extra TLDs, combosquats — then checks each one for availability, fast and reliably, so you can spot phishing infrastructure before it is used against you.

<img src="https://img.shields.io/badge/CODE-BY_HERNDEV-2ea44f?style=for-the-badge&logo=github" alt="HERNDEV">

<div style="display: flex; gap: 10px; flex-wrap: wrap;">
  <img src="assets/1-home.png" width="280"/>
  <img src="assets/2-results.png" width="280"/>
  <img src="assets/3-homoglyph.png" width="280"/>
</div>

---

## Features

### Permutation Engine
- **14 fuzzers**: omission, repetition, transposition, keyboard replacement/insertion, vowel-swap, bitsquatting, homoglyph, hyphenation, character addition, subdomain, TLD-swap, combosquatting, and plural
- **Homoglyph / IDN detection**: Unicode look-alikes (e.g. `clɑude.com`) are generated and shown next to their real registrable `xn--` punycode form, so you see both the spoof and the string to actually search
- **Extra TLDs**: expand beyond the built-in ~45 TLDs with your own list
- **Combosquat keywords**: prepend/append words like `login`, `secure`, `pay` to catch `brand-login.com`-style domains
- **Smart handling**: public-suffix aware (`co.uk`, `com.au`…), de-duplicated on the canonical registrable identity, with a configurable result cap

### Availability Checking
- **Hybrid method (default)**: trusts a fast DNS lookup when a domain is clearly registered, then confirms every "available" hit against the authoritative RDAP registry — so parked or on-hold domains with no DNS are never mis-reported as free
- **DNS method**: fastest, NS-record based, for quick sweeps
- **RDAP method**: authoritative registry data via the official IANA bootstrap, queried directly per-TLD
- **Streaming results**: checks run with bounded concurrency and stream back live (NDJSON) as each domain resolves, with per-domain response times

### Filters & Settings
- Live status tiles (variants, available, registered, unknown, checked) and a progress bar
- Filter by availability status, by fuzzer, or free-text search across both the real and look-alike form
- Sortable columns and a tunable concurrency setting (1–64)
- Toggle any fuzzer on/off, with All / Default / None presets

### Export
- One-click **CSV export** of the current view, including the registrable domain, its look-alike form, fuzzer, status, and response time

---

## Access

Run it locally with Docker:

```bash
docker compose up -d --build
```

Then open [http://localhost:3177](http://localhost:3177).
<br>Or run the dev server directly with `npm install && npm run dev`.

---

## Usage

1. **Enter a domain**: type the brand domain you want to protect (e.g. `example.com`) and hit **Generate**.
2. **Review the variants**: hundreds of permutations appear instantly, grouped by fuzzer, and availability checking starts automatically.
3. **Read the results**: `available`, `registered`, or `unknown` is shown per domain; homoglyph rows show the look-alike plus its `ACTUAL` punycode form.
4. **Tune the scan**: open the sidebar to toggle fuzzers, add extra TLDs or combosquat keywords, and set the max result count.
5. **Pick a check method**: `Hybrid` (reliable), `DNS` (fastest), or `RDAP` (authoritative), plus a concurrency setting.
6. **Filter and export**: narrow by status, fuzzer, or text, then export the current view to CSV.

---

## Tech

- **Next.js** (App Router, Node runtime) + **React** + **TypeScript**
- Permutation engine and availability checker in plain Node — no external API keys required
- Containerized with a multi-stage **Docker** build (Next.js standalone output)

---

> **Status:** Actively developed. Licensed under [MIT](LICENSE) — see the license file for details.
