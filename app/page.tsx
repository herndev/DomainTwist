"use client";

import { useMemo, useRef, useState } from "react";
import { FUZZER_META, FuzzerId } from "@/lib/fuzz";

type Status = "available" | "taken" | "unknown" | "error" | "pending";
interface Row {
  domain: string;
  fuzzer: FuzzerId;
  status: Status;
  ms?: number;
  display?: string;
}

const ALL_FUZZERS = FUZZER_META.map((f) => f.id);
const DEFAULT_ON: FuzzerId[] = [
  "omission", "repetition", "transposition", "replacement", "insertion",
  "vowel-swap", "homoglyph", "hyphenation", "addition", "tld-swap",
];

export default function Page() {
  const [domain, setDomain] = useState("");
  const [fuzzers, setFuzzers] = useState<Set<FuzzerId>>(new Set(DEFAULT_ON));
  const [extraTlds, setExtraTlds] = useState("");
  const [comboWords, setComboWords] = useState("");
  const [maxResults, setMaxResults] = useState(5000);
  const [method, setMethod] = useState<"hybrid" | "dns" | "rdap">("hybrid");
  const [concurrency, setConcurrency] = useState(24);
  const [autoCheck, setAutoCheck] = useState(true);

  const [rows, setRows] = useState<Row[]>([]);
  const [generating, setGenerating] = useState(false);
  const [checking, setChecking] = useState(false);
  const [checked, setChecked] = useState(0);
  const [err, setErr] = useState("");

  const [statusFilter, setStatusFilter] = useState<"all" | Status>("all");
  const [fuzzFilter, setFuzzFilter] = useState<"all" | FuzzerId>("all");
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<{ key: keyof Row; dir: 1 | -1 }>({ key: "domain", dir: 1 });

  const abortRef = useRef<AbortController | null>(null);

  const toggleFuzzer = (id: FuzzerId) => {
    setFuzzers((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  };

  async function generate() {
    setErr("");
    const d = domain.trim();
    if (!d) { setErr("Enter a domain first."); return; }
    setGenerating(true);
    setRows([]);
    setChecked(0);
    try {
      const res = await fetch("/api/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          domain: d,
          fuzzers: Array.from(fuzzers),
          extraTlds: extraTlds.split(/[\s,]+/).filter(Boolean),
          comboWords: comboWords.split(/[\s,]+/).filter(Boolean),
          maxResults,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "generation failed");
      const newRows: Row[] = data.results.map((r: any) => ({
        domain: r.domain, fuzzer: r.fuzzer, status: "pending" as Status, display: r.display,
      }));
      setRows(newRows);
      setGenerating(false);
      if (autoCheck && newRows.length) runCheck(newRows);
    } catch (e: any) {
      setErr(e?.message || "error");
      setGenerating(false);
    }
  }

  async function runCheck(target?: Row[]) {
    const list = target ?? rows;
    if (!list.length) return;
    abortRef.current?.abort();
    const ac = new AbortController();
    abortRef.current = ac;
    setChecking(true);
    setChecked(0);
    setRows((prev) => prev.map((r) => ({ ...r, status: "pending" as Status })));

    const index = new Map<string, number>();
    list.forEach((r, i) => index.set(r.domain, i));

    try {
      const res = await fetch("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domains: list.map((r) => r.domain), method, concurrency }),
        signal: ac.signal,
      });
      if (!res.body) throw new Error("no stream");
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      let localChecked = 0;
      const pending: Record<string, Status> = {};
      const pendingMs: Record<string, number> = {};
      let flushTimer: any = null;

      const flush = () => {
        flushTimer = null;
        setRows((prev) => {
          const next = [...prev];
          for (const dom in pending) {
            const i = index.get(dom);
            if (i != null) next[i] = { ...next[i], status: pending[dom], ms: pendingMs[dom] };
          }
          return next;
        });
      };

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop() || "";
        for (const line of lines) {
          if (!line.trim()) continue;
          const msg = JSON.parse(line);
          if (msg.type === "result") {
            pending[msg.domain] = msg.status;
            pendingMs[msg.domain] = msg.ms;
            localChecked++;
            if (!flushTimer) flushTimer = setTimeout(flush, 80);
          }
        }
        setChecked(localChecked);
      }
      flush();
      setChecked(localChecked);
    } catch (e: any) {
      if (e?.name !== "AbortError") setErr(e?.message || "check failed");
    } finally {
      setChecking(false);
    }
  }

  function stopCheck() {
    abortRef.current?.abort();
    setChecking(false);
  }

  const counts = useMemo(() => {
    let a = 0, t = 0, u = 0;
    for (const r of rows) {
      if (r.status === "available") a++;
      else if (r.status === "taken") t++;
      else if (r.status === "unknown" || r.status === "error") u++;
    }
    return { a, t, u };
  }, [rows]);

  const filtered = useMemo(() => {
    let out = rows;
    if (statusFilter !== "all") out = out.filter((r) => r.status === statusFilter);
    if (fuzzFilter !== "all") out = out.filter((r) => r.fuzzer === fuzzFilter);
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      out = out.filter((r) => r.domain.includes(q) || (r.display ?? "").includes(q));
    }
    const { key, dir } = sort;
    out = [...out].sort((x, y) => {
      const a = x[key] ?? "", b = y[key] ?? "";
      if (a < b) return -1 * dir;
      if (a > b) return 1 * dir;
      return 0;
    });
    return out;
  }, [rows, statusFilter, fuzzFilter, search, sort]);

  function setSortKey(key: keyof Row) {
    setSort((s) => (s.key === key ? { key, dir: (s.dir * -1) as 1 | -1 } : { key, dir: 1 }));
  }

  function exportCsv() {
    const header = "domain,looks_like,fuzzer,status,ms\n";
    const body = filtered.map((r) => `${r.domain},${r.display ?? ""},${r.fuzzer},${r.status},${r.ms ?? ""}`).join("\n");
    const blob = new Blob([header + body], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${domain.replace(/[^a-z0-9]/gi, "_") || "domains"}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const pct = rows.length ? Math.round((checked / rows.length) * 100) : 0;

  return (
    <div className="wrap">
      <div className="topbar">
        <div className="logo">Domain<span className="tw">Twist</span></div>
        <div className="tagline">Typo &amp; look-alike domain finder for brand protection</div>
        <div className="badge-def">defensive / anti-phishing use</div>
      </div>

      <div className="panel">
        <div className="searchrow">
          <div className="field">
            <span className="pfx">⌕</span>
            <input
              className="domain"
              placeholder="example.com"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && generate()}
              spellCheck={false}
              autoFocus
            />
          </div>
          <button className="btn primary" onClick={generate} disabled={generating}>
            {generating ? <><span className="spinner" /> Generating…</> : "Generate"}
          </button>
          {rows.length > 0 && !checking && (
            <button className="btn" onClick={() => runCheck()}>Re-check availability</button>
          )}
          {checking && <button className="btn ghost" onClick={stopCheck}>Stop</button>}
        </div>
        {err && <div className="note" style={{ color: "var(--red)" }}>{err}</div>}
      </div>

      <div className="cols">
        <div className="panel side">
          <div className="sect">
            <h3>Fuzzers</h3>
            {FUZZER_META.map((f) => (
              <label className="check" key={f.id}>
                <input type="checkbox" checked={fuzzers.has(f.id)} onChange={() => toggleFuzzer(f.id)} />
                <span>
                  <span className="lbl">{f.label}</span><br />
                  <span className="desc">{f.desc}</span>
                </span>
              </label>
            ))}
            <div className="miniactions">
              <button className="linklike" onClick={() => setFuzzers(new Set(ALL_FUZZERS))}>All</button>
              <button className="linklike" onClick={() => setFuzzers(new Set(DEFAULT_ON))}>Default</button>
              <button className="linklike" onClick={() => setFuzzers(new Set())}>None</button>
            </div>
          </div>

          <div className="sect">
            <h3>Advanced</h3>
            <label className="row"><span style={{ flex: 1, fontSize: 12, color: "var(--text-dim)" }}>Extra TLDs</span></label>
            <textarea className="inp" placeholder="io, ai, co, shop" value={extraTlds} onChange={(e) => setExtraTlds(e.target.value)} />
            <label className="row" style={{ marginTop: 10 }}><span style={{ flex: 1, fontSize: 12, color: "var(--text-dim)" }}>Combosquat keywords</span></label>
            <textarea className="inp" placeholder="login, secure, pay" value={comboWords} onChange={(e) => setComboWords(e.target.value)} />
            <div className="row" style={{ marginTop: 10 }}>
              <label>Max results</label>
              <input className="inp" style={{ width: 80 }} type="number" min={100} max={20000} step={100}
                value={maxResults} onChange={(e) => setMaxResults(Number(e.target.value))} />
            </div>
          </div>

          <div className="sect">
            <h3>Settings</h3>
            <div className="row">
              <label>Check method</label>
              <select className="inp" style={{ width: 130 }} value={method} onChange={(e) => setMethod(e.target.value as any)}>
                <option value="hybrid">Hybrid (reliable)</option>
                <option value="dns">DNS (fastest)</option>
                <option value="rdap">RDAP (authoritative)</option>
              </select>
            </div>
            <div className="row">
              <label>Concurrency</label>
              <input className="inp" style={{ width: 80 }} type="number" min={1} max={64}
                value={concurrency} onChange={(e) => setConcurrency(Number(e.target.value))} />
            </div>
            <label className="check" style={{ marginTop: 4 }}>
              <input type="checkbox" checked={autoCheck} onChange={(e) => setAutoCheck(e.target.checked)} />
              <span className="lbl">Auto-check after generating</span>
            </label>
          </div>
        </div>

        <div className="panel">
          <div className="stats">
            <div className="stat"><div className="n">{rows.length}</div><div className="k">Variants</div></div>
            <div className="stat ok"><div className="n">{counts.a}</div><div className="k">Available</div></div>
            <div className="stat no"><div className="n">{counts.t}</div><div className="k">Registered</div></div>
            <div className="stat un"><div className="n">{counts.u}</div><div className="k">Unknown</div></div>
            <div className="stat"><div className="n">{checked}/{rows.length || 0}</div><div className="k">Checked</div></div>
          </div>
          {(checking || (checked > 0 && checked < rows.length)) && (
            <div className="progress" style={{ marginTop: 10, marginBottom: 2 }}><span style={{ width: `${pct}%` }} /></div>
          )}

          <div className="toolbar">
            <input className="inp search" placeholder="Filter domains…" value={search} onChange={(e) => setSearch(e.target.value)} />
            <div className="seg">
              {(["all", "available", "taken", "unknown"] as const).map((s) => (
                <button key={s} className={statusFilter === s ? "on" : ""} onClick={() => setStatusFilter(s as any)}>
                  {s === "all" ? "All" : s === "taken" ? "Registered" : s[0].toUpperCase() + s.slice(1)}
                </button>
              ))}
            </div>
            <select className="inp" style={{ width: 160 }} value={fuzzFilter} onChange={(e) => setFuzzFilter(e.target.value as any)}>
              <option value="all">All fuzzers</option>
              {FUZZER_META.map((f) => <option key={f.id} value={f.id}>{f.label}</option>)}
            </select>
            <button className="btn sm" onClick={exportCsv} disabled={!filtered.length}>Export CSV</button>
          </div>

          <div className="tablewrap">
            {filtered.length === 0 ? (
              <div className="empty">
                <div className="big">{rows.length ? "No matches for the current filters." : "No variants yet."}</div>
                <div>{rows.length ? "Try clearing the search or status filter." : "Enter a domain above and hit Generate."}</div>
              </div>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th onClick={() => setSortKey("domain")}>Domain</th>
                    <th onClick={() => setSortKey("fuzzer")}>Fuzzer</th>
                    <th onClick={() => setSortKey("status")}>Status</th>
                    <th onClick={() => setSortKey("ms")}>Time</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.slice(0, 2000).map((r) => (
                    <tr key={r.domain}>
                      <td className="domain">
                        {r.display ? (
                          <>
                            <span className="look" title="Look-alike: the Unicode domain that visually resembles your search">{r.display}</span>
                            <a className="actual" href={`http://${r.domain}`} target="_blank" rel="noreferrer noopener" title="Actual registrable domain (punycode). Search/register this string.">
                              <span className="albl">actual</span>{r.domain}
                            </a>
                          </>
                        ) : (
                          <a href={`http://${r.domain}`} target="_blank" rel="noreferrer noopener">{r.domain}</a>
                        )}
                      </td>
                      <td><span className="fuzztag">{r.fuzzer}</span></td>
                      <td>
                        <span className={`pill ${r.status}`}>
                          {r.status === "pending" ? "…" : r.status === "taken" ? "registered" : r.status}
                        </span>
                      </td>
                      <td className="ms">{r.ms != null ? `${r.ms}ms` : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          {filtered.length > 2000 && (
            <div className="note">Showing first 2,000 of {filtered.length.toLocaleString()} rows. Narrow the filter or export CSV for the full set.</div>
          )}
          <div className="note">
            <strong>Hybrid</strong> (default) confirms every “available” hit against the RDAP registry, so parked/held domains with no DNS aren’t mis-reported. <strong>DNS</strong> is fastest but can mark registered-but-parked domains as available. Always confirm with a registrar before acting.
          </div>
        </div>
      </div>
    </div>
  );
}
