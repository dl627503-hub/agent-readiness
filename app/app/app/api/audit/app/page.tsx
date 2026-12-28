"use client";

import { FormEvent, useState } from "react";

type Check = { label: string; points: number; earned: number; passed: boolean };
type Report = {
  origin: string; scannedAt: string; score: number; warnings: string[];
  categories: { name: string; earned: number; max: number; checks: Check[] }[];
  bots: { bot: string; status: string; crawlable: boolean | null; lines: string[] }[];
  llms: Record<string, { present: boolean; validStructure: boolean; headingCount: number; headings: string[] }>;
  jsonLd: { url: string; blocks: number; invalidBlocks: number; productBlocks: string }[];
  catalogSample: unknown[]; productSitemaps: string[];
  probes: { url: string; finalUrl: string; status: number | null; ms: number; bytes: number; contentType: string; truncated: boolean; error: string | null; snippet: string }[];
  fixes: { llmsTxt: string; jsonLd: string | null; notes: string[] };
};

const line = "border-[#1E1E24]";
const pre = `max-h-72 overflow-auto whitespace-pre-wrap break-all border ${line} bg-black p-3 font-mono text-[11px] leading-relaxed text-zinc-400`;
const button = `min-h-11 border ${line} px-4 text-sm text-zinc-200 hover:border-zinc-500 focus-visible:outline focus-visible:outline-1 focus-visible:outline-white disabled:opacity-40`;
const tone = (s: string) => s === "BLOCKED" ? "text-red-400" : s === "ALLOWED" ? "text-emerald-400" : s === "UNVERIFIED" ? "text-amber-400" : "text-zinc-400";

function Drawer({ title, children }: { title: React.ReactNode; children: React.ReactNode }) {
  return (
    <details className={`border-b ${line}`}>
      <summary className="flex min-h-11 cursor-pointer items-center justify-between gap-3 py-2 text-sm">{title}</summary>
      <div className="min-w-0 space-y-2 pb-3">{children}</div>
    </details>
  );
}

export default function Page() {
  const [domain, setDomain] = useState("");
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [tab, setTab] = useState<"txt" | "json">("txt");
  const [copied, setCopied] = useState("");

  async function run(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(""); setReport(null); setCopied("");
    try {
      const res = await fetch("/api/audit", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain }) });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? `Audit failed with HTTP ${res.status}`);
      setReport(data);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const payload = report ? (tab === "txt" ? report.fixes.llmsTxt : report.fixes.jsonLd) : null;

  async function copy() {
    if (!payload) return;
    try { await navigator.clipboard.writeText(payload); setCopied("Copied"); }
    catch { setCopied("Copy was blocked. Select the text instead."); }
  }

  function download() {
    if (!payload) return;
    const url = URL.createObjectURL(new Blob([payload], { type: tab === "txt" ? "text/plain" : "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = tab === "txt" ? "llms.txt" : "product-schema.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="min-h-dvh overflow-x-hidden bg-[#050507] text-zinc-200 tabular-nums">
      <main className="mx-auto w-full max-w-3xl px-4 pb-16 pt-6">
        <h1 className="text-lg font-medium tracking-tight">Agent readiness audit</h1>
        <p className="mt-1 text-sm text-zinc-500">Live HTTP checks of what a store exposes to AI crawlers and shopping agents.</p>

        <form onSubmit={run} className="mt-5 flex">
          <label htmlFor="domain" className="sr-only">Store domain</label>
          <input id="domain" value={domain} onChange={e => setDomain(e.target.value)} placeholder="allbirds.com" inputMode="url" autoCapitalize="none" autoCorrect="off" spellCheck={false} required
            className={`min-h-11 min-w-0 flex-1 border ${line} bg-black px-3 font-mono text-base outline-none focus:border-zinc-500`} />
          <button type="submit" disabled={busy} className={`${button} border-l-0`}>{busy ? "Probing…" : "Run audit"}</button>
        </form>

        <div aria-live="polite">
          {busy && <p className="mt-4 text-sm text-zinc-500">Sending requests. Each one stops after 8 seconds.</p>}
          {error && <p role="alert" className="mt-4 border border-red-900 p-3 text-sm text-red-300">{error}</p>}
        </div>

        {report && (
          <>
            <section className={`mt-6 border-y ${line} py-4`}>
              <div className="flex items-end justify-between gap-4">
                <p className="font-mono text-6xl font-light leading-none">{report.score}<span className="text-lg text-zinc-600">/100</span></p>
                <p className="min-w-0 break-all text-right font-mono text-[11px] text-zinc-500">{report.origin}<br />{new Date(report.scannedAt).toLocaleString()}</p>
              </div>
              {report.warnings.map(w => <p key={w} className="mt-3 text-sm text-amber-400">{w}</p>)}
              <p className="mt-3 text-xs text-zinc-500">This score is a checklist, not a ranking prediction. Major AI providers have not said their crawlers read llms.txt.</p>
            </section>

            <section className="mt-6" aria-label="Score breakdown">
              {report.categories.map(c => (
                <Drawer key={c.name} title={<><span>{c.name}</span><span className="font-mono text-zinc-400">{c.earned}/{c.max}</span></>}>
                  {c.checks.map(x => (
                    <p key={x.label} className="flex justify-between gap-3 text-xs">
                      <span className={x.passed ? "text-zinc-300" : "text-zinc-500"}>{x.passed ? "Pass" : "Fail"}: {x.label}</span>
                      <span className="font-mono">{x.earned}/{x.points}</span>
                    </p>
                  ))}
                </Drawer>
              ))}
            </section>

            <h2 className="mt-8 text-sm font-medium">Crawler access</h2>
            {report.bots.map(b => (
              <Drawer key={b.bot} title={<><span className="font-mono">{b.bot}</span><span className={`font-mono text-xs ${tone(b.status)}`}>{b.status}{b.status === "UNSPECIFIED" && (b.crawlable ? ", open" : ", blocked by *")}</span></>}>
                <pre className={pre}>{b.lines.join("\n") || "No matching directives"}</pre>
              </Drawer>
            ))}
            <p className="mt-2 text-xs text-zinc-500">Google-Extended controls Gemini use of content, not Google Search. Robots rules do not show whether a firewall blocks a bot.</p>

            <h2 className="mt-8 text-sm font-medium">HTTP evidence</h2>
            {report.probes.map(p => (
              <Drawer key={p.url} title={<><span className="min-w-0 truncate font-mono text-xs">{new URL(p.url).pathname}</span><span className="shrink-0 font-mono text-xs"><span className={p.status === 200 ? "text-emerald-400" : "text-amber-400"}>{p.status ?? "ERR"}</span> <span className="text-zinc-500">{p.ms} ms</span></span></>}>
                <p className="break-all font-mono text-[11px] text-zinc-500">{p.finalUrl}<br />{p.bytes.toLocaleString()} bytes{p.truncated ? " (capped)" : ""} {p.contentType}</p>
                <pre className={pre}>{p.error ?? (p.snippet || "Empty body")}</pre>
              </Drawer>
            ))}
            <Drawer title={<span>Parsed schema, catalog and sitemaps</span>}>
              {report.jsonLd.map(j => (
                <div key={j.url} className="space-y-1">
                  <p className="break-all font-mono text-[11px] text-zinc-500">{j.url}: {j.blocks} JSON-LD blocks, {j.invalidBlocks} invalid</p>
                  <pre className={pre}>{j.productBlocks}</pre>
                </div>
              ))}
              <pre className={pre}>{JSON.stringify({ llms: report.llms, catalog: report.catalogSample, productSitemaps: report.productSitemaps }, null, 2)}</pre>
            </Drawer>

            <h2 className="mt-8 text-sm font-medium">Fix files</h2>
            <p className="mt-1 text-xs text-zinc-500">Built from this scan. Review before publishing: prices and stock go stale.</p>
            <div role="tablist" className="mt-3 flex">
              {(["txt", "json"] as const).map(t => (
                <button key={t} role="tab" type="button" aria-selected={tab === t} onClick={() => { setTab(t); setCopied(""); }}
                  className={`${button} flex-1 font-mono ${tab === t ? "bg-zinc-100 !text-black" : ""}`}>{t === "txt" ? "llms.txt" : "JSON-LD"}</button>
              ))}
            </div>
            <pre className={pre}>{payload ?? "No product data was observed, so there is nothing truthful to generate."}</pre>
            {tab === "json" && report.fixes.notes.map(n => <p key={n} className="mt-2 text-xs text-amber-400">{n}</p>)}
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <button type="button" onClick={copy} disabled={!payload} className={button}>Copy</button>
              <button type="button" onClick={download} disabled={!payload} className={button}>Download {tab === "txt" ? ".txt" : ".json"}</button>
              <span role="status" className="text-xs text-zinc-500">{copied}</span>
            </div>
          </>
        )}
      </main>
    </div>
  );
}
