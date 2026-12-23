#!/usr/bin/env node
// PassGEO 2026 Reproducible AI Search & Edge WAF Readiness Benchmark Runner (Node.js >= 18, 0 deps)
import fs from "node:fs/promises";

const WAF_PROBES = [
  { bot: "OAI-SearchBot", ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot" },
  { bot: "PerplexityBot", ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot" },
  { bot: "Claude-SearchBot", ua: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; Claude-SearchBot/1.0; +https://www.anthropic.com" },
];

async function get(url, ua, timeout = 7000) {
  const c = new AbortController();
  const t = setTimeout(() => c.abort(), timeout);
  try {
    const r = await fetch(url, { redirect: "follow", signal: c.signal, headers: { "User-Agent": ua } });
    return { ok: r.ok, status: r.status, ct: (r.headers.get("content-type") || "").toLowerCase(), server: r.headers.get("server") || "Unknown", cf: r.headers.get("cf-mitigated") || "", text: await r.text() };
  } catch { return { ok: false, status: 0, ct: "", server: "Timeout", cf: "", text: "" }; }
  finally { clearTimeout(t); }
}

const csv = (await fs.readFile("results.csv", "utf8")).trim().split(/\r?\n/).slice(1);
const limitArg = process.argv.indexOf("--limit");
const rows = (limitArg !== -1 ? csv.slice(0, Number(process.argv[limitArg + 1])) : csv).map((l) => { const p = l.split(","); return { brand: p[1], domain: p[2], category: p[3] }; });

for (const row of rows) {
  const origin = `https://${row.domain}`;
  const base = await get(origin, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36");
  if (!base.ok) { console.log(`${row.domain} | baseline HTTP ${base.status} (excluded)`); continue; }
  const blocked = [];
  for (const p of WAF_PROBES) {
    const r = await get(origin, p.ua);
    if (r.status === 403 || r.status === 406 || r.status === 429 || r.cf.toLowerCase().includes("challenge")) blocked.push(`${p.bot}:${r.status}`);
  }
  const llms = await get(`${origin}/llms.txt`, "Mozilla/5.0 PassGEO-Benchmark/1.0");
  const llmsState = !llms.ok ? "missing" : llms.ct.includes("text/html") ? "soft_404_html" : "present";
  const hasJsonLd = /application\/ld\+json/i.test(base.text);
  console.log(`${row.domain} | server=${base.server} | wafBlocked=${blocked.join(",") || "none"} | jsonLd=${hasJsonLd} | llms=${llmsState}`);
}
