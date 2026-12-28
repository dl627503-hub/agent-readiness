import { lookup } from "node:dns/promises";
import { request as httpRequest, type IncomingMessage, type RequestOptions } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP, type LookupFunction } from "node:net";
import { pipeline, type Readable } from "node:stream";
import { createBrotliDecompress, createGunzip, createInflate } from "node:zlib";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 30;

const UA = "Mozilla/5.0 (compatible; AgentReadinessAudit/1.0; +site-owner-initiated)";
const TIMEOUT = 8000;
const MAX_BYTES = 3_000_000;
const BOTS = ["GPTBot", "ClaudeBot", "OAI-SearchBot", "PerplexityBot", "Google-Extended"] as const;

/* ---------- rate limit: sliding window per client, held in this server instance's memory ---------- */
const LIMIT = 15;
const WINDOW = 60_000;
const hits = new Map<string, number[]>();

function clientKey(req: Request) {
  // Vercel overwrites these headers, so a caller cannot choose its own value there.
  const ip = (req.headers.get("x-real-ip") ?? req.headers.get("x-forwarded-for")?.split(",")[0] ?? "").trim().toLowerCase();
  if (isIP(ip) !== 6) return ip || "unknown";
  // One IPv6 subscriber usually holds a whole /64, so count the prefix rather than the address.
  const [head, tail] = ip.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const groups = tail === undefined ? left : [...left, ...Array<string>(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right];
  return groups.slice(0, 4).join(":");
}

function retryAfter(key: string) {
  const now = Date.now();
  if (hits.size > 5000) for (const [k, times] of hits) if (now - times[times.length - 1] >= WINDOW) hits.delete(k);
  const recent = (hits.get(key) ?? []).filter(t => now - t < WINDOW);
  const limited = recent.length >= LIMIT;
  if (!limited) recent.push(now);
  hits.set(key, recent);
  return limited ? Math.ceil((recent[0] + WINDOW - now) / 1000) : 0;
}

/* ---------- SSRF guard ---------- */
const blocked4 = new BlockList();
for (const [net, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3]] as const)
  blocked4.addSubnet(net, bits, "ipv4");
// IPv6 is allow-listed to global unicast, which already excludes loopback, link-local, ULA, mapped IPv4 and NAT64.
const global6 = new BlockList();
global6.addSubnet("2000::", 3, "ipv6");
const special6 = new BlockList();
for (const [net, bits] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]] as const)
  special6.addSubnet(net, bits, "ipv6");

function isPublicAddress(address: string) {
  const family = isIP(address);
  if (family === 4) return !blocked4.check(address, "ipv4");
  return family === 6 && global6.check(address, "ipv6") && !special6.check(address, "ipv6");
}

async function resolvePublic(host: string) {
  const addresses = await lookup(host, { all: true });
  if (!addresses.length || addresses.some(a => !isPublicAddress(a.address))) throw new Error("Domain resolves to a non-public address");
  return addresses;
}

function assertAllowedUrl(url: URL) {
  const host = url.hostname;
  if (!/^https?:$/.test(url.protocol) || url.port || url.username || url.password) throw new Error("URL not allowed");
  if (isIP(host) || host.startsWith("[") || !host.includes(".") || /\.(local|internal|localhost|home|lan|arpa)\.?$/i.test(host))
    throw new Error("Only public domain names are allowed");
}

// The socket connects to exactly the addresses validated here. There is no second DNS
// query between the check and the connection, which is what defeats DNS rebinding.
const guardedLookup: LookupFunction = (hostname, options, callback) => {
  resolvePublic(hostname).then(
    addresses => {
      if (options.all) callback(null, addresses);
      else callback(null, addresses[0].address, addresses[0].family);
    },
    (error: NodeJS.ErrnoException) => callback(error, "", 4),
  );
};

function send(url: URL, signal: AbortSignal) {
  return new Promise<IncomingMessage>((resolve, reject) => {
    const options: RequestOptions = {
      agent: false, lookup: guardedLookup, signal,
      headers: { "User-Agent": UA, Accept: "text/html,application/json,text/plain,application/xml;q=0.9,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9", "Accept-Encoding": "gzip, deflate, br" },
    };
    const req = (url.protocol === "https:" ? httpsRequest : httpRequest)(url, options, resolve);
    req.on("error", reject);
    req.end();
  });
}

function decoded(res: IncomingMessage): Readable {
  const encoding = (res.headers["content-encoding"] ?? "").toLowerCase().trim();
  const unzip = encoding === "gzip" ? createGunzip() : encoding === "br" ? createBrotliDecompress() : encoding === "deflate" ? createInflate() : null;
  // pipeline forwards network errors to the returned stream, where the read loop throws them.
  return unzip ? pipeline(res, unzip, () => {}) : res;
}

/* ---------- fetch with per-request deadline, checked redirects, size cap ---------- */
type Probe = {
  url: string; finalUrl: string; status: number | null; ms: number; bytes: number;
  contentType: string; truncated: boolean; error: string | null; snippet: string;
};
type Fetched = Probe & { body: string };

async function probe(target: string): Promise<Fetched> {
  const started = Date.now();
  const signal = AbortSignal.timeout(TIMEOUT);
  const out: Fetched = { url: target, finalUrl: target, status: null, ms: 0, bytes: 0, contentType: "", truncated: false, error: null, snippet: "", body: "" };
  try {
    let url = new URL(target);
    for (let hop = 0; ; hop++) {
      assertAllowedUrl(url);
      const res = await send(url, signal);
      const status = res.statusCode ?? 0;
      const location = res.headers.location;
      if (status >= 300 && status < 400 && location) {
        res.destroy();
        if (hop >= 5) throw new Error("Too many redirects");
        url = new URL(location, url);
        continue;
      }
      out.status = status;
      out.finalUrl = url.href;
      out.contentType = res.headers["content-type"] ?? "";
      const chunks: Buffer[] = [];
      // The cap counts decompressed bytes, so a compression bomb cannot exhaust memory.
      for await (const chunk of decoded(res)) {
        const part = (chunk as Buffer).subarray(0, MAX_BYTES - out.bytes);
        chunks.push(part);
        out.bytes += part.byteLength;
        if (out.bytes >= MAX_BYTES) { out.truncated = true; break; }
      }
      res.destroy();
      out.body = Buffer.concat(chunks).toString("utf8");
      out.snippet = out.body.slice(0, 600);
      break;
    }
  } catch (e) {
    const err = e as Error;
    out.error = signal.aborted ? `Timed out after ${TIMEOUT} ms` : err.message;
  }
  out.ms = Date.now() - started;
  return out;
}

const evidence = ({ body: _body, ...rest }: Fetched): Probe => rest;
const isHtml = (p: Fetched) => /text\/html/i.test(p.contentType) || /^\s*<(!doctype|html)/i.test(p.body);
const ok = (p: Fetched) => p.status === 200 && !p.error;

/* ---------- Probe A: robots.txt (RFC 9309 group and longest-match rules) ---------- */
type BotResult = { bot: string; status: "ALLOWED" | "BLOCKED" | "UNSPECIFIED" | "UNVERIFIED"; crawlable: boolean | null; lines: string[] };

function parseRobots(text: string) {
  const groups: { agents: string[]; rules: { allow: boolean; path: string; line: string }[]; agentLines: string[] }[] = [];
  let current: (typeof groups)[number] | null = null;
  let collectingAgents = false;
  text.split(/\r\n|\r|\n/).forEach((raw, i) => {
    const m = raw.replace(/#.*/, "").match(/^\s*(user-agent|allow|disallow)\s*:\s*(.*?)\s*$/i);
    if (!m) return;
    const key = m[1].toLowerCase();
    const line = `${i + 1}: ${raw.trim()}`;
    if (key === "user-agent") {
      if (!collectingAgents || !current) groups.push((current = { agents: [], rules: [], agentLines: [] }));
      current.agents.push(m[2].toLowerCase());
      current.agentLines.push(line);
      collectingAgents = true;
    } else {
      collectingAgents = false;
      if (current && m[2]) current.rules.push({ allow: key === "allow", path: m[2], line });
    }
  });
  return groups;
}

function rootAllowed(rules: { allow: boolean; path: string }[]) {
  const matches = rules.filter(r => {
    const anchored = r.path.endsWith("$");
    const source = (anchored ? r.path.slice(0, -1) : r.path).split("*").map(s => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*");
    return new RegExp("^" + source + (anchored ? "$" : "")).test("/");
  });
  matches.sort((a, b) => b.path.length - a.path.length || Number(b.allow) - Number(a.allow));
  return matches.length ? matches[0].allow : true;
}

function checkBots(p: Fetched): BotResult[] {
  const missing = !p.error && p.status !== null && p.status >= 400 && p.status < 500 && ![401, 403, 429].includes(p.status);
  if (!missing && (!ok(p) || isHtml(p)))
    return BOTS.map(bot => ({ bot, status: "UNVERIFIED", crawlable: null, lines: [p.error ?? `HTTP ${p.status}${isHtml(p) ? " (HTML, not a robots file)" : ""}`] }));
  const groups = missing ? [] : parseRobots(p.body);
  return BOTS.map(bot => {
    const own = groups.filter(g => g.agents.includes(bot.toLowerCase()));
    const used = own.length ? own : groups.filter(g => g.agents.includes("*"));
    const rules = used.flatMap(g => g.rules);
    const crawlable = rootAllowed(rules);
    const lines = [...used.flatMap(g => g.agentLines), ...rules.map(r => r.line)].slice(0, 40);
    return { bot, status: !own.length ? "UNSPECIFIED" : crawlable ? "ALLOWED" : "BLOCKED", crawlable, lines: missing ? [`robots.txt returned HTTP ${p.status}: nothing is disallowed`] : lines };
  });
}

/* ---------- Probe B: llms.txt ---------- */
function checkMarkdown(p: Fetched) {
  const present = ok(p) && !isHtml(p) && p.body.trim().length > 0;
  const headings = present ? p.body.split("\n").filter(l => /^#{1,6}\s+\S/.test(l)) : [];
  const validStructure = present && /^#\s+\S/.test(p.body.replace(/^\uFEFF/, "").trimStart());
  const shopifyDefault = present && /^#.*agent instructions/im.test(p.body.slice(0, 500));
  return { present, validStructure, headingCount: headings.length, headings: headings.slice(0, 8), shopifyDefault };
}

/* ---------- Probe C: JSON-LD and catalog ---------- */
type Obj = Record<string, unknown>;
const decode = (s: string) => s.replace(/&#(x?)([0-9a-f]+);/gi, (m, x, n) => { const c = parseInt(n, x ? 16 : 10); return c <= 0x10ffff ? String.fromCodePoint(c) : m; })
  .replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&");
const clean = (v: unknown, max = 300) => typeof v === "string" ? decode(v.replace(/<[^>]*>/g, " ")).replace(/\s+/g, " ").trim().slice(0, max) : "";

function extractJsonLd(html: string) {
  const blocks: unknown[] = [];
  let invalid = 0;
  for (const m of html.matchAll(/<script\b[^>]*type\s*=\s*["']?application\/ld\+json["']?[^>]*>([\s\S]*?)<\/script>/gi)) {
    try { blocks.push(JSON.parse(m[1].trim())); } catch { invalid++; }
  }
  return { blocks, invalid };
}

function findProducts(node: unknown, found: Obj[] = [], depth = 0): Obj[] {
  if (depth > 12 || found.length >= 50 || !node || typeof node !== "object") return found;
  if (Array.isArray(node)) { node.forEach(n => findProducts(n, found, depth + 1)); return found; }
  const o = node as Obj;
  if ([o["@type"]].flat().some(t => typeof t === "string" && /(^|\/)(Product|ProductGroup)$/.test(t))) found.push(o);
  Object.values(o).forEach(v => findProducts(v, found, depth + 1));
  return found;
}

function productFields(p: Obj) {
  const variants = [p.hasVariant].flat().filter(Boolean) as Obj[];
  const offers = [p.offers, ...variants.map(v => v.offers)].flat().filter(Boolean) as Obj[];
  const all = offers.flatMap(o => [o, ...([o.offers].flat().filter(Boolean) as Obj[])]);
  const price = all.map(o => o.price ?? o.lowPrice ?? (o.priceSpecification as Obj | undefined)?.price).find(v => v !== undefined && v !== "" && !Number.isNaN(Number(v)));
  const availability = all.map(o => o.availability).find(v => typeof v === "string" && v) as string | undefined;
  const currency = all.map(o => o.priceCurrency).find(v => typeof v === "string") as string | undefined;
  const sku = [p, ...variants, ...all].map(o => o.sku).find(v => (typeof v === "string" && v) || typeof v === "number");
  return { name: clean(p.name), price: price === undefined ? null : String(price), availability: availability ?? null, currency: currency ?? null, sku: sku === undefined ? null : String(sku) };
}

type CatalogItem = { title: string; handle: string; description: string; price: string | null; available: boolean | null; sku: string | null; image: string | null; brand: string };

function parseCatalog(p: Fetched): CatalogItem[] {
  if (!ok(p)) return [];
  try {
    const data = JSON.parse(p.body) as { products?: Obj[] };
    return (data.products ?? []).slice(0, 5).map(x => {
      const variants = (Array.isArray(x.variants) ? x.variants : []) as Obj[];
      const v = variants.find(i => i.available === true) ?? variants[0] ?? {};
      return {
        title: clean(x.title), handle: clean(x.handle), description: clean(x.body_html),
        price: v.price === undefined ? null : String(v.price),
        available: variants.some(i => typeof i.available === "boolean") ? variants.some(i => i.available === true) : null,
        sku: clean(v.sku) || null, image: ((x.images as Obj[] | undefined)?.[0]?.src as string) ?? null, brand: clean(x.vendor),
      };
    }).filter(i => i.title);
  } catch { return []; }
}

const meta = (html: string, key: string) => {
  for (const tag of html.match(/<meta\b[^>]*>/gi) ?? []) {
    if (!new RegExp(`(name|property)\\s*=\\s*["']${key}["']`, "i").test(tag)) continue;
    const m = tag.match(/content\s*=\s*(["'])([\s\S]*?)\1/i);
    if (m) return clean(m[2]);
  }
  return "";
};

/* ---------- fix payloads: only values observed during this scan ---------- */
const md = (s: string) => s.replace(/[\[\]\n\r]/g, " ").trim();

function compile(origin: string, title: string, description: string, items: CatalogItem[], ld: ReturnType<typeof productFields>[], currency: string | null, sitemapUrl: string | null) {
  const name = md(title) || new URL(origin).hostname;
  const lines = [`# ${name}`, ""];
  if (description) lines.push(`> ${md(description)}`, "");
  if (items.length) {
    lines.push("## Products (sample observed at scan time)", "");
    for (const i of items) {
      const facts = [i.price && `${i.price}${currency ? " " + currency : ""}`, i.available === null ? "" : i.available ? "in stock" : "out of stock"].filter(Boolean).join(", ");
      lines.push(`- [${md(i.title)}](${origin}/products/${encodeURIComponent(i.handle)})${facts ? ": " + facts : ""}`);
    }
    lines.push("", "## Machine-readable catalog", "", `- [Product feed](${origin}/products.json)`);
  }
  if (sitemapUrl) lines.push(`- [Sitemap](${sitemapUrl})`);

  const notes: string[] = [];
  type Source = { name: string; description: string; image: string | null; brand: string; sku: string | null; price: string | null; url: string; availability: string | null };
  const source: Source[] = items.length
    ? items.map(i => ({ name: i.title, description: i.description, image: i.image, brand: i.brand, sku: i.sku, price: i.price, url: `${origin}/products/${encodeURIComponent(i.handle)}`,
        availability: i.available === null ? null : `https://schema.org/${i.available ? "InStock" : "OutOfStock"}` }))
    : ld.filter(p => p.name).slice(0, 5).map(p => ({ ...p, description: "", image: null, brand: "", url: "" }));
  if (source.length && !currency) notes.push("No currency was observed, so price is left out of offers. Add price with priceCurrency together.");
  const graph = source.map(p => ({
    "@type": "Product", name: p.name, ...(p.description && { description: p.description }), ...(p.image && { image: p.image }),
    ...(p.sku && { sku: p.sku }), ...(p.brand && { brand: { "@type": "Brand", name: p.brand } }), ...(p.url && { url: p.url }),
    ...((p.availability || (p.price && currency)) && { offers: { "@type": "Offer", ...(p.price && currency && { price: p.price, priceCurrency: currency }), ...(p.availability && { availability: p.availability }), ...(p.url && { url: p.url }) } }),
  }));
  return {
    llmsTxt: lines.join("\n") + "\n",
    jsonLd: graph.length ? JSON.stringify({ "@context": "https://schema.org", "@graph": graph }, null, 2).replace(/</g, "\\u003c") : null,
    notes,
  };
}

/* ---------- handler ---------- */
export async function POST(req: Request) {
  const wait = retryAfter(clientKey(req));
  if (wait) return Response.json({ error: `Too many audits. Try again in ${wait} seconds.` }, { status: 429, headers: { "Retry-After": String(wait) } });

  let origin: string;
  try {
    const { domain } = (await req.json()) as { domain?: unknown };
    if (typeof domain !== "string" || !domain.trim() || domain.length > 253) throw new Error("Enter a domain such as example.com");
    const url = new URL("https://" + domain.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, ""));
    assertAllowedUrl(url);
    await resolvePublic(url.hostname);
    origin = url.origin;
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return Response.json({ error: code === "ENOTFOUND" ? "That domain does not resolve. Check the spelling." : (e as Error).message }, { status: 400 });
  }

  const home = await probe(origin + "/");
  if (home.status === null) return Response.json({ error: `Could not reach ${origin}: ${home.error}` }, { status: 502 });
  // Follow apex to www (or a locale host) so every probe hits the storefront's real origin.
  const base = new URL(home.finalUrl).origin;

  const [robots, llms, llmsFull, catalog, sitemap] = await Promise.all(
    ["/robots.txt", "/llms.txt", "/llms-full.txt", "/products.json?limit=5", "/sitemap.xml"].map(path => probe(base + path)),
  );
  const items = parseCatalog(catalog);

  const sitemapValid = ok(sitemap) && /<(sitemapindex|urlset)\b/i.test(sitemap.body);
  const locs = sitemapValid ? [...sitemap.body.matchAll(/<loc>\s*(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?\s*<\/loc>/gi)].map(m => decode(m[1].trim())) : [];
  const productSitemaps = locs.filter(l => /sitemap[^/]*product|product[^/]*sitemap/i.test(l)).slice(0, 10);
  const productUrls = locs.filter(l => /\/products?\//i.test(l));

  // Homepages rarely carry Product schema, so also read one real product page.
  let productUrl: string | null = items[0]?.handle ? `${base}/products/${encodeURIComponent(items[0].handle)}` : productUrls[0] ?? null;
  if (!productUrl) productUrl = home.body.match(/href=["']((?:https?:\/\/[^"']+)?\/products?\/[^"'#?]+)/i)?.[1] ?? null;
  if (productUrl) {
    try { const u = new URL(productUrl, base); productUrl = u.hostname === new URL(base).hostname ? u.href : null; } catch { productUrl = null; }
  }
  const page = productUrl ? await probe(productUrl) : null;

  const htmlPages = [home, page].filter((p): p is Fetched => !!p && ok(p));
  const extracted = htmlPages.map(p => ({ url: p.finalUrl, ...extractJsonLd(p.body) }));
  const ldProducts = extracted.flatMap(e => findProducts(e.blocks)).map(productFields);
  const currency = ldProducts.find(p => p.currency)?.currency || (page && meta(page.body, "og:price:currency")) || meta(home.body, "og:price:currency") || null;

  const bots = checkBots(robots);
  const a = checkMarkdown(llms);
  const b = checkMarkdown(llmsFull);

  const has = {
    product: ldProducts.length > 0,
    price: ldProducts.some(p => p.price !== null) || items.some(i => i.price !== null),
    availability: ldProducts.some(p => p.availability !== null) || items.some(i => i.available !== null),
    sku: ldProducts.some(p => p.sku !== null) || items.some(i => i.sku !== null),
  };
  const check = (label: string, points: number, passed: boolean) => ({ label, points, earned: passed ? points : 0, passed });
  const categories = [
    { name: "AI crawler access", checks: bots.map(x => check(`${x.bot} may fetch /`, 5, x.crawlable === true)) },
    { name: "llms.txt", checks: [check("/llms.txt returns 200 text", 15, a.present), check("Starts with a Markdown H1", 5, a.validStructure), check("/llms-full.txt returns 200 text", 5, b.present)] },
    { name: "Product data", checks: [check("Product JSON-LD exposed", 10, has.product), check("Price exposed (JSON-LD or feed)", 10, has.price), check("Stock status exposed (JSON-LD or feed)", 10, has.availability), check("SKU exposed", 5, has.sku)] },
    { name: "Sitemap", checks: [check("/sitemap.xml is valid XML", 8, sitemapValid), check("Product sitemap or product URLs linked", 7, productSitemaps.length + productUrls.length > 0)] },
  ].map(c => ({ ...c, earned: c.checks.reduce((s, x) => s + x.earned, 0), max: c.checks.reduce((s, x) => s + x.points, 0) }));

  const warnings: string[] = [];
  const all = [home, robots, llms, llmsFull, catalog, sitemap, ...(page ? [page] : [])];
  if (all.some(p => p.error || [401, 403, 429, 503].includes(p.status ?? 0)))
    warnings.push("Some requests were refused or failed. Bot protection can cause this; unverified checks score zero and may understate the store.");
  if (a.shopifyDefault) warnings.push("This is Shopify's default agent file. Replacing it can remove checkout instructions agents use, so merge rather than overwrite.");

  const title = meta(home.body, "og:site_name") || clean(home.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]);
  const description = meta(home.body, "description") || meta(home.body, "og:description");

  return Response.json({
    origin: base,
    scannedAt: new Date().toISOString(),
    score: categories.reduce((s, c) => s + c.earned, 0),
    categories, bots, warnings,
    llms: { "llms.txt": a, "llms-full.txt": b },
    store: { title, description, currency },
    jsonLd: extracted.map(e => ({ url: e.url, blocks: e.blocks.length, invalidBlocks: e.invalid, productBlocks: JSON.stringify(findProducts(e.blocks).slice(0, 2), null, 2).slice(0, 3000) })),
    catalogSample: items,
    productSitemaps,
    probes: all.map(evidence),
    fixes: compile(base, title, description, ok(home) ? items : [], ldProducts, currency, sitemapValid ? sitemap.finalUrl : null),
  });
}
