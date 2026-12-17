// Headlines for a private reader app. Runs in GitHub Actions (.github/workflows/news.yml), every hour and on demand.
// Everything is encrypted with the repository secret NEWS_KEY (AES-GCM): the list of feeds it reads (branch «news-cfg», file c.bin)
// and what it writes (branch «news», file n.bin, gzip + AES-GCM). Nothing readable is stored in this public repository,
// and the log only shows counts, never feed names or addresses.
// Local test:  GITHUB_API_URL=http://localhost:8799/api GITHUB_REPOSITORY=test/esc GH_TOKEN=test-token NEWS_KEY=<base64> node fetch.mjs
import zlib from "node:zlib";

const API = process.env.GITHUB_API_URL || "https://api.github.com", REPO = process.env.GITHUB_REPOSITORY, TOKEN = process.env.GH_TOKEN || process.env.GITHUB_TOKEN;
const KEY_B64 = process.env.NEWS_KEY || "";
// feeds whose id starts with "rs:" are magazines for Research: they publish less, so they are kept longer and counted apart
const KEEP_MS = 3 * 864e5, PER_FEED = 60, MAX_ITEMS = 3000, KEEP_RS = 60 * 864e5, PER_RS = 25, MAX_RS = 1500, UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36";
const S = globalThis.crypto.subtle;
if (!REPO || !TOKEN) { console.log("no repository or token"); process.exit(1); }
if (!KEY_B64) { console.log("NEWS_KEY secret is missing: nothing to do"); process.exit(0); }
const KEY = await S.importKey("raw", Buffer.from(KEY_B64.trim(), "base64"), "AES-GCM", false, ["encrypt", "decrypt"]);
const seal = async bytes => { const iv = globalThis.crypto.getRandomValues(new Uint8Array(12)); const ct = new Uint8Array(await S.encrypt({ name: "AES-GCM", iv }, KEY, bytes)); return Buffer.concat([Buffer.from(iv), Buffer.from(ct)]); };
const open = async bytes => Buffer.from(await S.decrypt({ name: "AES-GCM", iv: bytes.subarray(0, 12) }, KEY, bytes.subarray(12)));

const gh = async (path, opt = {}) => {
  const r = await fetch(`${API}/repos/${REPO}/${path}`, { method: opt.method || "GET", body: opt.body ? JSON.stringify(opt.body) : undefined,
    headers: { Accept: "application/vnd.github+json", Authorization: `Bearer ${TOKEN}`, "X-GitHub-Api-Version": "2022-11-28", ...(opt.body ? { "Content-Type": "application/json" } : {}) } });
  if (opt.ok404 && r.status === 404) return null;
  if (!r.ok) throw new Error(`GitHub ${r.status} on ${path.split("/")[0]}`);
  return r.status === 204 ? {} : r.json();
};
async function readFile(branch, name) {
  const t = await gh(`git/trees/${branch}`, { ok404: true }); const e = t?.tree?.find(x => x.path === name); if (!e) return null;
  const b = await gh(`git/blobs/${e.sha}`); return Buffer.from(b.content, "base64");
}
async function writeFile(branch, name, bytes) { // one commit with no history: the branch never grows
  const blob = await gh("git/blobs", { method: "POST", body: { content: bytes.toString("base64"), encoding: "base64" } });
  const tree = await gh("git/trees", { method: "POST", body: { tree: [{ path: name, mode: "100644", type: "blob", sha: blob.sha }] } });
  const commit = await gh("git/commits", { method: "POST", body: { message: "update", tree: tree.sha, parents: [] } });
  const ref = await gh(`git/ref/heads/${branch}`, { ok404: true });
  if (ref) await gh(`git/refs/heads/${branch}`, { method: "PATCH", body: { sha: commit.sha, force: true } });
  else await gh("git/refs", { method: "POST", body: { ref: `refs/heads/${branch}`, sha: commit.sha } });
}

// ---- RSS / Atom, without libraries
const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", hellip: "…", ndash: "–", mdash: "—", laquo: "«", raquo: "»", lsquo: "‘", rsquo: "’", ldquo: "“", rdquo: "”", euro: "€", iexcl: "¡", iquest: "¿" };
const decode = s => String(s || "").replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi, (m, e) => e[0] === "#" ? (() => { try { return String.fromCodePoint(e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : +e.slice(1)); } catch { return m; } })() : ENT[e.toLowerCase()] ?? m);
const cdata = s => String(s || "").replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1");
const text = s => decode(cdata(s).replace(/<[^>]+>/g, " ")).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
const tag = (x, names) => { for (const n of names) { const m = x.match(new RegExp(`<${n}(?:\\s[^>]*)?>([\\s\\S]*?)</${n}>`, "i")); if (m) return m[1]; } return ""; };
const attr = (t, a) => { const m = t.match(new RegExp(`\\s${a}\\s*=\\s*("([^"]*)"|'([^']*)')`, "i")); return m ? decode(m[2] ?? m[3]) : ""; };
const okUrl = u => /^https?:\/\//i.test(u || "") ? u.trim() : "";
function imageOf(x) {
  for (const m of x.matchAll(/<media:(?:content|thumbnail)\b[^>]*>/gi)) { const u = attr(m[0], "url"), ty = attr(m[0], "type"), med = attr(m[0], "medium");
    if (u && (/^image/.test(ty) || med === "image" || /thumbnail/i.test(m[0].slice(0, 20)) || /\.(jpe?g|png|webp|gif)(\?|$)/i.test(u) || (!ty && !med))) return okUrl(u); }
  for (const m of x.matchAll(/<enclosure\b[^>]*>/gi)) { const u = attr(m[0], "url"); if (u && (/^image/.test(attr(m[0], "type")) || /\.(jpe?g|png|webp|gif)(\?|$)/i.test(u))) return okUrl(u); }
  const html = decode(cdata(tag(x, ["content:encoded", "description", "summary", "content"]))); const im = html.match(/<img\b[^>]*>/i);
  return im ? okUrl(attr(im[0], "src")) : "";
}
function linkOf(x) {
  for (const m of x.matchAll(/<link\b[^>]*\/?>/gi)) { const h = attr(m[0], "href"); if (h && (!attr(m[0], "rel") || attr(m[0], "rel") === "alternate")) return okUrl(h); }
  const l = text(tag(x, ["link"])); if (okUrl(l)) return okUrl(l);
  const g = text(tag(x, ["guid", "id"])); return okUrl(g);
}
function parse(xml, rs, tags) {
  const parts = xml.split(/<item\b[^>]*>|<entry\b[^>]*>/i).slice(1).map(p => p.split(/<\/item>|<\/entry>/i)[0]);
  return parts.slice(0, rs ? PER_RS : PER_FEED).map((x, r) => {
    const t = text(tag(x, ["title"])), u = linkOf(x), when = Date.parse(text(tag(x, ["pubDate", "dc:date", "published", "updated", "a10:updated"]))) || 0;
    const d = text(tag(x, ["description", "summary", "content:encoded", "content"])).slice(0, rs ? 420 : 260);
    // «tags»: the source's own categories (an ELE site puts level and skill there), at most 8
    const k = tags ? [...new Set([...x.matchAll(/<category\b[^>]*>([\s\S]*?)<\/category>/gi)].map(m => text(m[1]).slice(0, 40)).filter(Boolean))].slice(0, 8) : null;
    return t && u ? { t: t.slice(0, 300), u, d: when, i: imageOf(x), x: d, r, ...(k?.length ? { k } : {}) } : null;
  }).filter(Boolean);
}
async function getFeed(u, rs, tags) {
  const r = await fetch(u, { headers: { "User-Agent": UA, Accept: "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.9, */*;q=0.5" }, redirect: "follow", signal: AbortSignal.timeout(25000) });
  if (!r.ok) throw new Error("HTTP " + r.status);
  const buf = Buffer.from(await r.arrayBuffer()), head = buf.subarray(0, 200).toString("latin1");
  const enc = (head.match(/encoding=["']([\w-]+)/i) || [])[1] || (r.headers.get("content-type") || "").match(/charset=([\w-]+)/i)?.[1] || "utf-8";
  let s; try { s = new TextDecoder(enc.toLowerCase()).decode(buf); } catch { s = buf.toString("utf8"); }
  return parse(s, rs, tags);
}

// "daily:<url with {date}>": a site without RSS that publishes one page a day listing its articles in JSON-LD (ItemList);
// the last 7 days (Korean date) are read. Used for easy-Korean lessons.
async function getDaily(tpl) {
  const out = [];
  for (let back = 0; back < 7 && out.length < 25; back++) {
    const day = new Date(Date.now() - back * 864e5).toLocaleDateString("en-CA", { timeZone: "Asia/Seoul" });
    const u = tpl.replace("{date}", day); if (!okUrl(u)) break;
    let html; try { const r = await fetch(u, { headers: { "User-Agent": UA }, redirect: "follow", signal: AbortSignal.timeout(25000) }); if (!r.ok) continue; html = await r.text(); } catch { continue; }
    for (const m of html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)) {
      let j; try { j = JSON.parse(m[1]); } catch { continue; }
      const list = j?.mainEntity?.["@type"] === "ItemList" ? j.mainEntity.itemListElement : j?.["@type"] === "ItemList" ? j.itemListElement : null;
      if (Array.isArray(list)) list.forEach((it, r) => { const link = okUrl(it?.url || it?.item); if (it?.name && link) out.push({ t: String(it.name).slice(0, 300), u: link, d: Date.parse(day + "T09:00:00+09:00"), i: "", x: "", r }); });
    }
  }
  if (!out.length) throw new Error("no daily list");
  return out;
}

// ---- run
const cfgRaw = await readFile("news-cfg", "c.bin");
if (!cfgRaw) { console.log("no feed list yet"); process.exit(0); }
let cfg; try { cfg = JSON.parse((await open(cfgRaw)).toString("utf8")); } catch { console.log("the feed list does not open with NEWS_KEY"); process.exit(1); }
let prev = { items: [] }; try { const p = await readFile("news", "n.bin"); if (p) prev = JSON.parse(zlib.gunzipSync(await open(p)).toString("utf8")); } catch { prev = { items: [] }; }

const now = Date.now(), feeds = (cfg.feeds || []).filter(f => f && f.id && Array.isArray(f.u) && f.u.length), status = {}, fresh = [];
let i = 0; const worker = async () => { while (i < feeds.length) { const f = feeds[i++];
  for (const u of f.u) { try { const its = u.startsWith("daily:") ? await getDaily(u.slice(6)) : await getFeed(u, f.id.startsWith("rs:"), !!f.tags); its.forEach(it => fresh.push({ f: f.id, ...it })); status[f.id] = { ok: (status[f.id]?.ok || 0) + its.length, at: now }; }
    catch (e) { status[f.id] = { ...(status[f.id] || {}), err: String(e.message || e).slice(0, 60), at: now }; } } } };
await Promise.all(Array.from({ length: 6 }, worker));

// join with what was there: «s» = when it was first seen (for «lo nuevo»), the newest rank wins
const byUrl = new Map(); for (const it of prev.items || []) if (it?.u) byUrl.set(it.u, it);
const seenNow = new Set();
for (const it of fresh) { const o = byUrl.get(it.u); seenNow.add(it.u); byUrl.set(it.u, { ...it, s: o?.s || now, d: it.d || o?.d || now }); }
for (const [u, it] of byUrl) if (!seenNow.has(u) && feeds.some(f => f.id === it.f) && status[it.f]?.ok) it.r = 99; // ya no está en su portada
// how long each source is kept: magazines 60 days; a source with «keep» (days, e.g. easy-Korean lessons, one a day) that long; the rest 3 days
const isRs = it => String(it.f).startsWith("rs:"), newest = (a, b) => (b.d || b.s) - (a.d || a.s);
const keepOf = it => { const f = feeds.find(x => x.id === it.f), k = Number(f?.keep); return isRs(it) ? KEEP_RS : k > 0 ? Math.min(k, 60) * 864e5 : KEEP_MS; };
const live = [...byUrl.values()].filter(it => now - (it.d || it.s) < keepOf(it) && feeds.some(f => f.id === it.f));
// a source with «last» (n) always keeps its n newest, however old (ELE sites that publish rarely)
const pinned = feeds.filter(f => Number(f.last) > 0).flatMap(f => [...byUrl.values()].filter(it => it.f === f.id).sort(newest).slice(0, Math.min(Number(f.last), 50)));
const liveRs = live.filter(isRs).sort(newest).slice(0, MAX_RS), inRs = new Set(liveRs.map(it => it.u));
const items = [...live.filter(it => !isRs(it)).sort(newest).slice(0, MAX_ITEMS), ...liveRs, ...pinned.filter(it => !inRs.has(it.u) && inRs.add(it.u))];
const out = { v: 1, at: now, status, items };
await writeFile("news", "n.bin", await seal(zlib.gzipSync(Buffer.from(JSON.stringify(out)))));
const ok = Object.values(status).filter(s => s.ok).length;
const nRs = items.filter(isRs).length;
console.log(`feeds: ${ok} ok, ${feeds.length - ok} failed · headlines: ${items.length - nRs} · magazines: ${nRs} (${fresh.length} read now)`);
