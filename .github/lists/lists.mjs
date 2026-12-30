// Keeps some public playlists up to date for a private app. Runs in GitHub Actions (.github/workflows/lists.yml), once a day and on demand.
// Everything is encrypted with the repository secret NEWS_KEY (AES-GCM): which playlists it reads (branch «fz-cfg», file c.bin)
// and what it writes (branch «fz», file v.bin, gzip + AES-GCM). The log only shows counts.
// Local test:  node lists.mjs --try <playlist id> …
import zlib from "node:zlib";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36", H = { "User-Agent": UA, "Accept-Language": "en-US,en;q=0.9", Cookie: "SOCS=CAI; CONSENT=YES+1" }, wait = ms => new Promise(r => setTimeout(r, ms));
const tx = o => o?.simpleText ?? (o?.runs || []).map(r => r.text).join("") ?? "", secs = s => /^\d+(:\d+)+$/.test(s || "") ? s.split(":").reduce((a, x) => a * 60 + +x, 0) : 0;
function* walk(o) { if (!o || typeof o !== "object") return; if (Array.isArray(o)) { for (const x of o) yield* walk(x); return; } yield o; for (const k in o) yield* walk(o[k]); }
function read(j) { // both shapes YouTube uses: playlistVideoRenderer and lockupViewModel
  const v = []; let next = "";
  for (const o of walk(j)) {
    const p = o.playlistVideoRenderer; if (p?.videoId) { const s = +p.lengthSeconds || secs(tx(p.lengthText)); if (s) v.push([p.videoId, tx(p.title), tx(p.shortBylineText), s]); else v.push(null); }
    const l = o.lockupViewModel; if (l?.contentId && /VIDEO/.test(l.contentType || "")) { let s = 0; for (const b of walk(l.contentImage)) if (b.thumbnailBadgeViewModel) s ||= secs(b.thumbnailBadgeViewModel.text); const m = l.metadata?.lockupMetadataViewModel, c = m?.metadata?.contentMetadataViewModel?.metadataRows?.[0]?.metadataParts?.[0]?.text?.content || ""; v.push(s ? [l.contentId, m?.title?.content || "", c, s] : null); }
    const c = o.continuationCommand?.token; if (c && !next && (o.continuationCommand.request === "CONTINUATION_REQUEST_TYPE_BROWSE")) next = c;
  }
  return { v, next };
}
async function playlist(id) {
  const r = await fetch(`https://www.youtube.com/playlist?list=${encodeURIComponent(id)}&hl=en&gl=US`, { headers: H, signal: AbortSignal.timeout(25000) }); if (!r.ok) throw new Error("HTTP " + r.status);
  const h = await r.text(), m = h.match(/ytInitialData\s*=\s*(\{[\s\S]*?\});\s*<\/script>/); if (!m) throw new Error("no data");
  const j = JSON.parse(m[1]), key = (h.match(/"INNERTUBE_API_KEY":"([^"]+)"/) || [])[1], ver = (h.match(/"INNERTUBE_CLIENT_VERSION":"([^"]+)"/) || [])[1], vis = (h.match(/"VISITOR_DATA":"([^"]+)"/) || [])[1];
  const name = j.metadata?.playlistMetadataRenderer?.title || ""; let { v, next } = read(j); const all = [...v], seen = new Set();
  for (let i = 0; next && i < 40 && !seen.has(next); i++) { seen.add(next); await wait(250);
    const q = await fetch(`https://www.youtube.com/youtubei/v1/browse?key=${key}&prettyPrint=false`, { method: "POST", headers: { ...H, "Content-Type": "application/json" }, signal: AbortSignal.timeout(25000), body: JSON.stringify({ continuation: next, context: { client: { clientName: "WEB", clientVersion: ver, hl: "en", gl: "US", visitorData: vis } } }) });
    if (!q.ok) throw new Error("HTTP " + q.status); ({ v, next } = read(await q.json())); all.push(...v); }
  const ids = new Set(), out = all.filter(x => x && !ids.has(x[0]) && ids.add(x[0])); if (!out.length) throw new Error("empty"); return { name, v: out };
}
if (process.argv[2] === "--try") { let e1 = 0; for (const id of process.argv.slice(3)) try { const p = await playlist(id); console.log(p.v.length, "videos,", p.v.filter(x => !x[1] || !x[2]).length, "without title or channel"); } catch (e) { e1 = 1; console.log("error:", e.message); } process.exit(e1); }
const API = process.env.GITHUB_API_URL || "https://api.github.com", REPO = process.env.GITHUB_REPOSITORY, TOKEN = process.env.GH_TOKEN, K = process.env.NEWS_KEY || "", S = globalThis.crypto.subtle;
if (!REPO || !TOKEN) { console.log("no repository or token"); process.exit(1); } if (!K) { console.log("NEWS_KEY secret is missing: nothing to do"); process.exit(0); }
const KEY = await S.importKey("raw", Buffer.from(K.trim(), "base64"), "AES-GCM", false, ["encrypt", "decrypt"]);
const seal = async b => { const iv = globalThis.crypto.getRandomValues(new Uint8Array(12)); return Buffer.concat([Buffer.from(iv), Buffer.from(await S.encrypt({ name: "AES-GCM", iv }, KEY, b))]); }, open = async b => Buffer.from(await S.decrypt({ name: "AES-GCM", iv: b.subarray(0, 12) }, KEY, b.subarray(12)));
const gh = async (path, opt = {}) => { const r = await fetch(`${API}/repos/${REPO}/${path}`, { method: opt.method || "GET", body: opt.body ? JSON.stringify(opt.body) : undefined, headers: { Accept: "application/vnd.github+json", Authorization: `Bearer ${TOKEN}`, "X-GitHub-Api-Version": "2022-11-28", ...(opt.body ? { "Content-Type": "application/json" } : {}) } }); if (opt.ok404 && r.status === 404) return null; if (!r.ok) throw new Error(`GitHub ${r.status} on ${path.split("/")[0]}`); return r.json(); };
const readFile = async (branch, name) => { const t = await gh(`git/trees/${branch}`, { ok404: true }), e = t?.tree?.find(x => x.path === name); return e ? Buffer.from((await gh(`git/blobs/${e.sha}`)).content, "base64") : null; };
const writeFile = async (branch, name, bytes) => { const blob = await gh("git/blobs", { method: "POST", body: { content: bytes.toString("base64"), encoding: "base64" } }), tree = await gh("git/trees", { method: "POST", body: { tree: [{ path: name, mode: "100644", type: "blob", sha: blob.sha }] } }), c = await gh("git/commits", { method: "POST", body: { message: "update", tree: tree.sha, parents: [] } }); if (await gh(`git/ref/heads/${branch}`, { ok404: true })) await gh(`git/refs/heads/${branch}`, { method: "PATCH", body: { sha: c.sha, force: true } }); else await gh("git/refs", { method: "POST", body: { ref: `refs/heads/${branch}`, sha: c.sha } }); };
const raw = await readFile("fz-cfg", "c.bin"); if (!raw) { console.log("no list of playlists yet"); process.exit(0); }
const cfg = JSON.parse((await open(raw)).toString("utf8")); let prev = { p: {} }; try { const b = await readFile("fz", "v.bin"); if (b) prev = JSON.parse(zlib.gunzipSync(await open(b)).toString("utf8")); } catch {}
const p = {}; let ok = 0, bad = 0, n = 0;
for (const id of (cfg.l || []).filter(x => /^[\w-]{10,60}$/.test(x)).slice(0, 60)) { for (let t = 0; t < 3; t++) { try { p[id] = { ...await playlist(id), at: Date.now() }; ok++; break; } catch (e) { if (t < 2) { await wait(3000 * (t + 1)); continue; } bad++; if (prev.p?.[id]) p[id] = { ...prev.p[id], err: String(e.message).slice(0, 40) }; else p[id] = { name: "", v: [], err: String(e.message).slice(0, 40) }; } } n += p[id].v.length; await wait(400); }
await writeFile("fz", "v.bin", await seal(zlib.gzipSync(Buffer.from(JSON.stringify({ at: Date.now(), p }))))); console.log(`playlists: ${ok} read, ${bad} failed · videos: ${n}`);
