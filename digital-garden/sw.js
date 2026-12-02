// Decrypts the garden inside the browser. Every request for a page or file of the site is answered with its
// encrypted copy in e/<name>.bin, opened with the keys that unlock.html saved after the password.
// Without those keys, requests go to the network as usual: GitHub then serves the password page.
// Other sites on this address (very2verse.github.io/<repo>/) are left alone: what isn't in the garden's list goes to the network.
const PUBLIC = new Set(["unlock.html", "lock.html", "sw.js", "vault.json", "robots.txt", ".nojekyll"]);
const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", mjs: "text/javascript; charset=utf-8",
  json: "application/json", txt: "text/plain; charset=utf-8", xml: "application/xml", css: "text/css; charset=utf-8",
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif", svg: "image/svg+xml", webp: "image/webp", avif: "image/avif", ico: "image/x-icon",
  woff: "font/woff", woff2: "font/woff2", ttf: "font/ttf", pdf: "application/pdf", mp4: "video/mp4", webm: "video/webm", mp3: "audio/mpeg", m4a: "audio/mp4", ogg: "audio/ogg" };
const SCOPE = new URL(self.registration.scope).pathname;
const MANIFEST = "\u0000manifest";
let KEYS = null, MAN = null, MAN_AT = 0;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
// unlock.html / lock.html tell the worker when the keys change; {q:"check"} with a port asks whether the keys work
self.addEventListener("message", e => {
  if (e.data === "keys-changed") { KEYS = null; MAN = null; }
  if (e.data?.q === "check") { KEYS = null; MAN = null; e.waitUntil(manifest(true).then(m => e.ports[0]?.postMessage(!!m), () => e.ports[0]?.postMessage(false))); }
});

function idb() {
  return new Promise((res, rej) => { const r = indexedDB.open("garden-vault", 1); r.onupgradeneeded = () => r.result.createObjectStore("k"); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
const read = (db, key) => new Promise(res => { try { const q = db.transaction("k").objectStore("k").get(key); q.onsuccess = () => res(q.result || null); q.onerror = () => res(null); } catch { res(null); } });
async function getKeys() {
  if (KEYS) return KEYS;
  const db = await idb();
  try {
    const k = await read(db, "keys");
    let usable = false;
    if (k?.enc && k?.mac) try { await crypto.subtle.sign("HMAC", k.mac, new Uint8Array(1)); usable = true; } catch {}
    if (usable) KEYS = k;
    else {
      // Safari can't read saved CryptoKeys inside a service worker: unlock.html then also leaves the raw keys here
      const raw = await read(db, "raw");
      if (raw?.length === 64) KEYS = {
        enc: await crypto.subtle.importKey("raw", raw.slice(0, 32), "AES-GCM", false, ["decrypt"]),
        mac: await crypto.subtle.importKey("raw", raw.slice(32, 64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
      };
    }
  } finally { db.close(); }
  return KEYS;
}
async function nameOf(k, rel) {
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", k.mac, new TextEncoder().encode("garden:" + rel)));
  return [...h].map(b => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}
async function openBin(k, n) {
  const r = await fetch(SCOPE + "e/" + n + ".bin", { cache: "no-cache" });
  if (!r.ok) return null;
  const b = new Uint8Array(await r.arrayBuffer());
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(0, 12) }, k.enc, b.slice(12)); // throws with the wrong keys
}
// the list of the garden's files: null without keys; throws "bad" if the keys don't open it (password changed)
async function manifest(fresh) {
  const k = await getKeys();
  if (!k) return null;
  if (MAN && !fresh && Date.now() - MAN_AT < 60000) return MAN;
  let body;
  try { body = await openBin(k, await nameOf(k, MANIFEST)); } catch { throw new Error("bad"); }
  if (!body) return MAN; // offline or not uploaded yet: keep what we had
  MAN = JSON.parse(new TextDecoder().decode(body)); MAN_AT = Date.now();
  return MAN;
}
// Quartz's addresses → the file: /notes/a → notes/a.html, /folder/ → folder/index.html, / → index.html
function resolve(man, rel) {
  if (rel === "" || rel.endsWith("/")) rel += "index.html";
  for (const c of [rel, rel + ".html", rel + "/index.html"]) if (man[c]) return c;
  return null;
}

self.addEventListener("fetch", e => {
  const req = e.request, u = new URL(req.url);
  if (req.method !== "GET" || u.origin !== location.origin || !u.pathname.startsWith(SCOPE)) return;
  const rel = decodeURIComponent(u.pathname.slice(SCOPE.length));
  if (rel.startsWith("e/")) return;
  // Quartz loads links in the background: for lock/unlock answer something that isn't a page, so it opens them for real
  if (rel === "lock.html" || rel === "unlock.html") { if (req.mode !== "navigate") e.respondWith(new Response("", { headers: { "Content-Type": "text/plain" } })); return; }
  if (PUBLIC.has(rel)) return;
  e.respondWith(serve(rel, req, u));
});

async function serve(rel, req, u) {
  const nav = req.mode === "navigate";
  const toLogin = bad => Response.redirect(SCOPE + "unlock.html?next=" + encodeURIComponent(rel + u.search + u.hash) + (bad ? "&bad=1" : ""), 302);
  let man;
  try { man = await manifest(nav); }
  catch { return nav ? toLogin(true) : new Response("locked", { status: 403, headers: { "Content-Type": "text/plain" } }); }
  if (!man) return fetch(req); // locked: GitHub serves the password page
  const file = resolve(man, rel);
  if (!file) {
    const r = await fetch(req); // maybe another site on this address
    if (r.status !== 404 || !nav || !man["404.html"]) return r;
    return decrypted("404.html", man, 404);
  }
  return decrypted(file, man, 200);
}
async function decrypted(file, man, status) {
  const k = await getKeys();
  let body;
  try { body = await openBin(k, man[file].n); } catch { body = null; }
  if (!body) return new Response("not found", { status: 404, headers: { "Content-Type": "text/plain" } });
  const ext = file.split(".").pop().toLowerCase();
  return new Response(body, { status, headers: { "Content-Type": TYPES[ext] || "application/octet-stream", "Cache-Control": "no-store" } });
}
