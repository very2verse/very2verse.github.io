// The Escritorio's worker (scope /app/). Every request for a file of the Escritorio is answered with its encrypted copy,
// app/e/<name>.bin, opened with the keys that the password page (/index.html) saved: «esc-vault», «esc:».
// Without the keys: the page goes to the password page.
// Without connection: the last encrypted copy kept in the Cache Storage (still encrypted there) is used.
const PUBLIC = new Set(["sw.js", "vault.json", "manifest.webmanifest", "icon.svg", "favicon.ico", "favicon-16.png", "favicon-32.png",
  "apple-touch-icon.png", "icon-192.png", "icon-512.png", "icon-maskable.png"]);
const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", json: "application/json", css: "text/css; charset=utf-8",
  txt: "text/plain; charset=utf-8", png: "image/png", jpg: "image/jpeg", webp: "image/webp", svg: "image/svg+xml", woff2: "font/woff2", mp3: "audio/mpeg" };
const SCOPE = new URL(self.registration.scope).pathname; // /app/
const CACHE = "esc-bin-v1";
let KEYS = null;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("message", e => {
  if (e.data === "keys-changed") KEYS = null;
  if (e.data?.q === "check") { KEYS = null; e.waitUntil(getKeys().then(k => e.ports[0]?.postMessage(!!k), () => e.ports[0]?.postMessage(false))); }
});

// al pulsar una notificación del temporizador: vuelve a la pestaña del Escritorio (o la abre). La fija se queda; el aviso de «¡Tiempo!» se cierra.
self.addEventListener("notificationclick", e => {
  if (e.notification.tag !== "esc-timer") e.notification.close();
  e.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const c = all.find(w => new URL(w.url).pathname.startsWith(SCOPE));
    if (c) return c.focus();
    return self.clients.openWindow(SCOPE);
  })());
});

function idb() {
  return new Promise((res, rej) => { const r = indexedDB.open("esc-vault", 1); r.onupgradeneeded = () => r.result.createObjectStore("k"); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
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
      const raw = await read(db, "raw"); // Safari can't use saved CryptoKeys inside a worker
      if (raw?.length === 64) KEYS = {
        enc: await crypto.subtle.importKey("raw", raw.slice(0, 32), "AES-GCM", false, ["decrypt"]),
        mac: await crypto.subtle.importKey("raw", raw.slice(32, 64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
      };
    }
  } finally { db.close(); }
  return KEYS;
}
async function nameOf(k, rel) {
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", k.mac, new TextEncoder().encode("esc:" + rel)));
  return [...h].map(b => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}
// network first (so a new version shows at once), the kept copy when there is no connection
async function netOrCache(url, req) {
  const c = await caches.open(CACHE);
  try {
    const r = await fetch(url, { cache: "no-cache" });
    if (r.ok) { c.put(url, r.clone()); return r; }
    if (r.status === 404) return r;
  } catch {}
  return (await c.match(url)) || new Response("offline", { status: 504 });
}

self.addEventListener("fetch", e => {
  const req = e.request, u = new URL(req.url);
  if (req.method !== "GET" || u.origin !== location.origin || !u.pathname.startsWith(SCOPE)) return;
  let rel = decodeURIComponent(u.pathname.slice(SCOPE.length));
  if (rel.startsWith("e/")) return;
  if (PUBLIC.has(rel)) { if (rel !== "sw.js" && rel !== "vault.json") e.respondWith(netOrCache(u.href, req)); return; }
  if (rel === "" || rel.endsWith("/")) rel += "index.html";
  e.respondWith(serve(rel, req, u));
});

async function serve(rel, req, u) {
  const k = await getKeys();
  const toLogin = bad => Response.redirect("/?next=" + encodeURIComponent(rel === "index.html" ? "" : rel) + (bad ? "&bad=1" : ""), 302);
  if (!k) return req.mode === "navigate" ? toLogin() : new Response("locked", { status: 403 });
  const r = await netOrCache(new URL(SCOPE + "e/" + await nameOf(k, rel) + ".bin", location.origin).href, req);
  if (!r.ok) return new Response("not found", { status: 404 });
  let body;
  try { const b = new Uint8Array(await r.arrayBuffer()); body = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(0, 12) }, k.enc, b.slice(12)); }
  catch { return req.mode === "navigate" ? toLogin(true) : new Response("wrong key", { status: 403 }); }
  const ext = rel.split(".").pop().toLowerCase();
  return new Response(body, { headers: { "Content-Type": TYPES[ext] || "application/octet-stream", "Cache-Control": "no-store" } });
}
