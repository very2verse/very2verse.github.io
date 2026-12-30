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
    const c = all.find(w => new URL(w.url).pathname.startsWith(SCOPE)), open = e.notification.data?.open; // el aviso de tareas (15-12-2026) abre «hoy»
    if (c) { if (open) c.postMessage({ open }); return c.focus(); }
    return self.clients.openWindow(SCOPE + (open ? "?open=" + encodeURIComponent(open) : ""));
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
// network first (so a new version shows at once), the kept copy when there is no connection.
// 14-12-2026: with a network that answers very slowly (bad wifi, metro), after NET_WAIT the kept copy is used, and the
// network answer, when it comes, still updates the copy for the next time.
// Once one file was that slow, for the next 30 s the rest come straight from the copy (else every round of files waits again).
const NET_WAIT = 3500;
let SLOW_UNTIL = 0;
async function netOrCache(url, req) {
  const c = await caches.open(CACHE);
  const t0 = Date.now();
  const net = fetch(url, { cache: "no-cache" }).then(r => { if (r.ok) c.put(url, r.clone()); if (Date.now() - t0 < NET_WAIT) SLOW_UNTIL = 0; return r; });
  net.catch(() => {});
  if (Date.now() < SLOW_UNTIL) { const kept = await c.match(url); if (kept) return kept; }
  try {
    const r = await Promise.race([net, new Promise((_, rej) => setTimeout(() => rej(new Error("slow")), NET_WAIT))]);
    if (r.ok || r.status === 404) return r;
  } catch { SLOW_UNTIL = Date.now() + 30e3; }
  const kept = await c.match(url);
  if (kept) return kept;
  try { return await net; } catch { return new Response("offline", { status: 504 }); }
}
// letters (Google Fonts) and the icons of her other pages (/idiomas, /schritt): the kept copy at once, updated behind
const EXTRA = "esc-extra-v1";
async function keptThenNet(e) {
  const c = await caches.open(EXTRA), kept = await c.match(e.request);
  const net = fetch(e.request).then(r => { if (r.ok || r.type === "opaque") c.put(e.request, r.clone()); return r; });
  if (kept) { e.waitUntil(net.catch(() => {})); return kept; }
  try { return await net; } catch { return new Response("", { status: 504 }); }
}
// the Google Fonts sheet is read (CORS) and its latin letters kept at once, so the clock faces have them offline
// even if they were never shown with a connection
async function fontSheet(e) {
  const c = await caches.open(EXTRA), url = e.request.url, kept = await c.match(url);
  const net = fetch(url, { mode: "cors", credentials: "omit" }).then(async r => {
    if (!r.ok) return r;
    await c.put(url, r.clone());
    const css = await r.clone().text();
    const files = [...css.matchAll(/\/\* latin \*\/[^}]*?url\((https:\/\/fonts\.gstatic\.com\/[^)]+)\)/g)].map(m => m[1]);
    e.waitUntil(Promise.all(files.map(async u => { if (await c.match(u)) return; try { const f = await fetch(u, { mode: "cors", credentials: "omit" }); if (f.ok) await c.put(u, f); } catch {} })));
    return r;
  });
  if (kept) { e.waitUntil(net.catch(() => {})); return kept; }
  try { return await net; } catch { return new Response("", { status: 504 }); }
}

// Compartir desde el móvil (30-12-2026): Android manda aquí el enlace con POST. Se contesta en el propio dispositivo (no llega a GitHub):
// se deja apuntado en «esc-vault» → «share» y se abre Inspiración, que lo recoge (inspiracion.js). Si está bloqueado, espera a la contraseña.
async function takeShare(req) {
  const from = req.referrer; // una web cualquiera no puede colar enlaces con un formulario
  if (!/^https?:/.test(from) || new URL(from).origin === location.origin) try {
    const f = await req.formData(), one = k => String(f.get(k) || "").slice(0, 4000), it = { title: one("title"), text: one("text"), url: one("url"), at: Date.now() };
    const db = await idb(); await new Promise((res, rej) => { const t = db.transaction("k", "readwrite"), s = t.objectStore("k"), q = s.get("share"); q.onsuccess = () => s.put([...(q.result || []), it].slice(-50), "share"); t.oncomplete = res; t.onerror = () => rej(t.error); }); db.close();
  } catch {}
  return Response.redirect(SCOPE + "?open=inspiracion", 303);
}

self.addEventListener("fetch", e => {
  const req = e.request, u = new URL(req.url);
  if (req.method === "POST" && u.origin === location.origin && u.pathname === SCOPE + "share") return e.respondWith(takeShare(req));
  if (req.method !== "GET") return;
  if (u.hostname === "fonts.googleapis.com") return e.respondWith(fontSheet(e));
  if (u.hostname === "fonts.gstatic.com") return e.respondWith(keptThenNet(e));
  if (u.origin === location.origin && !u.pathname.startsWith(SCOPE) && /\.(png|svg|ico|webp)$/i.test(u.pathname)) return e.respondWith(keptThenNet(e));
  if (u.origin !== location.origin || !u.pathname.startsWith(SCOPE)) return;
  let rel = decodeURIComponent(u.pathname.slice(SCOPE.length));
  if (rel.startsWith("e/")) return;
  if (PUBLIC.has(rel)) { if (rel !== "sw.js" && rel !== "vault.json") e.respondWith(netOrCache(u.href, req)); return; }
  if (rel === "" || rel.endsWith("/")) rel += "index.html";
  e.respondWith(serve(rel, req, u));
});

async function serve(rel, req, u) {
  const k = await getKeys();
  const toLogin = bad => Response.redirect("/?next=" + encodeURIComponent((rel === "index.html" ? "" : rel) + u.search) + (bad ? "&bad=1" : ""), 302);
  if (!k) return req.mode === "navigate" ? toLogin() : new Response("locked", { status: 403 });
  const r = await netOrCache(new URL(SCOPE + "e/" + await nameOf(k, rel) + ".bin", location.origin).href, req);
  if (!r.ok) return new Response("not found", { status: 404 });
  let body;
  try { const b = new Uint8Array(await r.arrayBuffer()); body = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(0, 12) }, k.enc, b.slice(12)); }
  catch { return req.mode === "navigate" ? toLogin(true) : new Response("wrong key", { status: 403 }); }
  const ext = rel.split(".").pop().toLowerCase();
  return new Response(body, { headers: { "Content-Type": TYPES[ext] || "application/octet-stream", "Cache-Control": "no-store" } });
}
