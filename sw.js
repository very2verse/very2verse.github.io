// Until 02-12-2026 the garden's decrypting worker lived here, at the top of the address.
// The garden moved to /digital-garden/ (with its own worker): this one only removes itself from devices that still have it.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil((async () => {
  await self.registration.unregister();
  for (const c of await self.clients.matchAll({ type: "window" })) c.navigate(c.url);
})()));
