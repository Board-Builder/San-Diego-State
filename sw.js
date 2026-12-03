/* The Board moved to https://sdsu.boardpersonnel.com/ (Dec 2026).
   This replaces the old app's service worker. A phone that already opened
   the old app checks this file on its next visit; it then throws away the
   saved copy of the old app, removes itself, and reloads the page so the
   "moved" page (index.html) is what the staffer sees. No fetch handler:
   nothing is served from a cache here ever again. */
self.addEventListener("install", function () { self.skipWaiting(); });
self.addEventListener("activate", function (e) {
  e.waitUntil((async function () {
    try { const keys = await caches.keys(); await Promise.all(keys.map(function (k) { return caches.delete(k); })); } catch (err) {}
    try { await self.registration.unregister(); } catch (err) {}
    try {
      const wins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      for (const c of wins) { try { await c.navigate(c.url); } catch (err) {} }
    } catch (err) {}
  })());
});
