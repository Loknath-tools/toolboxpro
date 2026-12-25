// World Tool Box Pro service worker
// Same-origin only. No third-party scripts, tracking, proxying or injected ads.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.map((key) => caches.delete(key)));
    await self.clients.claim();
  })());
});
self.addEventListener('fetch', (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || request.method !== 'GET') return;
  // Network-only: keep the app's latest deployed assets and API responses authoritative.
  event.respondWith(fetch(request));
});
