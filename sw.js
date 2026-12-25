// World Tool Box Pro service worker
// Intentionally minimal: no third-party imports, request interception, caching or tracking.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});
