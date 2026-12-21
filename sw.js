// Offline support: try the network first (short timeout), fall back to the saved copy.
const CACHE = 'trips-1797836940963';
const SHELL = ['./', 'index.html', 'style.css', 'app.js', 'site.json', 'index.bin', 'manifest.webmanifest', 'icon.svg', 'icon-192.png', 'icon-512.png'];
self.addEventListener('install', e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())) });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())) });
self.addEventListener('fetch', e => {
  const req = e.request; if (req.method !== 'GET' || new URL(req.url).origin !== location.origin) return;
  const key = new URL(req.url); key.search = '';
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const net = fetch(req).then(r => { if (r.ok) cache.put(key, r.clone()); return r });
    const timeout = new Promise(res => setTimeout(res, 4000, null));
    try { const r = await Promise.race([net, timeout]); if (r && r.ok) return r } catch (err) {}
    const hit = await cache.match(key) || (req.mode === 'navigate' && await cache.match('index.html'));
    if (hit) return hit;
    try { return await net } catch (err) { return new Response('Offline', { status: 503 }) }
  })());
});
