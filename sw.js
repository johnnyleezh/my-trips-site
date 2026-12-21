// Offline support: try the network first (short timeout), fall back to the saved copy
// (trip files: the saved copy first, updated in the background).
// Network requests skip the browser's HTTP cache (GitHub Pages lets browsers keep files
// for 10 minutes), so a new version shows up as soon as it is published.
const CACHE = 'trips-1797857199384';
const SHELL = ['./', 'index.html', 'style.css', 'app.js', 'site.json', 'slots.json', 'manifest.webmanifest', 'icon.svg', 'icon-192.png', 'icon-512.png'];
const fresh = url => fetch(new Request(url, { cache: 'no-store' }));

async function fillCache(urls) {
  // download everything first; only if all succeed, replace the saved copy
  const got = await Promise.all(urls.map(async u => { const r = await fresh(u); if (!r.ok) throw new Error(u + ' ' + r.status); return [u, r] }));
  const cache = await caches.open(CACHE);
  for (const k of await cache.keys()) await cache.delete(k);
  await Promise.all(got.map(([u, r]) => cache.put(new URL(u, self.registration.scope).href, r)));
  for (const k of await caches.keys()) if (k !== CACHE) await caches.delete(k);
}

self.addEventListener('install', e => { e.waitUntil(caches.open(CACHE).then(c => Promise.all(SHELL.map(u => fresh(u).then(r => r.ok && c.put(new URL(u, self.registration.scope).href, r))))).then(() => self.skipWaiting())) });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())) });
self.addEventListener('message', e => {
  if (e.data && e.data.type === 'refresh') {
    const port = e.ports[0];
    e.waitUntil(fillCache([...SHELL, ...(e.data.extra || [])]).then(() => port.postMessage({ ok: true }), err => port.postMessage({ ok: false, error: String(err.message || err) })));
  }
});
self.addEventListener('fetch', e => {
  const req = e.request; if (req.method !== 'GET' || new URL(req.url).origin !== location.origin) return;
  const key = new URL(req.url); key.search = '';
  const url = new URL(req.url);
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const net = fetch(req, { cache: 'no-store' }).then(r => { if (r.ok) cache.put(key, r.clone()); return r });
    // trip files (several MB): answer from the saved copy at once and update it in the background.
    // The app asks again with ?fresh=... when the saved copy is from an older build.
    if (/\/trips\/[^/]+\.bin$/.test(url.pathname) && !url.searchParams.has('fresh')) {
      const hit = await cache.match(key);
      if (hit) { e.waitUntil(net.catch(() => {})); return hit }
    }
    const timeout = new Promise(res => setTimeout(res, 4000, null));
    try { const r = await Promise.race([net, timeout]); if (r && r.ok) return r } catch (err) {}
    const hit = await cache.match(key) || (req.mode === 'navigate' && await cache.match(new URL('index.html', self.registration.scope).href));
    if (hit) return hit;
    try { return await net } catch (err) { return new Response('Offline', { status: 503 }) }
  })());
});
