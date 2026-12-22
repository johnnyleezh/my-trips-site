// Offline support. Each build is one complete, consistent set of files (app, passphrase slots, trips).
// - install: download the whole set in the background, check every file against the build's hashes, and only
//   then take over. A failed or half-published download changes nothing: the old set stays and it is retried.
// - fetch: answer from the saved set at once, so opening the app never waits for the network.
// A request with a query string (?t=…, ?fresh=…) always goes to the network.
const CACHE = 'trips-1797910683105';
const FILES = {"index.html":"a01bc0824bc7942c","style.css":"e515a4e2f4c4b6b6","app.js":"c9edc143a9f3efbb","site.json":"2ca926e1f17a97c8","slots.json":"78c69cb6ec8de6f0","manifest.webmanifest":"9a82d7c55c2d42a4","icon.svg":"d197c977f58e18f8","icon-192.png":"88c697a5a0134a2e","icon-512.png":"d8767e9c3b4d86c5","trips/2027-01-chengdu-chongqing.bin":"7d52fca61d7ed52c"}; // path -> SHA-256 (hex, first 16), filled in by tools/build.mjs
const abs = p => new URL(p, self.registration.scope).href;

async function download(path) {
  // the hash in the address gets past copies kept by the browser or GitHub's CDN
  const r = await fetch(new Request(abs(path) + '?v=' + FILES[path], { cache: 'no-store' }));
  if (!r.ok) throw new Error(path + ' ' + r.status);
  const buf = await r.arrayBuffer();
  const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', buf))].map(x => x.toString(16).padStart(2, '0')).join('').slice(0, 16);
  if (h !== FILES[path]) throw new Error(path + ' is from another version');
  return new Response(buf, { headers: { 'content-type': r.headers.get('content-type') || 'application/octet-stream' } });
}
async function fillCache() {
  // everything first; the saved copy is only replaced if all of it arrived
  const got = await Promise.all(Object.keys(FILES).map(async p => [p, await download(p)]));
  const cache = await caches.open(CACHE);
  await Promise.all(got.map(([p, r]) => cache.put(abs(p), r)));
}

self.addEventListener('install', e => { e.waitUntil(fillCache().then(() => self.skipWaiting())) });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())) });
self.addEventListener('message', e => {
  if (e.data && e.data.type === 'refresh') {
    const port = e.ports[0];
    e.waitUntil(fillCache().then(() => port.postMessage({ ok: true }), err => port.postMessage({ ok: false, error: String(err.message || err) })));
  }
});
self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== location.origin || !url.href.startsWith(self.registration.scope)) return;
  const nav = req.mode === 'navigate';
  if (url.search && !nav) return; // straight to the network
  const path = nav ? 'index.html' : url.pathname.slice(new URL(self.registration.scope).pathname.length) || 'index.html';
  e.respondWith((async () => {
    const hit = await caches.open(CACHE).then(c => c.match(abs(path)));
    if (hit) return hit;
    // the browser dropped this file: fetch it again and keep it
    if (FILES[path]) { try { const r = await download(path); const c = await caches.open(CACHE); await c.put(abs(path), r.clone()); return r } catch (err) {} }
    try { return await fetch(req, { cache: 'no-store' }) } catch (err) { return new Response('Offline', { status: 503 }) }
  })());
});
