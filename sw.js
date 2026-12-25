// Offline support. Each build is one complete, consistent set of files (app, passphrase slots, trips).
// - install: download the whole set in the background, check every file against the build's hashes, and only
//   then take over. A failed or half-published download changes nothing: the old set stays and it is retried.
// - fetch: answer from the saved set at once, so opening the app never waits for the network.
// A request with a query string (?t=…, ?fresh=…) always goes to the network.
const CACHE = 'trips-1798181420312';
const FILES = {"index.html":"694a1b005a11b0e7","style.css":"21d80d0194b8e1c0","app.js":"e876134ed9701555","site.json":"49eb0bd7962400a0","slots.json":"f03f042ccc72a2b3","manifest.webmanifest":"8152234f47da7063","icon.svg":"d197c977f58e18f8","icon-192.png":"88c697a5a0134a2e","icon-512.png":"d8767e9c3b4d86c5","trips/2027-01-chengdu-chongqing.bin":"04f1a539acfd8f75"}; // path -> SHA-256 (hex, first 16), filled in by tools/build.mjs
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
// Photos shared from the phone's gallery (Share > Trips; manifest "share_target", Android only). They are kept in
// the app's own storage under 'sh:' keys; the app adds them to a trip once it is unlocked (takeShared in app.js).
async function saveShared(req) {
  const files = (await req.formData()).getAll('photos').filter(f => typeof f !== 'string');
  const db = await new Promise((res, rej) => { const r = indexedDB.open('trips', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error) });
  try {
    for (const [i, f] of files.entries()) {
      const v = { name: f.name, type: f.type, time: f.lastModified, data: await f.arrayBuffer() };
      await new Promise((res, rej) => { const tx = db.transaction('kv', 'readwrite'); tx.objectStore('kv').put(v, `sh:${Date.now()}-${String(i).padStart(4, '0')}`); tx.oncomplete = res; tx.onerror = tx.onabort = () => rej(tx.error) });
    }
  } finally { db.close() }
}
self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  if (req.method === 'POST' && url.href === abs('share')) {
    const go = q => Response.redirect(abs('./') + '?shared=' + q, 303);
    e.respondWith(saveShared(req).then(() => go('1'), () => go('failed')));
    return;
  }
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
