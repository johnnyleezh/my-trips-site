'use strict';
(() => {
const CODE = '1bc76c072b4a1502'; // hash of the app's own code, filled in by tools/build.mjs
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// trip.json and tickets use 24-hour times; on screen they read as AM/PM ("20:00–22:00" -> "8:00–10:00 PM")
const h12 = (h, m) => [`${+h % 12 || 12}:${m}`, +h % 24 < 12 ? 'AM' : 'PM'];
const T_ = '([01]?\\d|2[0-3]):([0-5]\\d)', TIMES = new RegExp(`(?<![\\d:])${T_}(?:(\\s?[–-]\\s?)${T_})?(?!\\d|:\\d|\\s?[AP]M)`, 'g');
const t12 = s => String(s ?? '').replace(TIMES, (_, h, m, d, h2, m2) => { const a = h12(h, m); if (!d) return a.join('\u00a0'); const b = h12(h2, m2); return (a[1] === b[1] && +h <= +h2 ? a[0] : a.join('\u00a0')) + d + b.join('\u00a0') });
const et = s => esc(t12(s)); // text for the screen, with its times in AM/PM
const md = s => et(s).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>');
const zhOf = s => { const m = String(s).match(/\(([^)]*[\u4e00-\u9fff][^)]*)\)/); return m ? m[1] : '' };
const ico = {
  map: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 21s-7-6.2-7-12a7 7 0 0 1 14 0c0 5.8-7 12-7 12Z"/><circle cx="12" cy="9" r="2.5"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/></svg>',
  show: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M7 10h10M7 14h6"/></svg>',
  tel: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2Z"/></svg>',
  mail: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 7 9-7"/></svg>',
  cam: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="6" width="18" height="14" rx="3"/><circle cx="12" cy="13" r="3.5"/><path d="M9 6l1.5-2h3L15 6"/></svg>',
};

/* ---------- storage of the unlocked key (non-extractable, this device only) ---------- */
const idb = () => new Promise((res, rej) => { const r = indexedDB.open('trips', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error) });
async function kv(mode, fn) { const db = await idb(); return new Promise((res, rej) => { const tx = db.transaction('kv', mode); const st = tx.objectStore('kv'); const r = fn(st); tx.oncomplete = () => res(r && r.result); tx.onerror = () => rej(tx.error) }) }
const kvGet = k => kv('readonly', s => s.get(k)).catch(() => null);
const kvSet = (k, v) => kv('readwrite', s => s.put(v, k)).catch(() => null);
const kvDel = k => kv('readwrite', s => s.delete(k)).catch(() => null);

/* ---------- crypto: PBKDF2-SHA256 -> AES-256-GCM; file = 12-byte IV + ciphertext ---------- */
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
let PINK = null, UP = null; // PIN key (memory only, while unlocked) and the opened backup settings
let KEY = null, SITE = null, INDEX = null, TRIP = null, TRIP_ID = null;
async function site() { if (!SITE) { const r = await fetch('site.json', { cache: 'no-cache' }); if (!r.ok) throw new Error('site'); SITE = await r.json() } return SITE }
const PIN_ITER = 600000, PIN_TRIES = 5;
// passphrase -> raw key bits (kept only so they can be sealed with the PIN) + a decrypt-only key
async function derive(pass) {
  const s = await site();
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  const raw = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: b64(s.salt), iterations: s.iter }, base, 256));
  return { raw, key: await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']) };
}
async function pinKey(pin, salt, iter) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
// the saved passphrase key, encrypted with the PIN; only this sealed copy is stored on the phone
async function savePin(pin, raw) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const pk = await pinKey(pin, salt, PIN_ITER), keep = await upStored(); // photo backup settings move to the new PIN
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, pk, raw));
  await kvSet('pin', { v: 1, salt, iv, ct, iter: PIN_ITER }); await kvSet('pinfails', 0); await kvDel('key'); await kvDel('nopin');
  await kvDel('up'); await kvDel('upk'); PINK = pk; UP = null; if (keep) await upStore(keep);
}
async function openPin(pin) {
  const rec = await kvGet('pin'); if (!rec) throw new Error('no pin');
  const pk = await pinKey(pin, rec.salt, rec.iter);
  const raw = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv }, pk, rec.ct));
  RAW = raw; PINK = pk; return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
}
// PIN off (owner only): the decrypt-only key is saved as is, so the app opens without a PIN
async function saveNoPin(key) {
  const keep = await upStored();
  await kvSet('key', key); await kvSet('nopin', true); await kvDel('pin'); await kvDel('pinfails');
  await kvDel('up'); PINK = UP = null; if (keep) await upStore(keep);
}
async function forget() { await kvDel('pin'); await kvDel('pinfails'); await kvDel('key'); await kvDel('nopin'); await kvDel('up'); await kvDel('upk'); await clearPhotoCache(); KEY = INDEX = TRIP = PINK = UP = null; PENDING = RAW = null; TRIPMEM.clear() }
// cached gallery lists and previews ('gl:', 'th:') are removed with the key
const clearPhotoCache = () => kv('readwrite', s => s.getAllKeys()).then(ks => kv('readwrite', s => (ks || []).forEach(k => /^(gl|th):/.test(k) && s.delete(k)))).catch(() => {});
let PENDING = null; // raw key bits waiting for a PIN to be chosen
let RAW = null; // raw key bits of this session (memory only), so the owner can turn the PIN back on

async function getBytes(path) {
  const r = await fetch(path, { cache: 'no-cache' });
  if (!r.ok) throw new Error('fetch ' + path + ' ' + r.status);
  return new Uint8Array(await r.arrayBuffer());
}
const open = async (key, buf) => JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12))));
// the trip list for this passphrase: try the key on each slot, use the one that opens
async function getIndex(key = KEY) {
  const r = await fetch('slots.json', { cache: 'no-cache' }); if (!r.ok) throw new Error('fetch slots.json ' + r.status);
  for (const s of (await r.json()).slots) { try { return await open(key, b64(s)) } catch (e) {} }
  const err = new Error('wrong passphrase'); err.name = 'OperationError'; throw err;
}
// decrypted trips of this session (memory only), so going back to a trip opens it at once
const TRIPMEM = new Map();
async function getTrip(id) {
  let meta = INDEX.trips.find(t => t.id === id); if (!meta) throw new Error('no trip');
  const m = TRIPMEM.get(id); if (m && m.k === meta.key) return m.trip;
  const read = async q => open(await crypto.subtle.importKey('raw', b64(meta.key), 'AES-GCM', false, ['decrypt']), await getBytes('trips/' + id + '.bin' + q));
  // trip keys change on every build: if the saved files were replaced by a newer build since this
  // trip list was opened, read the new list; failing that, fetch the trip from the site
  let trip; try { trip = await read('') } catch (e) {
    try { INDEX = await getIndex(); meta = INDEX.trips.find(t => t.id === id) || meta; trip = await read('') }
    catch (e2) { trip = await read('?fresh=' + Date.now()) }
  }
  TRIPMEM.set(id, { k: meta.key, trip }); return trip;
}

/* ---------- time helpers in the trip's own time zone ---------- */
function nowIn(tz) {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date()).map(x => [x.type, x.value]));
  return { date: `${p.year}-${p.month}-${p.day}`, min: +p.hour * 60 + +p.minute };
}
const dayNum = iso => Date.UTC(+iso.slice(0, 4), +iso.slice(5, 7) - 1, +iso.slice(8, 10)) / 864e5;
const fmtDay = iso => new Date(iso + 'T00:00:00Z').toLocaleDateString('en-GB', { timeZone: 'UTC', weekday: 'short', day: 'numeric', month: 'short' });
const startMin = r => { const m = r.time.match(/(\d{1,2}):(\d{2})/); if (!m) return null; return +m[1] * 60 + +m[2] + (r.nextDay ? 1440 : 0) };

/* ---------- live clock ---------- */
function clockText(tz, label) {
  const d = new Date();
  const f = o => new Intl.DateTimeFormat('en-GB', { timeZone: tz, ...o }).format(d);
  return `${f({ hour: 'numeric', minute: '2-digit', second: '2-digit', hourCycle: 'h12' }).toUpperCase()} · ${f({ weekday: 'short', day: 'numeric', month: 'short' }).replace(',', '')}${label ? ' · ' + label : ''}`;
}
function tick() {
  const here = Intl.DateTimeFormat().resolvedOptions().timeZone;
  if (!$('home').hidden) $('homeclock').textContent = clockText(here, '');
  if (TRIP && !$('tripview').hidden) {
    const off = tz => new Intl.DateTimeFormat('en-GB', { timeZone: tz, hour: 'numeric', minute: '2-digit', hourCycle: 'h12' }).format(new Date()).toUpperCase();
    const same = off(here) === off(TRIP.timezone);
    $('clock').textContent = clockText(TRIP.timezone, TRIP.clockLabel || 'local time') + (same ? '' : ` (your phone: ${off(here)})`);
    drawBar();
  }
}
setInterval(tick, 1000);

/* ---------- screens ---------- */
function screen(name) { for (const s of ['loading', 'lock', 'pin', 'home', 'tripview']) $(s).hidden = s !== name; document.body.dataset.screen = name; tick() }

/* ---------- a new version was downloaded in the background ----------
   Trip changes appear in place. New app code needs a reload, which waits until nobody is using the
   screen (it would ask for the PIN again in the middle of something). */
let reloadDue = false;
const reloadNow = () => { boot.reloading = true; location.reload() };
async function newVersion() {
  let code = ''; try { code = (await (await fetch('site.json')).json()).code } catch (e) {}
  const idle = !KEY && !PENDING && !$('pass').value && !$('pinin').value && !$('pinin').disabled && !$('unlock').disabled;
  if (idle) return reloadNow();
  if (code !== CODE) { reloadDue = true; return }
  if (!KEY) return; // still unlocking: that reads the new files anyway
  try {
    INDEX = await getIndex(); if (!(await pinPolicy())) return;
    if (TRIP && !$('tripview').hidden) {
      keepUp(); const trip = await getTrip(TRIP_ID), y = scrollY, sub = location.hash.split('/')[2] || '';
      const q = $('q').value; TRIP = trip; openTrip(); route.did = 1; showSub(sub); if (q) { $('q').value = q; drawFound() } scrollTo(0, y);
    } else if (!$('home').hidden) renderHome();
    toast('Updated to the latest version');
  } catch (e) { reloadDue = true }
}
// look for a new version again when the app comes back to the screen
let lookedAt = Date.now();
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { if (reloadDue) kvGet('nopin').then(n => { if (n && document.hidden) reloadNow() }); return }
  if (navigator.serviceWorker && Date.now() - lookedAt > 60e3) { lookedAt = Date.now(); navigator.serviceWorker.getRegistration().then(r => r && r.update()).catch(() => {}) }
});

async function boot() {
  // opened by sharing photos to the app: tidy the address
  const sh = new URLSearchParams(location.search).get('shared');
  if (sh) { history.replaceState(null, '', location.pathname + location.hash); if (sh === 'failed') setTimeout(() => toast('Couldn’t take the shared photos: phone storage may be full', 6000), 500) }
  if ('serviceWorker' in navigator) {
    const hadController = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.addEventListener('controllerchange', () => { if (hadController && !boot.reloading) newVersion() });
    navigator.serviceWorker.register('sw.js', { updateViaCache: 'none' }).then(r => r.update()).catch(() => {});
  }
  try { const m = sessionStorage.getItem('updated'); if (m) { sessionStorage.removeItem('updated'); setTimeout(() => toast(m), 300) } } catch (e) {}
  try { await site() } catch (e) { screen('lock'); $('lockerr').textContent = 'Can’t reach the site and nothing is saved offline yet. Connect once to set up.'; return }
  if (await kvGet('pin')) return pinLock();
  const saved = await kvGet('key');
  if (saved && await kvGet('nopin')) {
    try { INDEX = await getIndex(saved); KEY = saved; return start() }
    catch (e) { screen('lock'); $('lockerr').textContent = e.name === 'OperationError' ? 'The passphrase has changed. Enter the new one.' : 'Couldn’t load: ' + e.message; $('pass').focus(); return }
  }
  if (saved) $('lockerr').textContent = 'New: the app now uses a 6-digit PIN. Enter your passphrase once more to set it up.';
  try { const m = sessionStorage.getItem('lockmsg'); if (m) { sessionStorage.removeItem('lockmsg'); $('lockerr').textContent = m } } catch (e) {}
  screen('lock'); $('pass').focus();
}
$('lockform').addEventListener('submit', async e => {
  e.preventDefault(); const btn = $('unlock'); btn.disabled = true; $('lockerr').textContent = 'Unlocking…';
  try {
    const { raw, key } = await derive($('pass').value);
    INDEX = await getIndex(key); KEY = key; RAW = raw; $('lockcancel').hidden = true;
    $('pass').value = ''; $('lockerr').textContent = '';
    if (!$('remember').checked) start();
    else if (pinRule() === false) { await saveNoPin(key); start() } // the admin turned the PIN lock off for everyone
    else { PENDING = raw; pinSetup() }
  } catch (err) { $('lockerr').textContent = err.name === 'OperationError' ? 'Wrong passphrase.' : 'Couldn’t load: ' + err.message }
  btn.disabled = false;
});

/* ---------- PIN screens ---------- */
const pinField = () => $('pinin');
function pinScreen(title, note, onDone, onCancel) {
  screen('pin'); $('pintitle').textContent = title; $('pinnote').textContent = note; $('pinerr').textContent = '';
  pinScreen.cancel = onCancel; $('pincancel').hidden = !onCancel;
  $('pinforgot').hidden = $('pinupd').hidden = !!PENDING || !!onCancel; // not while a PIN is being chosen: a reload would lose it
  const f = pinField(); f.value = ''; f.disabled = false; drawDots(); f.focus(); pinScreen.done = onDone;
}
function drawDots() { const n = pinField().value.length; $('pindots').innerHTML = Array.from({ length: 6 }, (_, i) => `<i class="${i < n ? 'on' : ''}"></i>`).join('') }
pinField().addEventListener('input', async () => {
  const f = pinField(); f.value = f.value.replace(/\D/g, '').slice(0, 6); drawDots();
  if (f.value.length === 6 && pinScreen.done) { const v = f.value; f.disabled = true; $('pindots').classList.add('busy'); try { await pinScreen.done(v) } finally { $('pindots').classList.remove('busy') } f.disabled = false; f.value = ''; drawDots(); if (!$('pin').hidden) f.focus() }
});
$('pinbox').addEventListener('click', () => pinField().focus());
function pinSetup(onCancel) {
  pinScreen('Choose a 6-digit PIN', 'You’ll use it to open the app on this phone. Your passphrase isn’t needed again here.', async first => {
    if (/^(\d)\1{5}$/.test(first) || '0123456789'.includes(first) || '9876543210'.includes(first)) { $('pinerr').textContent = 'Too easy to guess. Try another PIN.'; return }
    pinScreen('Enter the PIN again', 'To make sure it’s right.', async second => {
      if (second !== first) { $('pinerr').textContent = ''; pinSetup(onCancel); $('pinerr').textContent = 'The PINs didn’t match. Start again.'; return }
      $('pinnote').textContent = 'Saving…'; await savePin(first, PENDING); PENDING = null; if (onCancel) toast('PIN lock is on'); start();
    }, onCancel);
  }, onCancel);
}
// checks a PIN; a wrong one counts towards the 5 tries. Returns the key, or null.
async function checkPin(pin) {
  $('pinnote').textContent = 'Checking…';
  try { const k = await openPin(pin); await kvSet('pinfails', 0); $('pinnote').textContent = ''; return k } catch (e) {
    const fails = ((await kvGet('pinfails')) || 0) + 1; await kvSet('pinfails', fails); $('pinnote').textContent = '';
    if (fails >= PIN_TRIES) { await forget(); location.hash = ''; screen('lock'); $('lockerr').textContent = `Wrong PIN ${PIN_TRIES} times, so this phone forgot the key. Enter your passphrase.`; return null }
    $('pinerr').textContent = `Wrong PIN. ${PIN_TRIES - fails} tr${PIN_TRIES - fails === 1 ? 'y' : 'ies'} left before the passphrase is needed.`; return null;
  }
}
function pinLock() {
  if (reloadDue) return reloadNow();
  pinScreen('Enter your PIN', '', async pin => {
    const k = await checkPin(pin); if (!k) return;
    try { INDEX = await getIndex(k); KEY = k; $('pinnote').textContent = ''; start() }
    catch (e) {
      $('pinnote').textContent = '';
      if (e.name === 'OperationError') { await forget(); screen('lock'); $('lockerr').textContent = 'Your passphrase no longer opens any trips. Enter a current passphrase.'; return }
      $('pinerr').textContent = 'Couldn’t load: ' + e.message;
    }
  });
}
$('pincancel').onclick = () => { const c = pinScreen.cancel; PENDING = null; if (c) c() };
$('lockcancel').onclick = () => { $('lockcancel').hidden = true; $('lockerr').textContent = ''; start() };
/* ---------- PIN lock on/off: only for a passphrase marked "admin" in access.json (the owner's) ---------- */
async function setPinLock(on) {
  if (on) {
    if (RAW) { PENDING = RAW; return pinSetup(() => start()) }
    // the saved key can't be read back, so the passphrase is needed once to seal it with a PIN
    screen('lock'); $('lockcancel').hidden = false; $('remember').checked = true;
    $('lockerr').textContent = 'Enter your passphrase once, then choose a PIN.'; $('pass').focus(); return;
  }
  pinScreen('Enter your PIN', 'To turn the PIN lock off on this phone.', async pin => {
    const k = await checkPin(pin); if (!k) return;
    await saveNoPin(KEY || k); toast('PIN lock is off on this phone'); start();
  }, () => start());
}
$('pintoggle').onclick = async () => { const on = !!(await kvGet('pin')); sheet(false); setPinLock(!on) };
$('pinforgot').onclick = async () => { await forget(); screen('lock'); $('lockerr').textContent = 'Enter your passphrase, then choose a new PIN.'; $('pass').focus() };
// ask for the PIN again after the app has been in the background for 5 minutes
let hiddenAt = 0;
document.addEventListener('visibilitychange', async () => {
  if (document.hidden) { hiddenAt = Date.now(); return }
  if (KEY && hiddenAt && Date.now() - hiddenAt > 5 * 60e3 && await kvGet('pin')) { lockMem(); pinLock() }
});
function sheet(open) { $('sheet').hidden = !open; delete $('lockbtn').dataset.sure; $('lockbtn').querySelector('b').textContent = 'Forget this phone'; if (open) { kvGet('pin').then(r => { $('locknow').hidden = !r; pinToggleText(!!r) }); ($('locknow').hidden ? $('lockbtn') : $('locknow')).focus() } else $('menubtn').focus() }
async function pinToggleText(on) {
  const t = $('pintoggle'); t.hidden = !(INDEX && INDEX.admin && KEY);
  const rule = INDEX && pinRule(); pinAllDraw();
  if (typeof rule === 'boolean') { t.disabled = true; t.setAttribute('aria-checked', on); t.querySelector('b').textContent = 'PIN lock on this phone: ' + (on ? 'on' : 'off'); t.querySelector('small').textContent = INDEX.pinSrc === 'access' ? 'Set by "pin" in access.json. Remove it there to choose here.' : 'Set for everyone below. Choose “Each phone” to set it here.'; return }
  t.disabled = false;
  t.setAttribute('aria-checked', on); t.querySelector('b').textContent = 'PIN lock on this phone: ' + (on ? 'on' : 'off');
  t.querySelector('small').textContent = on ? 'Turn off to open the app on this phone without a PIN. Anyone holding the phone can then see your trips.' : 'Turn on to ask for a 6-digit PIN when the app opens and after 5 minutes away.';
}
$('menubtn').onclick = () => sheet(true);
$('sheet').addEventListener('click', e => { if (e.target.closest('[data-close]')) sheet(false) });
$('locknow').onclick = () => { sheet(false); lockMem(); pinLock() };
$('lockbtn').onclick = async () => {
  if ($('lockbtn').dataset.sure !== '1') { $('lockbtn').dataset.sure = '1'; $('lockbtn').querySelector('b').textContent = 'Tap again to forget this phone'; return }
  delete $('lockbtn').dataset.sure; $('lockbtn').querySelector('b').textContent = 'Forget this phone';
  sheet(false); await forget(); location.hash = ''; screen('lock'); $('lockerr').textContent = 'This phone has forgotten the key and PIN.';
};
// on the trip list, and on the passphrase and PIN screens (nothing here may need the key: INDEX can be null)
$('refresh').onclick = $('lockupd').onclick = $('pinupd').onclick = async e => {
  const btn = e.currentTarget; btn.disabled = true; toast('Downloading the latest version…');
  try {
    // 1. make sure we are online
    const r = await fetch('site.json?t=' + Date.now(), { cache: 'no-store' }); if (!r.ok) throw new Error('offline');
    const reg = navigator.serviceWorker && await navigator.serviceWorker.getRegistration();
    if (reg && reg.active) {
      boot.reloading = true; // this button reloads by itself below
      await reg.update();
      const w = reg.installing || reg.waiting;
      // 2. a newer version: wait until it is downloaded and in place. Otherwise save this version again.
      const res = await new Promise(resolve => {
        setTimeout(() => resolve({ ok: false, error: 'timed out' }), 120000);
        if (w) { const st = () => { if (w.state === 'activated') resolve({ ok: true }); if (w.state === 'redundant') resolve({ ok: false, error: 'download didn’t finish, try again in a minute' }) }; w.addEventListener('statechange', st); st(); return }
        const ch = new MessageChannel(); ch.port1.onmessage = e => resolve(e.data); reg.active.postMessage({ type: 'refresh' }, [ch.port2]);
      });
      if (!res.ok) throw new Error(res.error);
    }
    try { sessionStorage.setItem('updated', 'Updated · cache cleared · all trips saved offline') } catch (e) {}
    location.reload();
  } catch (e) {
    btn.disabled = false; boot.reloading = false;
    toast(e.message === 'offline' || e.name === 'TypeError' || /Failed to fetch|NetworkError|Load failed/i.test(e.message) ? 'Offline: kept your saved copy' : 'Update failed, kept your saved copy (' + e.message + ')');
  }
};
$('backbtn').onclick = () => { location.hash = '#/' };

// (TRIP too: otherwise route() thinks the trip is still on screen, and the PIN screen stays after unlocking)
const lockMem = () => { KEY = PINK = UP = TRIP = null; clearFind(); TRIPMEM.clear(); $('lb').classList.remove('on'); $('show').classList.remove('on'); $('help').hidden = true; $('helpbody').innerHTML = ''; mailSheet(); $('news').hidden = true; $('newsbody').innerHTML = '' };
let started = false;
/* ---------- PIN lock for everyone ----------
   The admin picks it in the app (Lock › PIN lock for everyone). The app saves settings.json in the photo
   backup repository and starts the Publish workflow, which seals the setting into every passphrase's slot
   (INDEX.pin, INDEX.pinSrc 'app'). "pin" on an access.json entry overrides it (pinSrc 'access'). */
const pinRule = () => typeof INDEX.pin === 'boolean' ? INDEX.pin : null;
const SETTINGS = 'contents/settings.json';
async function ghJson(url, c, opt = {}) {
  const r = await fetch(url, { cache: 'no-store', ...opt, headers: { authorization: 'Bearer ' + c.token, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', ...(opt.body && { 'content-type': 'application/json' }) } });
  if (!r.ok) { let m = ''; try { m = (await r.json()).message || '' } catch (e) {} const e = new Error(m || 'HTTP ' + r.status); e.status = r.status; throw e }
  return r.status === 204 ? null : r.json().catch(() => null);
}
async function pinEveryoneSave(v) {
  const c = await upLoad(), ctl = INDEX.control;
  if (!c || !ctl) throw new Error('not set up');
  let sha, cur = {};
  try { const j = await ghGet(c, SETTINGS); sha = j.sha; cur = JSON.parse(decodeURIComponent(escape(atob(j.content.replace(/\s/g, ''))))) } catch (e) { if (e.status !== 404) throw e }
  if (v === null) delete cur.pin; else cur.pin = v;
  try { await ghJson(`https://api.github.com/repos/${c.repo}/${SETTINGS}`, c, { method: 'PUT', body: JSON.stringify({ message: 'Settings: PIN lock ' + (v === null ? 'chosen on each phone' : (v ? 'on' : 'off') + ' for everyone'), content: btoa(JSON.stringify(cur, null, 2) + '\n'), ...(sha && { sha }) }) }) }
  catch (e) { e.step = 'save'; throw e }
  // publish, so every passphrase gets the new setting
  try { await ghJson(`https://api.github.com/repos/${ctl.repo}/actions/workflows/${ctl.workflow}/dispatches`, ctl, { method: 'POST', body: JSON.stringify({ ref: ctl.ref }) }) }
  catch (e) { e.step = 'publish'; throw e }
  await kvSet('pinsent', { v, at: Date.now() });
}
async function pinAllDraw() {
  const row = $('pinall'), ready = INDEX && INDEX.admin && KEY && INDEX.pinSrc !== 'access';
  row.hidden = !ready; if (!ready) return;
  const can = !!(INDEX.control && (INDEX.photos || UP));
  const sent = await kvGet('pinsent'), live = pinRule();
  // just saved: the publish takes a minute or two (this phone already uses the new setting)
  const pending = sent && Date.now() - sent.at < 3 * 60e3 ? sent.v : sent && Date.now() - sent.at < 15 * 60e3 && sent.v !== live ? sent.v : undefined;
  const cur = v => v === true ? 'on' : v === false ? 'off' : 'each';
  for (const b of row.querySelectorAll('[data-v]')) { b.setAttribute('aria-pressed', b.dataset.v === cur(pending !== undefined ? pending : live)); b.disabled = !can }
  $('pinallnote').textContent = !can ? 'To change this from the app, add the ADMIN_TOKEN secret (see README).'
    : pending !== undefined ? `Saved (PIN ${cur(pending) === 'each' ? 'chosen on each phone' : cur(pending)}). Publishing: other phones get it in a minute or two, the next time their app opens.`
    : live === null ? 'Each phone decides. Other people are asked for a PIN; you use the switch above.'
    : `PIN ${cur(live)} on every phone, for every passphrase.`;
}
$('pinall').addEventListener('click', async e => {
  const b = e.target.closest('[data-v]'); if (!b || b.disabled || b.getAttribute('aria-pressed') === 'true') return;
  const v = { each: null, off: false, on: true }[b.dataset.v];
  const save = async () => {
    try { await pinEveryoneSave(v) } catch (err) {
      const refused = err.status === 401 || err.status === 403 || err.status === 404;
      toast(err.name === 'TypeError' ? 'Couldn’t reach GitHub: try again with a connection (VPN in China).'
        : err.step === 'publish' ? 'Saved, but couldn’t start publishing' + (refused ? ': ADMIN_TOKEN needs Actions: Read and write on my-trips' : '') + ` (${err.message}). It applies at the next publish.`
        : refused ? `Couldn’t save: PHOTO_TOKEN can’t write to the photo repository (${err.message}).` : 'Couldn’t save: ' + err.message, 9000);
      return false }
    // this phone applies it now; everyone else after the publish
    if (v === null) { delete INDEX.pin; delete INDEX.pinSrc } else { INDEX.pin = v; INDEX.pinSrc = 'app' }
    toast(v === null ? 'Saved: each phone decides. Publishing…' : `Saved: PIN ${v ? 'on' : 'off'} for everyone. Publishing…`); return true;
  };
  if (v === false && await kvGet('pin')) { // turning it off: ask this phone's PIN first
    sheet(false);
    return pinScreen('Enter your PIN', 'To turn the PIN lock off for everyone.', async pin => {
      const k = await checkPin(pin); if (!k) return;
      await save(); start();
    }, () => start());
  }
  { b.disabled = true; const ok = await save(); b.disabled = false; if (ok) { sheet(false); start() } else pinAllDraw() }
});
async function pinPolicy() {
  const rule = pinRule();
  if (rule === false && KEY && await kvGet('pin')) { await saveNoPin(KEY); toast('The PIN lock is now off on this phone') }
  if (rule === true && await kvGet('nopin')) {
    if (RAW) { PENDING = RAW; pinSetup(); $('pinnote').textContent = 'The PIN lock was turned on. Choose a PIN for this phone.'; return false }
    const m = 'The PIN lock was turned on. Enter your passphrase, then choose a PIN.';
    try { sessionStorage.setItem('lockmsg', m) } catch (e) {} // kept if the app reloads for an update
    await forget(); location.hash = ''; screen('lock'); $('lockerr').textContent = m; $('pass').focus(); return false;
  }
  return true;
}
async function start() {
  if (!(await pinPolicy())) return;
  cacheAll(); upRender(); pump(); syncPending();
  if (!started) { started = true; addEventListener('hashchange', route) }
  if (!location.hash || location.hash === '#') {
    // open straight into a trip that is happening now
    const live = INDEX.trips.find(t => { const n = nowIn(t.timezone).date; return n >= (t.leave || t.start) && dayNum(n) <= dayNum(t.end) + 1 });
    const shared = (await sharedKeys()).length, to = live || (shared && INDEX.trips.length === 1 && INDEX.trips[0]);
    if (to) { location.replace('#/' + to.id); }
    else if (shared) toast(`Open the trip to add your ${shared} shared photo${shared > 1 ? 's' : ''} to`, 6000);
  }
  route();
}
async function cacheAll() {
  // the service worker saves every trip with the app; check they are there (and fetch any the browser dropped)
  let ok = 0;
  if (navigator.serviceWorker) await Promise.race([navigator.serviceWorker.ready, new Promise(r => setTimeout(r, 120000))]);
  for (const t of INDEX.trips) { const u = 'trips/' + t.id + '.bin'; try { if (!(await caches.match(u))) await fetch(u); if (await caches.match(u)) ok++ } catch (e) {} }
  const o = $('offline'); if (o) o.textContent = ok === INDEX.trips.length ? `All ${ok} trip${ok > 1 ? 's' : ''} saved for offline use.` : 'Some trips aren’t saved offline yet: open this page once with a connection.';
}

function renderHome() {
  $('newsbtn').hidden = !(INDEX.notes || []).length;
  const trips = [...INDEX.trips].sort((a, b) => a.start.localeCompare(b.start));
  const up = trips.filter(t => t.end >= nowIn(t.timezone).date), past = trips.filter(t => t.end < nowIn(t.timezone).date).reverse();
  const card = t => { const today = nowIn(t.timezone).date, d = dayNum(t.start) - dayNum(today); const when = t.leave === today ? 'Departure day' : d > 0 ? `In ${d} day${d > 1 ? 's' : ''}` : t.end >= today ? 'Happening now' : '';
    return `<a class="trip" href="#/${esc(t.id)}" style="--c:${esc(t.accent || '#c4261a')}"><h2>${esc(t.title)}</h2><p>${esc(t.subtitle)}</p>${when ? `<p class="when">${when}</p>` : ''}</a>` };
  $('triplist').innerHTML = (up.length ? up.map(card).join('') : '<p class="note">No upcoming trips.</p>') + (past.length ? '<h3>Past trips</h3>' + past.map(card).join('') : '');
}

/* What's new: patch-notes.json, sealed into each passphrase's slot by the build */
function newsSheet(on) {
  if (on) {
    $('newsbody').innerHTML = (INDEX.notes || []).map(n => `<h3>${esc(new Date(n.date + 'T00:00:00Z').toLocaleDateString('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'long', year: 'numeric' }))}</h3><ul>${n.items.map(t => `<li>${esc(t)}</li>`).join('')}</ul>`).join('');
    $('news').hidden = false; $('news').querySelector('.panel').scrollTop = 0; $('newsx').focus();
  } else { $('news').hidden = true; if (!$('home').hidden) $('newsbtn').focus({ preventScroll: true }) }
}
$('newsbtn').onclick = () => newsSheet(true);
$('news').addEventListener('click', e => { if (e.target.closest('[data-newsclose]')) newsSheet(false) });

async function route() {
  if (!INDEX) return;
  const h = location.hash.replace(/^#\/?/, '');
  $('news').hidden = true;
  if (!h) { TRIP = null; document.documentElement.style.removeProperty('--accent'); screen('home'); renderHome(); return }
  const [id, sub = ''] = h.split('/');
  if (id !== TRIP_ID || !TRIP) {
    const meta = INDEX.trips.find(t => t.id === id); if (!meta) { location.hash = '#/'; return }
    if (!TRIPMEM.has(id)) screen('loading'); // decrypting takes a moment on a phone
    try { TRIP = await getTrip(id); TRIP_ID = id } catch (e) { toast('Couldn’t open that trip offline'); location.hash = '#/'; return }
    openTrip(); takeShared();
    // the address still names an earlier day (left open overnight, then unlocked or reloaded): show today
    const ti = todayIdx(), m = sub.match(/^day-(.+)$/);
    if (m && ti >= 0 && m[1] < D()[ti].date) return go('day-' + D()[ti].date);
  }
  showSub(sub);
}

/* ---------- one trip (ported from the original single-trip app) ---------- */
let cur = 0, SHOWS = [], timer = null;
const D = () => TRIP.days;
function regShow(big, sub, en) { SHOWS.push({ big, sub, en }); return SHOWS.length - 1 }
const showBtns = i => `<button class="b" data-show="${i}">${ico.show}Show staff</button>`;
// trip.json keeps plain Amap web links (uri.amap.com/search?keyword=&city=); on a phone they open the Amap app with the
// place already searched. Android goes straight to the app, or to the web link if it isn't installed. iPhone goes through
// Amap's web page, which opens the app itself (callnative): a direct iosamap:// link fails when Amap isn't installed.
const IOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1);
function amapUrl(web) {
  let u; try { u = new URL(web) } catch { return web }
  const q = u.searchParams.get('keyword'), city = u.searchParams.get('city') || '';
  if (u.hostname !== 'uri.amap.com' || u.pathname !== '/search' || !q) return web;
  if (IOS) { u.searchParams.set('src', 'trips'); u.searchParams.set('callnative', '1'); return u.href }
  if (!/Android/.test(navigator.userAgent)) return web;
  // the app's link has no city field, so the city goes in the search text
  return `intent://poi?sourceApplication=trips&keywords=${encodeURIComponent(q.startsWith(city) ? q : city + ' ' + q)}&dev=0`
    + `#Intent;scheme=androidamap;action=android.intent.action.VIEW;category=android.intent.category.BROWSABLE;S.browser_fallback_url=${encodeURIComponent(web)};end`;
}
const mapBtn = u => `<a class="b map" href="${esc(amapUrl(u))}" aria-label="Open in Amap">${ico.map}Map</a>`;
// text that copies itself when tapped
const cp = (k, s, cls = '', what = '') => `<button class="cp ${cls}" data-copy="${k}"${what ? ` data-what="${what}"` : ''}>${esc(s)}${ico.copy}</button>`;
const ph = a => a && a.length ? `<button class="b" data-ph="${a.join(',')}">${ico.cam}${a.length > 1 ? a.length + ' photos' : 'Photo'}</button>` : '';
function todayIdx() {
  const n = nowIn(TRIP.timezone); const i = D().findIndex(d => d.date === n.date); if (i >= 0) return i;
  const last = D()[D().length - 1]; return dayNum(n.date) === dayNum(last.date) + 1 && last.rows.some(r => r.nextDay) ? D().length - 1 : -1;
}
// a day marked "pre" (the evening you leave) is shown, but not counted as a day of the trip
const dayName = i => D()[i].pre ? 'Departure day' : `Day ${i + 1 - D().slice(0, i).filter(d => d.pre).length}`;
function nowRow(di) {
  if (todayIdx() !== di) return -1; const n = nowIn(TRIP.timezone); const min = n.date === D()[di].date ? n.min : n.min + 1440;
  let k = -1; D()[di].rows.forEach((r, i) => { const s = startMin(r); if (s != null && s <= min) k = i }); return k;
}
// a row with "options" (choose one): the choices side by side under the row's own text
const optsHTML = o => `<div class="opts">${o.map((x, k) => `<div class="op"><span class="opl">Option ${'ABCD'[k]}</span><b>${md(x.t)}</b>${x.main.map(m => `<p>${md(m)}</p>`).join('')}${x.amap ? mapBtn(x.amap) : ''}</div>`).join('')}</div>`;
function rowHTML(r, i, now) {
  const cls = [r.travel ? 'tr' : '', r.meal ? 'ml' : '', i === now ? 'now' : '', i < now ? 'past' : ''].join(' ');
  const [, a, ap, z] = t12(r.time.replace('–', ' to ')).match(/^([\d:]+)\u00a0([AP]M)(.*)$/) || [0, r.time, '', ''], t = `${esc(a)}<small class="ap">${ap}</small>${z.trim() ? `<small>${esc(z.trim())}</small>` : ''}`;
  let h = `<li class="${cls}" id="r${i}"><div class="t">${t}</div><div class="c">`;
  if (i === now) h += '<span class="tag">Now</span>';
  h += r.main.map(x => `<p>${md(x)}</p>`).join('');
  if (r.eat) { const e = r.eat; h += `<div class="eat"><div class="eatl">Eat</div><p>${md(e.t)}</p>`;
    if (e.dp) { const zh = e.dishes.map(zhOf).filter(Boolean); const k = regShow(e.dp, zh.join('\n'), e.t); h += cp(k, e.dp, 'dp') + '<p class="note">Dianping name</p>';
      const tips = (e.dishes.length ? '<ol>' + e.dishes.map(d => `<li>${md(d)}</li>`).join('') + '</ol>' : '') + e.notes.map(x => `<p class="note">${md(x)}</p>`).join(''), id = D()[cur].date + '/' + i;
      if (tips) h += `<details class="order" data-fold="${id}"${foldOpen[id] ?? i === now ? ' open' : ''}><summary>${e.dishes.length ? 'What to order' : ''}${e.dishes.length && e.notes.length ? ' and tips' : e.notes.length ? 'Tips' : ''}</summary>${tips}</details>`;
      h += `<div class="btns">${e.amap ? mapBtn(e.amap) : ''}${showBtns(k)}</div>` }
    else { if (e.dishes.length) h += '<ol>' + e.dishes.map(d => `<li>${md(d)}</li>`).join('') + '</ol>'; h += e.notes.map(x => `<p class="note">${md(x)}</p>`).join('') }
    h += '</div>' }
  if (r.amap || r.imgs) h += `<div class="btns">${r.amap ? mapBtn(r.amap) : ''}${ph(r.imgs)}</div>`;
  return h + `</div>${r.options ? optsHTML(r.options) : ''}</li>`;
}
// bookings needed on day d: flights and trains that day (and just after midnight, for the evening you leave and
// for a day that runs past midnight), and the hotel. Uses "date" (flights, trains) and "in"/"out" (hotels).
const foldOpen = {}; // what was opened or closed by hand (bookings, "What to order"): kept when the day is redrawn
const tkt = t => `${et(t)} <span class="nw">(ticket: ${esc(t)})</span>`;
function bookHTML(d) {
  const next = new Date((dayNum(d.date) + 1) * 864e5).toISOString().slice(0, 10), late = d.pre || d.rows.some(r => r.nextDay);
  const on = x => x.date && (x.date === d.date || (late && x.date === next)), names = []; let h = '';
  const line = (no, text, small, btns) => `<div class="bk"><b>${esc(no)}</b><div>${text}<div class="note">${small}</div>${btns ? `<div class="btns">${btns}</div>` : ''}</div></div>`;
  const show = (k, t) => `<button class="b" data-show="${k}">${ico.show}${t}</button>`;
  for (const f of (TRIP.flights || []).filter(on)) { names.push(f.no); const k = regShow(f.ref, f.no, `Booking reference · ${f.route} · ${f.day} ${f.time}`);
    h += line(f.no, esc(f.route), `${esc(f.day)} · ${tkt(f.time)} · Ref. <b>${esc(f.ref)}</b>`, `<button class="b" data-copy="${k}">${ico.copy}Copy ref.</button>${show(k, 'Show')}${mailBtn(f.mail)}`) }
  for (const f of (TRIP.trains || []).filter(on)) { names.push(f.no); const k = regShow(f.no, [f.zh, f.time].filter(Boolean).join('\n'), `${f.route} · ${f.day}`);
    h += line(f.no, esc(f.route), `${esc(f.day)} · ${tkt(f.time)}${f.note ? '<br>' + et(f.note) : ''}`, show(k, 'Show staff') + mailBtn(f.mail)) }
  for (const f of (TRIP.tickets || []).filter(x => x.date === d.date)) { names.push(f.n); const k = regShow(f.zh, [`${+f.date.slice(5, 7)}月${+f.date.slice(8)}日 ${f.time} ${f.codes ? '取票' : '入园'}`, f.seats, '订单号', f.ref, ...(f.codes ? ['取票码', ...f.codes] : [])].filter(Boolean).join('\n'), f.codes ? `Collect tickets · ${f.n} · ${f.by} booking no. and voucher codes` : `Entry · ${f.n} · ${f.by} booking no.`), c = regShow(f.ref, '', f.n);
    h += line('Ticket', esc(f.n), `${esc(f.day)} · ${et(f.time)}<br>${esc(f.what)}${f.seats ? `<br>Seats <b>${esc(f.seats)}</b>` : ''}<br>${esc(f.by)} ${cp(c, f.ref)}${(f.codes || []).map((x, i) => `<br>Voucher ${i + 1}: ${cp(regShow(x, '', f.n), x)}`).join('')}`, (f.qr?.length ? `<button class="b map" data-ph="${f.qr.join(',')}" data-qr="${esc(f.seats)}">${ico.show}QR code${f.qr.length > 1 ? 's' : ''}</button>` : '') + show(k, 'Show staff') + (f.tel ? callBtn(f.tel) : '') + mailBtn(f.mail)) }
  for (const o of (TRIP.hotels || []).filter(o => o.in && o.in <= d.date && d.date <= o.out).sort((a, b) => a.in.localeCompare(b.in))) {
    const what = d.date === o.out ? 'Check out' : d.date === o.in ? 'Check in' : 'Hotel'; names.push(o.n.split(',')[0]);
    const k = regShow(o.zh, [o.az, telCN(o.tel)].filter(Boolean).join('\n'), o.n), c = regShow(o.conf, '', o.n);
    h += line(what, esc(o.n), `${o.conf ? 'Conf. ' + cp(c, o.conf) : ''}${o.name ? ' · ' + esc(o.name) : ''}`, `${o.map ? mapBtn(o.map) : ''}${show(k, 'Show driver')}${o.tel ? callBtn(o.tel) : ''}${mailBtn(o.mail)}`) }
  if (!h) return '';
  return `<details class="book" data-fold="${esc(d.date)}"${foldOpen[d.date] ? ' open' : ''}><summary><b>Bookings</b> <span>${esc(names.join(' · '))}</span></summary>${h}</details>`;
}
$('day').addEventListener('click', e => { const s = e.target.closest('summary'), f = s && s.parentElement; if (f && f.dataset.fold) foldOpen[f.dataset.fold] = !f.open });
// phone numbers: "+86 28 8888 9999" is dialled as is; in China it reads 028 8888 9999
const telCN = t => t ? t.replace(/^\+86 (?=\d{2} )/, '0').replace(/^\+86 /, '') : '';
// Booking emails: "mail" (one key, or a list) names saved copies in the trip's "emails", so they open offline, on every phone.
// Not a link into the Gmail app: Android's takes none from a web page.
const mailBtn = m => [].concat(m || []).filter(k => TRIP.emails?.[k]).map(k => `<button class="b" data-mail="${esc(k)}">${ico.mail}${esc(TRIP.emails[k].t || 'Email')}</button>`).join('');
let mailFrom = null; // the button that opened it gets the focus back
function mailSheet(k, from) {
  const m = k && TRIP?.emails?.[k]; if (!m) { $('mail').hidden = true; $('mailbody').innerHTML = ''; if (mailFrom?.isConnected) mailFrom.focus({ preventScroll: true }); mailFrom = null; return }
  let h = `<h3>${esc(m.s)}</h3><p class="note">From ${esc(m.f)} · ${esc(m.d)}</p>${m.warn ? `<p class="mwarn">${esc(m.warn)}</p>` : ''}`, dl = '';
  const flush = () => { if (dl) h += `<dl class="kv">${dl}</dl>`; dl = '' };
  for (const x of m.b) { if (Array.isArray(x)) dl += `<dt>${esc(x[0])}</dt><dd>${esc(x[1])}</dd>`; else { flush(); h += x.h ? `<h4>${esc(x.h)}</h4>` : `<p>${esc(x)}</p>` } }
  flush();
  h += `<p class="note mfoot">Saved copy of the main details; PINs, card, passport and ticket numbers are left out. The original is in ${esc(m.box)}: copy this search and paste it in the Gmail app.</p><div class="btns"><button class="b" data-mailq="${esc(m.q)}">${ico.copy}Copy search</button>${/^https:/.test(m.u) ? `<a class="b" href="${esc(m.u)}" target="_blank" rel="noopener">${ico.mail}Gmail on the web</a>` : ''}</div>`;
  $('mailbody').innerHTML = h; mailFrom = from || null; $('mail').hidden = false; $('mail').querySelector('.panel').scrollTop = 0; $('mailx').focus();
}
$('mail').addEventListener('click', async e => {
  if (e.target.closest('[data-mailclose]')) return mailSheet();
  const q = e.target.closest('[data-mailq]'); if (q) try { await navigator.clipboard.writeText(q.dataset.mailq); toast('Copied ' + q.dataset.mailq) } catch (x) { toast('Copy not allowed here') }
});
const callBtn = (t, label) => `<a class="b" href="tel:${esc(t.replace(/[^\d+]/g, ''))}">${ico.tel}${esc(label || 'Call')}</a>`;

/* ---------- "Jump to now": shown when the current stop is out of sight ---------- */
function drawJump() {
  const b = $('jump'); if (!TRIP || $('tripview').hidden || !$('plan').classList.contains('on')) { b.hidden = true; return }
  const ti = todayIdx(); if (ti < 0 || !$('found').hidden) { b.hidden = true; return }
  if (cur !== ti) { b.textContent = 'Go to today'; b.hidden = false; return }
  const r = document.querySelector('.tl .now'); if (!r) { b.hidden = true; return }
  const q = r.getBoundingClientRect(), up = q.bottom < 40, down = q.top > innerHeight - 110;
  b.textContent = (up ? '↑' : '↓') + ' Jump to now'; b.hidden = !(up || down);
}
addEventListener('scroll', drawJump, { passive: true }); addEventListener('resize', drawJump);
$('jump').onclick = () => {
  const ti = todayIdx(); if (ti < 0) return;
  if (cur !== ti) { route.did = 0; scrollTo(0, 0); go('day-' + D()[ti].date) }
  else { const r = document.querySelector('.tl .now'); r && r.scrollIntoView({ block: r.offsetHeight > innerHeight * .7 ? 'start' : 'center', behavior: 'smooth' }) }
  setTimeout(drawJump, 50);
};

/* ---------- Help: emergency numbers, hotels, phrases (trip.json "emergency", "phrases"); works offline ---------- */
const phraseBtns = l => `<div class="phr">${l.map(x => `<button data-show="${regShow(x[0], '', x[1])}"><b>${esc(x[0])}</b>${esc(x[1])}</button>`).join('')}</div>`;
function renderHelp() {
  const e = TRIP.emergency || {}, today = nowIn(TRIP.timezone).date; let h = '';
  if (e.numbers) h += `<div class="sos">${e.numbers.map(x => `<a href="tel:${esc(x.tel)}"><strong>${esc(x.tel)}</strong>${esc(x.n)} <span class="zh">${esc(x.zh)}</span></a>`).join('')}</div>`;
  if (e.note) h += `<p class="note">${esc(e.note)}</p>`;
  if (e.phrases) h += phraseBtns(e.phrases);
  const hs = (TRIP.hotels || []).slice().sort((a, b) => (today >= a.out) - (today >= b.out)); // the hotel you've left goes last
  if (hs.length) h += '<h3>Hotels</h3>' + hs.map(o => { const k = regShow(o.zh, [o.az, telCN(o.tel)].filter(Boolean).join('\n'), o.n), c = o.tel && regShow('请帮我拨打这个电话', telCN(o.tel) + '\n' + o.zh, 'Please call this number for me');
    return `<div class="card"><h4>${esc(o.n)}</h4><p class="note" style="margin:0">${esc(o.dates)}${o.tel ? ' · ' + esc(o.tel) : ''}</p><div class="btns">${o.tel ? callBtn(o.tel) : ''}<button class="b" data-show="${k}">${ico.show}Show driver</button>${o.tel ? `<button class="b" data-show="${c}">${ico.show}Ask someone to call</button>` : ''}</div></div>` }).join('');
  h += '<h3>Other contacts</h3>' + (e.contacts || []).map(x => `<div class="card"><h4>${esc(x.n)}</h4><p class="note" style="margin:0">${esc(x.tel)}${x.note ? ' · ' + esc(x.note) : ''}</p><div class="btns">${callBtn(x.tel)}</div></div>`).join('')
    + (e.insurer ? `<div class="card"><h4>${esc(e.insurer.n)}</h4><p class="note" style="margin:0">${esc(e.insurer.tel)}${e.insurer.policy ? ' · Policy ' + esc(e.insurer.policy) : ''}</p><div class="btns">${callBtn(e.insurer.tel)}</div></div>` : '<p class="note">Your travel insurer’s hotline isn’t added yet. Keep the policy handy.</p>');
  for (const [g, l] of Object.entries(TRIP.phrases || {})) h += `<h3>${esc(g)}</h3>` + phraseBtns(l);
  $('helpbody').innerHTML = h;
}
function helpSheet(on) { if (on) { if (!TRIP) return; renderHelp(); $('help').hidden = false; $('help').querySelector('.panel').scrollTop = 0; $('helpx').focus() } else { $('help').hidden = true; if (!$('tripview').hidden) $('helpbtn').focus({ preventScroll: true }) } }
$('helpbtn').onclick = () => helpSheet(true);
$('help').addEventListener('click', e => { if (e.target.closest('[data-helpclose]')) helpSheet(false) });

function renderStrip() { const ti = todayIdx(); $('strip').innerHTML = D().map((d, i) => `<button data-d="${i}" aria-current="${i === cur}" class="${i === ti ? 'today' : ''}"><span>${esc(d.dow)}</span><strong>${+d.date.slice(8)}</strong><em>${esc(d.short || d.city)}</em></button>`).join('') }
function renderDay() {
  const d = D()[cur], now = nowRow(cur);
  $('day').innerHTML = `<div class="dayhead"><div><div class="city">${esc(fmtDay(d.date))} · ${esc(d.city)}</div><h2>${md(d.title)}</h2></div><div class="navbtns"><button id="pv" aria-label="Previous day">‹</button><button id="nx" aria-label="Next day">›</button></div></div>${bookHTML(d)}<ol class="tl">${d.rows.map((r, i) => rowHTML(r, i, now)).join('')}</ol>`
    + (d.photos && d.photos.length ? `<p class="photos">Photos: ${d.photos.map(p => `<a href="${esc(p.u)}" target="_blank" rel="noopener">${esc(p.n)}</a>`).join('')}</p>` : '');
  $('pv').disabled = cur === 0; $('nx').disabled = cur === D().length - 1;
  $('pv').onclick = () => go('day-' + D()[cur - 1].date); $('nx').onclick = () => go('day-' + D()[cur + 1].date);
  drawJump();
}
/* ---------- search the plan: every day's stops, in English or Chinese; works offline ---------- */
// lower case, without accents, straight quotes: one character in, one out, so matches can be marked in the original
const fold = s => [...String(s ?? '')].map(c => { const f = c.normalize('NFD')[0].toLowerCase(); return f.length === c.length ? f : c }).join('').replace(/[‘’]/g, "'").replace(/[“”]/g, '"').replace(/\u00a0/g, ' ');
// each word as a pattern that also passes over ' and -, so "laoer" finds "Lao'er"
const findWords = () => fold($('q').value).split(/[\s,]+/).map(w => w.replace(/['-]/g, '')).filter(Boolean).map(w => ({ w, re: new RegExp([...w].map(c => c.replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&')).join("['-]?"), 'g') }));
const has = (text, x) => text.search(x.re) >= 0;
function markWords(s, words) {
  const f = fold(s), on = new Array(s.length).fill(false); let h = '', was = false;
  for (const x of words) for (const m of f.matchAll(x.re)) on.fill(true, m.index, m.index + m[0].length);
  for (let i = 0; i < s.length; i++) { if (on[i] !== was) { h += on[i] ? '<mark>' : '</mark>'; was = on[i] } h += esc(s[i]) }
  return h + (was ? '</mark>' : '');
}
const plain = s => t12(s).replace(/\*\*/g, '');
function drawFound() {
  const words = findWords(), on = words.length > 0; $('qx').hidden = !$('q').value; $('found').hidden = !on; $('day').hidden = on; drawJump();
  if (!on) { $('found').innerHTML = ''; return }
  // only days, dates and months typed, with at least one name among them
  const onlyDate = words.some(x => /\D/.test(x.w)) && words.every(x => /^(\d{1,2}|mon(day)?|tue(sday)?|wed(nesday)?|thu(rsday)?|fri(day)?|sat(urday)?|sun(day)?|jan(uary)?|feb(ruary)?|mar(ch)?|apr(il)?|may|june?|july?|aug(ust)?|sept?(ember)?|oct(ober)?|nov(ember)?|dec(ember)?)$/.test(x.w));
  let h = '', n = 0;
  D().forEach((d, di) => {
    const at = new Date(d.date + 'T00:00:00Z'), long = o => at.toLocaleDateString('en-GB', { timeZone: 'UTC', ...o }), date = fold([fmtDay(d.date), long({ weekday: 'long' }), long({ month: 'long' })].join(' '));
    const day = fold([date, dayName(di), d.city, d.title].join(' ')), dates = date.split(/[\s,]+/); let l = '';
    // "15 jan" or "friday" asks for the day itself, not for every stop with a 15 in it
    if (!onlyDate) d.rows.forEach((r, i) => {
      const e = r.eat, extra = [...(e ? [e.t, e.dp, ...e.dishes, ...e.notes] : []), ...(r.options || []).flatMap(o => [o.t, ...o.main])].filter(Boolean).map(plain), main = r.main.map(plain).join(' '), text = fold([t12(r.time), main, ...extra].join(' '));
      // all words must be there; the day's own words ("fri", "chongqing") help narrow, but don't list every stop
      if (!words.some(x => has(text, x)) || !words.every(x => has(text, x) || has(day, x))) return;
      const more = extra.filter(t => words.some(x => has(fold(t), x) && !has(fold(main), x))); n++;
      l += `<button class="fr" data-day="${esc(d.date)}" data-row="${i}"><span class="ft">${et(r.time)}</span><span>${markWords(main, words)}${more.map(x => `<small>${markWords(x, words)}</small>`).join('')}</span></button>`;
    });
    if (!l && !(onlyDate ? words.every(x => dates.includes(x.w)) : words.every(x => has(day, x)))) return;
    h += `<button class="fd" data-day="${esc(d.date)}"><b>${esc(fmtDay(d.date))} · ${esc(d.city)}</b><span>${markWords(plain(d.title), words)}</span></button>${l}`; if (!l) n++;
  });
  $('found').innerHTML = `<p class="note" role="status">${n ? `${n} result${n > 1 ? 's' : ''}` : 'Nothing in the plan matches. Try fewer letters, or the Chinese name.'}</p>` + h;
}
function clearFind() { $('q').value = ''; drawFound() }
$('q').addEventListener('input', drawFound);
$('q').addEventListener('keydown', e => { if (e.key === 'Escape') clearFind() });
$('find').onsubmit = e => { e.preventDefault(); $('q').blur() }; // the keyboard's Search key only puts the keyboard away
$('qx').onclick = () => { clearFind(); $('q').focus() };
$('found').addEventListener('click', e => {
  const b = e.target.closest('[data-day]'); if (!b) return; const { day, row } = b.dataset, words = findWords();
  if (row != null) { const x = D().find(d => d.date === day).rows[row].eat; if (x && x.dp && words.some(k => has(fold([...x.dishes, ...x.notes].map(plain).join(' ')), k))) foldOpen[day + '/' + row] = true }
  route.did = 1; $('q').blur(); go('day-' + day);
  const r = row != null ? $('r' + row) : $('day'); if (row != null) r.classList.add('hit');
  r.scrollIntoView({ block: row != null && r.offsetHeight < innerHeight * .7 ? 'center' : 'start' }); drawJump();
});

// the top bar: the trip's name; during the trip the day and time, and the big header is not shown (body.live)
function drawBar() {
  const ti = todayIdx(), live = ti >= 0 && !D()[ti].pre, b = $('tbtitle'); document.body.classList.toggle('live', live);
  if (!live) { b.textContent = TRIP.title; return }
  const f = tz => new Intl.DateTimeFormat('en-US', { timeZone: tz, hour: 'numeric', minute: '2-digit' }).format(new Date()), t = f(TRIP.timezone);
  const x = `${dayName(ti)} of ${D().filter(d => !d.pre).length}|${t} · ${t === f() ? fmtDay(D()[ti].date) : TRIP.clockLabel || 'local time'}`;
  if (b.dataset.x !== x || !b.firstElementChild) { b.dataset.x = x; b.innerHTML = x.split('|').map((y, i) => i ? `<small>${esc(y)}</small>` : `<span>${esc(y)}</span>`).join('') }
}
function renderHeader() {
  const n = nowIn(TRIP.timezone), ti = todayIdx(); const dd = dayNum(TRIP.start) - dayNum(n.date);
  const note = TRIP.countdownNote || '', st = ti >= 0 ? [dayName(ti) + (D()[ti].pre ? '' : ' of ' + D().filter(d => !d.pre).length), D()[ti].pre && note || fmtDay(D()[ti].date)]
    : dd > 0 ? [`${dd} day${dd > 1 ? 's' : ''} to go`, note] : ['Trip complete'];
  $('status').innerHTML = st.filter(Boolean).map(x => `<span>${et(x)}</span>`).join(' · ');
  drawBar();
  const nc = $('nowcard'); if (ti < 0) { nc.innerHTML = ''; return }
  const d = D()[ti], k = nowRow(ti); const nxt = d.rows[k + 1], cr = d.rows[k]; let h = '';
  const lbl = r => et((r.main[0] || (r.eat && r.eat.t) || '').replace(/\*\*/g, '')).slice(0, 140);
  if (cr) h += `<small>Now · ${et(cr.time)}</small><b>${lbl(cr)}</b>`;
  if (nxt) h += `<small style="margin-top:8px">Next · ${et(nxt.time)}</small><b>${lbl(nxt)}</b>`;
  const op = (cr && cr.options) || (nxt && nxt.options), am = (nxt && nxt.amap) || (cr && cr.amap); // while choosing: a map for each option
  if (op) h += `<div class="row2">${op.filter(o => o.amap).map(o => `<a class="b" href="${esc(amapUrl(o.amap))}" aria-label="Open ${esc(o.short || o.t)} in Amap">${ico.map}${esc(o.short || o.t)}</a>`).join('')}</div>`;
  else if (am) h += `<div class="row2"><a class="b" href="${esc(amapUrl(am))}" aria-label="Open in Amap">${ico.map}Map</a></div>`;
  nc.innerHTML = h;
}
function renderStay() {
  let h = '';
  if (TRIP.hotels?.length) h += `<h3>Hotels</h3>` + TRIP.hotels.map(o => { const k = regShow(o.zh, o.az, o.n), c = regShow(o.conf, '', o.n), d = regShow(o.zh, [o.az, telCN(o.tel)].filter(Boolean).join('\n'), o.n);
    return `<div class="card"><h4>${esc(o.n)}</h4>${cp(k, o.zh, 'zh big')}${cp(k, o.az, 'zh', 'az')}<p class="note" style="margin:0">${esc(o.a)}</p><dl class="kv"><dt>Dates</dt><dd>${esc(o.dates)}</dd>${o.conf ? `<dt>Conf.</dt><dd>${cp(c, o.conf)}</dd>` : ''}${o.name ? `<dt>Name</dt><dd>${esc(o.name)}</dd>` : ''}${o.price ? `<dt>Price</dt><dd>${esc(o.price)}</dd>` : ''}${o.tel ? `<dt>Phone</dt><dd>${esc(o.tel)}</dd>` : ''}</dl><div class="btns">${o.map ? mapBtn(o.map) : ''}<button class="b" data-show="${d}">${ico.show}Show driver</button>${o.tel ? callBtn(o.tel) : ''}${mailBtn(o.mail)}</div></div>` }).join('');
  const row = (f, end) => `<div class="flt"><span class="n">${esc(f.no)}</span><span>${esc(f.route)}<br><span class="w">${esc(f.day)} · ${tkt(f.time)}</span>${f.note ? `<br><span class="w">${et(f.note)}</span>` : ''}${f.mail ? `<div class="btns">${mailBtn(f.mail)}</div>` : ''}</span>${end}</div>`;
  if (TRIP.flights?.length) h += `<h3>${esc(TRIP.flightsTitle || 'Flights')}</h3><div class="card">` + TRIP.flights.map(f => row(f, cp(regShow(f.ref, f.no, f.route), f.ref, 'w'))).join('') + `</div>`;
  if (TRIP.trains?.length) h += `<h3>Trains</h3><div class="card">` + TRIP.trains.map(f => row(f, '<span></span>')).join('') + `</div>` + (TRIP.trainsNote ? `<p class="note">${et(TRIP.trainsNote)}</p>` : '');
  $('stay').innerHTML = h || '<p class="note">Nothing here yet.</p>';
}
function renderFood() {
  let h = (TRIP.mustTry || []).map(m => `<h3>${esc(m.title)}</h3><div class="card">${m.zh ? `<div class="dp">${esc(m.zh)}</div>` : ''}<p class="note">${esc(m.note)}</p><div class="btns">${ph(m.imgs)}</div></div>`).join('');
  if (TRIP.spice) h += `<h3>Spice level</h3><p class="note" style="margin-top:-4px">${esc(TRIP.spice.note)}</p><div class="spice">` + TRIP.spice.levels.map(x => `<button data-show="${regShow(x[0], '', x[1] + ' spice')}"><b>${esc(x[0])}</b>${esc(x[1])}</button>`).join('') + '</div>';
  if (TRIP.phrases?.Eating) h += '<h3>Phrases to show staff</h3>' + phraseBtns(TRIP.phrases.Eating);
  h += Object.entries(TRIP.food || {}).map(([city, rows]) => `<h3>${esc(city)}</h3><div class="food">` + rows.map(r => { const zh = zhOf(r.name); return `<div class="fi">${zh ? cp(regShow(zh, '', ''), r.name, 'name') : `<b>${esc(r.name)}</b>`}<span class="note">${esc(r.where)}${r.price && r.price !== '—' ? ' · ~¥' + esc(r.price) : ''}</span><div>${esc(r.order)}</div>${zh || r.amap ? `<div class="btns">${r.amap ? mapBtn(r.amap) : ''}${zh ? showBtns(regShow(zh, '', r.name.replace(/\s*\([^)]*\)/, ''))) : ''}</div>` : ''}</div>` }).join('') + '</div>').join('');
  if (TRIP.foodNote) h += `<p class="note" style="margin-top:14px">${et(TRIP.foodNote)}</p>`;
  $('food').innerHTML = h || '<p class="note">Nothing here yet.</p>';
}
/* ---------- to-do ticks, shared by everyone (setup: docs/tick-sync.md) ----------
   Every tick is saved on this phone first, then merged into ticks/<trip id>.json in a private GitHub
   repository. Its name and token are sealed into every passphrase (access.json "sync"). For each item the
   latest change wins. Item = { v: ticked, t: time of the change }; the file holds no to-do text. */
const lsGet = (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d } catch (e) { return d } };
const lsSet = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)) } catch (e) {} };
// an item is known by its "id" in trip.json, else by a hash of its text
const todoId = t => { if (t.id) return t.id; let h = 0x811c9dc5; for (const b of new TextEncoder().encode(t.t)) h = Math.imul(h ^ b, 0x01000193); return 'h' + (h >>> 0).toString(36) };
const getTicks = id => lsGet('ticks:' + id, {});
const pendTicks = (id, on) => { const p = lsGet('tickspending', {}); if (on) p[id] = 1; else delete p[id]; lsSet('tickspending', p) };
// ticks saved by earlier versions were by position; time 1 = older than any change made since
function moveOldTicks() {
  if (localStorage.getItem('ticks:' + TRIP_ID)) return;
  const old = lsGet('todo:' + TRIP_ID, {}), n = {};
  (TRIP.todo || []).forEach((t, i) => { if (old[i]) n[todoId(t)] = { v: true, t: 1 } });
  lsSet('ticks:' + TRIP_ID, n); if (Object.keys(n).length) pendTicks(TRIP_ID, true);
}
const newer = (a, b) => !a ? b : !b ? a : a.t !== b.t ? (a.t > b.t ? a : b) : a.v ? a : b;
const mergeTicks = (a, b) => { const o = {}; for (const k of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) { const x = newer(a[k], b[k]); o[k] = { v: !!x.v, t: +x.t || 0 } } return o };
const sameTicks = (a, b) => JSON.stringify(mergeTicks(a, {})) === JSON.stringify(mergeTicks(b, {}));
let tstat = {}, tbusyIds = new Set(), tagain = new Set();
async function syncTicks(id) {
  const c = INDEX && INDEX.sync; if (!c || !KEY) return;
  if (tbusyIds.has(id)) { tagain.add(id); return }
  tbusyIds.add(id);
  const path = `https://api.github.com/repos/${c.repo}/contents/ticks/${encodeURIComponent(id)}.json`;
  const lim = () => { const a = new AbortController(); setTimeout(() => a.abort(), 20000); return { signal: a.signal } };
  try {
    for (let n = 0; ; n++) {
      let remote = {}, sha;
      try { const j = await ghJson(path, c, lim()); sha = j.sha; remote = JSON.parse(atob(j.content.replace(/\s/g, ''))).items || {} } catch (e) { if (e.status !== 404) throw e }
      const local = getTicks(id), all = mergeTicks(local, remote);
      if (!sameTicks(local, all)) { lsSet('ticks:' + id, all); if (id === TRIP_ID) drawTicks() }
      if (sameTicks(all, remote)) { pendTicks(id, false); break }
      try { await ghJson(path, c, { method: 'PUT', body: JSON.stringify({ message: 'To-do ticks: ' + id, content: btoa(JSON.stringify({ v: 1, items: all }, null, 1) + '\n'), ...(sha && { sha }) }), ...lim() }) }
      catch (e) { if ((e.status !== 409 && e.status !== 422) || n >= 5) throw e; await new Promise(r => setTimeout(r, 300 + Math.random() * 1200)); continue } // someone else saved first: read again and merge
      if (sameTicks(getTicks(id), all)) { pendTicks(id, false); break } // else ticked again meanwhile: once more
    }
    tstat[id] = { at: Date.now() };
  } catch (e) { tstat[id] = { err: e } }
  tbusyIds.delete(id); tickNote();
  if (tagain.delete(id) && !tstat[id].err) syncTicks(id);
}
const syncPending = () => { for (const id of Object.keys(lsGet('tickspending', {}))) if (INDEX && INDEX.trips.some(t => t.id === id)) syncTicks(id) };
const syncOpen = () => { if (KEY && TRIP_ID && !document.hidden && !$('tripview').hidden && $('todo').classList.contains('on')) syncTicks(TRIP_ID) };
addEventListener('online', () => { syncPending(); syncOpen() });
document.addEventListener('visibilitychange', () => { if (!document.hidden && KEY) { syncPending(); syncOpen() } });
setInterval(syncOpen, 30000);
setInterval(() => { if (KEY && !document.hidden) syncPending() }, 120000);
function tickNote() {
  const o = $('ticknote'); if (!o) return; const s = tstat[TRIP_ID], wait = lsGet('tickspending', {})[TRIP_ID];
  const saved = 'Saved on this phone. ';
  o.textContent = !(INDEX && INDEX.sync) ? 'Ticks are saved on this phone only.'
    : s && s.err ? (wait ? saved : '') + (s.err.name === 'TypeError' || s.err.name === 'AbortError' ? 'Can’t reach GitHub now; ticks sync when it can (VPN or roaming data in China).'
      : [401, 403, 404].includes(s.err.status) ? `Sync isn’t working: SYNC_TOKEN has expired or can’t write to ${INDEX.sync.repo}.` : 'Couldn’t sync: ' + s.err.message)
    : wait ? saved + 'Syncing…'
    : s ? 'Shared with everyone. Synced at ' + new Date(s.at).toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' }) + '.' : 'Shared with everyone. Checking for changes…';
}
function drawTicks() { const d = getTicks(TRIP_ID); $('todo').querySelectorAll('[data-i]').forEach(x => { x.checked = !!(d[x.dataset.i] || {}).v }); drawDue(); drawDone(); tickNote() }
// ticked items are tucked away (a moment after ticking, so a slip can be undone); the button shows them
let showDone = false; const justTicked = new Set();
function drawDone() {
  const all = [...$('todo').querySelectorAll('[data-i]')], done = all.filter(x => x.checked).length, left = all.length - done;
  all.forEach(x => { x.closest('label').hidden = x.checked && !showDone && !justTicked.has(x.dataset.i) });
  $('todo').querySelectorAll('h4').forEach(h => { let n = h.nextElementSibling, any = false; while (n && n.tagName === 'LABEL') { if (!n.hidden) any = true; n = n.nextElementSibling } h.hidden = !any });
  if (!$('todoleft')) return; $('todoleft').textContent = !all.length ? '' : left ? `${left} of ${all.length} left` : 'All done';
  $('tododone').hidden = !done; $('tododone').textContent = (showDone ? 'Hide ' : 'Show ') + `${done} done`;
}
// "due" dates on items not ticked yet: overdue ones in red, the next one highlighted
function drawDue() {
  if (!TRIP) return;
  const d = getTicks(TRIP_ID), today = nowIn(TRIP.timezone).date, open = (TRIP.todo || []).filter(t => t.due && !(d[todoId(t)] || {}).v);
  const next = open.map(t => t.due).filter(x => x >= today).sort()[0];
  $('todo').querySelectorAll('[data-due]').forEach(x => {
    const t = open.find(t => todoId(t) === x.dataset.due), n = t ? dayNum(t.due) - dayNum(today) : 0; x.hidden = !t; if (!t) return;
    x.className = 'due' + (n < 0 ? ' late' : t.due === next ? ' next' : '');
    x.textContent = n < 0 ? `Overdue · was due ${fmtDay(t.due)}` : `Due ${fmtDay(t.due)} · ${n === 0 ? 'today' : n === 1 ? 'tomorrow' : `in ${n} days`}`;
  });
}
function renderTodo() {
  let g = null, h = '<div class="todohead"><h3>To-do</h3><span id="todoleft" role="status"></span></div><div class="todo">'; moveOldTicks();
  (TRIP.todo || []).forEach(t => { if (t.g !== g) { g = t.g; h += `<h4>${esc(g)}</h4>` } h += `<label><input type="checkbox" data-i="${esc(todoId(t))}"><span>${t.due ? `<em class="due" data-due="${esc(todoId(t))}"></em>` : ''}${et(t.t)}</span></label>` });
  $('todo').innerHTML = h + '</div><div class="btns"><button class="b" id="tododone" hidden></button></div><p class="note" id="ticknote"></p>'; $('tododone').onclick = () => { showDone = !showDone; drawDone() }; drawTicks();
}
let tickTimer = null;
$('todo').addEventListener('change', e => {
  const i = e.target.dataset.i; if (i == null) return; const d = getTicks(TRIP_ID), id = TRIP_ID;
  d[i] = { v: e.target.checked, t: Math.max(Date.now(), ((d[i] || {}).t || 0) + 1) }; lsSet('ticks:' + id, d); pendTicks(id, true); if (e.target.checked) { justTicked.add(i); setTimeout(() => { justTicked.delete(i); drawDone() }, 1500) } drawDue(); drawDone(); tickNote();
  clearTimeout(tickTimer); tickTimer = setTimeout(syncPending, 1000); // a few quick ticks go up together
});

// every minute and when the app comes back: move "Now", and move on to the new day if today's plan was showing
let lastToday = -1;
function keepUp() {
  if (!TRIP || $('tripview').hidden) return;
  const ti = todayIdx(), was = lastToday, plan = $('plan').classList.contains('on'); lastToday = ti; renderHeader(); drawDue();
  if (ti !== was) {
    if (ti >= 0 && cur === was) { cur = ti; if (plan) { route.did = 0; scrollTo(0, 0); return go('day-' + D()[ti].date) } }
    if (plan) renderStrip();
  }
  if (plan && ti === cur) renderDay();
}
document.addEventListener('visibilitychange', () => { if (!document.hidden && KEY) keepUp() });

function openTrip() {
  SHOWS = []; document.documentElement.style.setProperty('--accent', TRIP.accent || '#c4261a');
  document.title = TRIP.title; $('ttitle').textContent = TRIP.title; $('tsub').textContent = TRIP.subtitle || '';
  $('tfoot').textContent = [TRIP.source, TRIP.timezoneNote].filter(Boolean).join(' ');
  const ti = todayIdx(); cur = ti >= 0 ? ti : 0; route.did = 0;
  renderHeader(); renderStay(); renderFood(); renderTodo();
  lastToday = ti; clearInterval(timer); timer = setInterval(keepUp, 60000);
  screen('tripview');
}
function go(sub) { const h = '#/' + TRIP_ID + '/' + sub; if (location.hash !== h) history.replaceState(null, '', h); showSub(sub) }
function showSub(h) {
  clearFind(); let t = 'plan'; const m = h.match(/^day-(\d{4}-\d{2}-\d{2})$/);
  if (m) { const i = D().findIndex(d => d.date === m[1]); if (i >= 0) cur = i } else if (['stay', 'food', 'photos', 'todo'].includes(h)) t = h;
  document.body.dataset.t = t; document.querySelectorAll('#tripview main section').forEach(s => s.classList.toggle('on', s.id === t));
  document.querySelectorAll('#tabs button').forEach(b => b.setAttribute('aria-current', b.dataset.t === t));
  $('strip').style.display = t === 'plan' ? '' : 'none';
  if (t === 'plan') { renderStrip(); renderDay(); const sb = $('strip').querySelector('[aria-current=true]'); sb && sb.scrollIntoView({ inline: 'center', block: 'nearest' }); const nr = document.querySelector('.tl .now'); nr && !route.did && (route.did = 1, nr.scrollIntoView({ block: 'center' })) }
  drawJump(); if (t === 'photos') openPhotos();
  if (t === 'todo') syncTicks(TRIP_ID);
}

/* ---------- shared UI ---------- */
// light/dark button. It starts with the phone's own setting; choosing the same as the phone goes back to following it.
{
  const sys = matchMedia('(prefers-color-scheme: dark)'), root = document.documentElement, dark = () => root.dataset.theme ? root.dataset.theme === 'dark' : sys.matches;
  const sun = '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2.5M12 19v2.5M2.5 12H5M19 12h2.5M5.3 5.3l1.8 1.8M16.9 16.9l1.8 1.8M18.7 5.3l-1.8 1.8M7.1 16.9l-1.8 1.8"/>', moon = '<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5Z"/>';
  const draw = () => document.querySelectorAll('.themebtn').forEach(b => { b.setAttribute('aria-label', dark() ? 'Use light mode' : 'Use dark mode'); b.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${dark() ? sun : moon}</svg>` });
  document.querySelectorAll('.themebtn').forEach(b => { b.onclick = () => {
    const to = dark() ? 'light' : 'dark', same = (to === 'dark') === sys.matches;
    if (same) delete root.dataset.theme; else root.dataset.theme = to;
    try { same ? localStorage.removeItem('theme') : localStorage.setItem('theme', to) } catch (e) {} // kept as plain text for index.html
    draw();
  } });
  sys.addEventListener('change', draw); draw();
}
function toast(m, ms = 2600) { const t = $('toast'); t.textContent = m; t.classList.add('on'); clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.remove('on'), ms) }
document.addEventListener('click', async e => {
  const P = e.target.closest('[data-ph]');
  if (P) { const a = P.dataset.ph.split(','), qr = P.dataset.qr, cap = i => qr ? (qr.split(' · ')[i] || 'Ticket') + ' · ' : ''; $('lbs').innerHTML = a.map((k, i) => `<figure><img src="${TRIP.imgs[k]}"${qr ? ' class="qr"' : ''} alt="${qr ? 'QR code' : 'Photo'} ${i + 1} of ${a.length}">${a.length > 1 ? `<figcaption>${esc(cap(i))}${i + 1} / ${a.length}${i < a.length - 1 ? ' · swipe →' : ''}</figcaption>` : ''}</figure>`).join(''); $('lb').classList.add('on'); $('lbs').scrollLeft = 0; $('lbx').focus(); return }
  if (e.target.closest('#lbx')) { $('lb').classList.remove('on'); return }
  const ml = e.target.closest('[data-mail]'); if (ml) return mailSheet(ml.dataset.mail, ml);
  const c = e.target.closest('[data-copy]'), s = e.target.closest('[data-show]'), d = e.target.closest('[data-d]'), tb = e.target.closest('#tabs [data-t]');
  if (c) { const o = SHOWS[c.dataset.copy]; const txt = c.dataset.what === 'az' ? o.sub : o.big; try { await navigator.clipboard.writeText(txt); toast('Copied ' + txt) } catch (x) { toast('Copy not allowed here') } }
  if (s) { const o = SHOWS[s.dataset.show]; $('shb').textContent = o.big; $('shs').textContent = o.sub; $('she').textContent = o.en; $('show').classList.add('on'); $('shx').focus() }
  if (d) go('day-' + D()[+d.dataset.d].date);
  if (tb) go(tb.dataset.t === 'plan' ? 'day-' + D()[cur].date : tb.dataset.t);
});
// The page can't be zoomed; full-screen photos and QR codes can. Closing them puts the limit back, which also resets the zoom.
// Where a phone stays zoomed anyway, .zoomed keeps pinching allowed so nobody is stuck zoomed in.
{
  const vp = document.querySelector('meta[name=viewport]'), locked = vp.content, free = locked.replace(',maximum-scale=1,user-scalable=no', '');
  new MutationObserver(() => { const c = $('lb').classList.contains('on') ? free : locked; if (vp.content !== c) vp.content = c }).observe($('lb'), { attributes: true, attributeFilter: ['class'] });
  const vv = window.visualViewport;
  // Phones can ignore those limits (Android's "force zoom" accessibility setting, iPhones), so also refuse the two-finger gesture itself.
  const noPinch = e => { if ((e.type === 'gesturestart' || e.touches.length > 1) && e.cancelable && !$('lb').classList.contains('on') && !(vv && vv.scale > 1.01)) e.preventDefault() };
  for (const t of ['touchstart', 'touchmove', 'gesturestart']) document.addEventListener(t, noPinch, { passive: false });
  if (vv) vv.addEventListener('resize', () => document.documentElement.classList.toggle('zoomed', vv.scale > 1.01));
}
$('shx').onclick = () => $('show').classList.remove('on');
addEventListener('keydown', e => {
  if (e.key === 'Escape') { if ($('show').classList.contains('on')) $('show').classList.remove('on'); else if (!$('mail').hidden) mailSheet(); else if (!$('help').hidden) helpSheet(false); else if (!$('news').hidden) newsSheet(false); $('lb').classList.remove('on'); if (!$('sheet').hidden) sheet(false) }
  if (TRIP && !$('tripview').hidden && $('plan').classList.contains('on') && !$('show').classList.contains('on') && $('help').hidden && $('mail').hidden) {
    if (e.key === 'ArrowRight' && cur < D().length - 1) go('day-' + D()[cur + 1].date);
    if (e.key === 'ArrowLeft' && cur > 0) go('day-' + D()[cur - 1].date);
  }
});

/* ---------- photo backup: upload to a private GitHub repository (setup: docs/photo-backup.md) ----------
   Photos wait in this phone's storage until they are uploaded, so they can be added offline.
   The repository name and token are sealed with the PIN (or, with the PIN lock off, a key kept on this phone). */
const te = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const b64of = buf => { const u = new Uint8Array(buf); let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s) };
// one file = one commit, through the contents API (files up to 100 MB)
async function ghPut(c, path, data, tries = 3) {
  const r = await fetch(`https://api.github.com/repos/${c.repo}/contents/${path.split('/').map(encodeURIComponent).join('/')}`, { method: 'PUT', cache: 'no-store',
    headers: { authorization: 'Bearer ' + c.token, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'content-type': 'application/json' },
    body: JSON.stringify({ message: 'Photo backup: ' + path.split('/').pop(), content: typeof data === 'string' ? btoa(data) : b64of(data) }) });
  if (r.ok) return r.json().catch(() => null);
  const t = await r.text().catch(() => ''); let m = ''; try { m = JSON.parse(t).message || '' } catch (e) {}
  if (r.status === 422 && /sha/i.test(m)) return; // already there: an earlier try went through but its answer was lost
  if (r.status === 409 && tries > 1) { await new Promise(res => setTimeout(res, 1500)); return ghPut(c, path, data, tries - 1) } // another upload moved the branch
  const e = new Error(m || 'HTTP ' + r.status); e.status = r.status; throw e;
}
const upWhy = (e, c) => e.status === 401 ? 'The token is wrong or has expired. Make a new one and ' + (c && c.builtin ? 'save it as the PHOTO_TOKEN repository secret, publish, then Check for updates here.' : 'enter it in Change repository.')
  : e.status === 403 || e.status === 404 ? 'This token can’t write to that repository. Check the name, and that the token has Contents: Read and write on it.'
  : e.status === 413 ? 'That photo is too big for GitHub (100 MB per file).'
  : e.name === 'TypeError' ? 'Couldn’t reach GitHub: offline, or blocked on this network (turn on the VPN or use roaming data).'
  : 'Upload failed: ' + e.message;

// what seals the settings: the PIN key, or with the PIN lock off a key that never leaves this phone
// (non-extractable, like the saved trip key in that mode)
async function sealKey() {
  if (PINK) return PINK; if (!KEY || !(await kvGet('nopin'))) return null;
  let k = await kvGet('upk'); if (!k) { k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); await kv('readwrite', s => s.put(k, 'upk')) }
  return k;
}
// the repository and token: built into the owner's passphrase (access.json "photos"), else typed on this phone
async function upLoad() {
  if (UP) return UP; if (INDEX && INDEX.photos) return UP = { ...INDEX.photos, builtin: true };
  return upStored();
}
async function upStored() {
  const sk = await sealKey(), rec = sk && await kvGet('up'); if (!rec) return null;
  try { UP = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv }, sk, rec.ct))) } catch (e) { UP = null }
  return UP;
}
async function upStore(c) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await sealKey(), te.encode(JSON.stringify(c))));
  await kv('readwrite', s => s.put({ iv, ct }, 'up'));
  UP = c;
}

// the queue: one record per photo ('q:<time>-<random>'), the photo's bytes (and a small preview) included
const qKeys = () => kv('readonly', s => s.getAllKeys()).then(a => (a || []).filter(k => String(k).startsWith('q:')).sort()).catch(() => []);
// when the photo was taken, in the camera's own local time: from the photo itself (JPEG), else a name such as
// 20270111_093005.jpg (Samsung). Copies made by sharing or by the iPhone's picker can have today's date instead.
function takenAt(f, buf) {
  const ok = (...a) => +a[0] > 1999 && +a[1] >= 1 && +a[1] <= 12 && +a[2] >= 1 && +a[2] <= 31 && +a[3] < 24 && +a[4] < 60 && +a[5] < 60 ? { year: a[0], month: a[1], day: a[2], hour: a[3], minute: a[4], second: a[5] } : null;
  try {
    const v = new DataView(buf);
    for (let p = 2; v.getUint16(0) === 0xffd8 && v.getUint8(p) === 0xff && v.getUint8(p + 1) !== 0xda; p += 2 + v.getUint16(p + 2)) {
      if (v.getUint16(p) !== 0xffe1 || v.getUint32(p + 4) !== 0x45786966) continue; // "Exif"
      const t = p + 10, le = v.getUint16(t) === 0x4949, u16 = o => v.getUint16(t + o, le), u32 = o => v.getUint32(t + o, le);
      const find = (ifd, tag) => { for (let i = 0; i < u16(ifd); i++) if (u16(ifd + 2 + i * 12) === tag) return u32(ifd + 10 + i * 12); return 0 };
      const exif = find(u32(4), 0x8769), at = exif && find(exif, 0x9003); if (!at) break; // DateTimeOriginal
      const m = String.fromCharCode(...new Uint8Array(buf, t + at, 19)).match(/^(\d{4}):(\d\d):(\d\d) (\d\d):(\d\d):(\d\d)$/);
      const d = m && ok(...m.slice(1)); if (d) return d; break;
    }
  } catch (e) {}
  const m = (f.name || '').match(/(?:^|\D)(20\d\d)(\d\d)(\d\d)[_-](\d\d)(\d\d)(\d\d)/);
  return m && ok(...m.slice(1));
}
function photoName(f, trip, tz, buf) {
  const p = takenAt(f, buf) || Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(f.lastModified || Date.now())).map(x => [x.type, x.value]));
  const safe = (f.name || 'photo.jpg').replace(/[^A-Za-z0-9._-]+/g, '_').slice(-60);
  return `photos/${trip}/${p.year}-${p.month}-${p.day}/${p.hour}${p.minute}${p.second}_${rnd(6)}_${safe}`;
}
// photos/<trip>/<date>/<file>  ->  thumbs/<trip>/<date>/<file>.jpg (about 480 px, for the gallery)
const thumbPath = p => 'thumbs/' + p.slice(7) + '.jpg';
const origName = p => p.split('/').pop().replace(/^\d{6}_[0-9a-f]{12}_/, '');
async function makeThumb(blob) {
  const url = URL.createObjectURL(blob);
  try {
    const img = new Image(); img.src = url; await img.decode();
    const s = Math.min(1, 480 / Math.max(img.naturalWidth, img.naturalHeight)), cv = document.createElement('canvas');
    cv.width = Math.round(img.naturalWidth * s); cv.height = Math.round(img.naturalHeight * s); cv.getContext('2d').drawImage(img, 0, 0, cv.width, cv.height);
    return await new Promise(res => cv.toBlob(res, 'image/jpeg', 0.75));
  } catch (e) { return null } finally { URL.revokeObjectURL(url) }
}
async function addPhotos(files, kept) {
  if (!files.length || !TRIP_ID || !TRIP) return;
  const id = TRIP_ID, tz = TRIP.timezone;
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  let n = 0;
  for (const f of files) {
    if (f.size > 95e6) { toast((f.name || 'A photo') + ' is too big for GitHub'); if (kept) await kept(f); continue }
    try {
      const data = await f.arrayBuffer(), t = await makeThumb(f), thumb = t ? await t.arrayBuffer() : null;
      await kv('readwrite', s => s.put({ name: photoName(f, id, tz, data), data, thumb, size: f.size }, 'q:' + Date.now().toString(36) + '-' + rnd(4))); n++; if (kept) await kept(f);
    } catch (e) { toast('Couldn’t keep ' + (f.name || 'a photo') + ': phone storage may be full'); break }
  }
  if (n) toast(`${n} photo${n > 1 ? 's' : ''} added`); await upRender(); pump();
}
let pumping = false;
// photos shared from the phone's gallery (saved by sw.js) go to the trip that is open
const sharedKeys = () => kv('readonly', s => s.getAllKeys()).then(a => (a || []).filter(k => String(k).startsWith('sh:')).sort()).catch(() => []);
let taking = false;
async function takeShared() {
  if (taking || !TRIP) return; taking = true;
  try {
    const ks = await sharedKeys(); if (!ks.length || !TRIP) return;
    go('photos'); const files = [], key = new Map();
    for (const k of ks) { const r = await kvGet(k); if (r) { const f = new File([r.data], r.name || 'photo.jpg', { type: r.type, lastModified: r.time || Date.now() }); files.push(f); key.set(f, k) } }
    await addPhotos(files, f => kvDel(key.get(f)));
  } finally { taking = false }
}
async function pump() {
  if (pumping || !KEY) return; const c = await upLoad(); if (!c) return upRender();
  pumping = true; let err = '', any = false;
  try {
    for (const k of await qKeys()) {
      if (!KEY || UP !== c) break;
      const it = await kvGet(k); if (!it) continue;
      upRender('Uploading ' + origName(it.name) + '…');
      if (it.thumb) await ghPut(c, thumbPath(it.name), it.thumb); // preview first, so a gallery never lists a photo without one
      const res = await ghPut(c, it.name, it.data);
      if (it.thumb && res && res.content) await kvSet('th:' + res.content.sha, it.thumb);
      await kvDel(k); await kvSet('upcount', ((await kvGet('upcount')) || 0) + 1); any = true;
    }
  } catch (e) { err = upWhy(e, c) }
  pumping = false; await kvSet('uperr', err); upRender();
  if (any && TRIP_ID && $('photos').classList.contains('on')) loadGallery();
}
addEventListener('online', pump);
setInterval(() => { if (KEY && !document.hidden) pump() }, 120000);

/* ---------- Photos tab: this trip's folder (photos/<trip id>/), grouped by day ---------- */
async function ghGet(c, path, raw) {
  const r = await fetch(`https://api.github.com/repos/${c.repo}/${path}`, { cache: 'no-store', headers: { authorization: 'Bearer ' + c.token, accept: raw ? 'application/vnd.github.raw' : 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' } });
  if (!r.ok) { let m = ''; try { m = (await r.json()).message || '' } catch (e) {} const e = new Error(m || 'HTTP ' + r.status); e.status = r.status; throw e }
  return raw ? r.blob() : r.json();
}
const fileUrl = p => 'contents/' + p.split('/').map(encodeURIComponent).join('/');
let GAL = [], GTRIP = null, gerr = '';
const newestFirst = l => [...l].sort((a, b) => a.p < b.p ? 1 : a.p > b.p ? -1 : 0); // the path starts with the date and time
async function loadGallery() {
  const trip = TRIP_ID; if (GTRIP !== trip) { GAL = newestFirst((await kvGet('gl:' + trip)) || []); GTRIP = trip; drawGallery() }
  const c = await upLoad(); if (!c) { gerr = ''; return drawGallery() }
  try {
    const t = await ghGet(c, 'git/trees/HEAD?recursive=1'), pre = `photos/${trip}/`;
    const thumbs = new Map(t.tree.filter(x => x.path.startsWith('thumbs/' + trip + '/')).map(x => [x.path, x.sha]));
    const list = t.tree.filter(x => x.type === 'blob' && x.path.startsWith(pre) && !x.path.includes('/.'))
      .map(x => ({ p: x.path, sha: x.sha, size: x.size, th: thumbs.has(thumbPath(x.path)), ts: thumbs.get(thumbPath(x.path)) || null })).sort((a, b) => a.p.localeCompare(b.p));
    if (GTRIP !== trip) return; GAL = newestFirst(list); gerr = t.truncated ? 'The repository is very large; some photos may be missing here.' : ''; await kvSet('gl:' + trip, list);
  } catch (e) { gerr = e.status === 409 ? '' /* empty repository */ : upWhy(e, c).replace('Upload failed', 'Couldn’t load the photos').replace('can’t write to', 'can’t open') + (GAL.length ? ' Showing the last saved list.' : '') }
  drawGallery();
}
const dayLabel = date => { const i = TRIP ? D().findIndex(d => d.date === date) : -1; return i >= 0 ? `${dayName(i)} · ${fmtDay(date)} · ${D()[i].city}` : fmtDay(date) };
let qurls = [];
async function drawGallery() {
  if (!TRIP_ID || !$('photos').classList.contains('on')) return;
  qurls.forEach(u => URL.revokeObjectURL(u)); qurls = [];
  const waiting = []; for (const k of await qKeys()) { const it = await kvGet(k); if (it && it.name.startsWith(`photos/${TRIP_ID}/`)) waiting.push({ ...it, k }) }
  waiting.sort((a, b) => a.name < b.name ? 1 : -1);
  const on = id => SEL && SEL.has(id) ? ' sel" aria-pressed="true' : SEL ? '" aria-pressed="false' : '';
  let h = '';
  if (waiting.length) h += `<h3>Waiting to upload</h3><div class="grid">` + waiting.map(it => { const u = it.thumb ? URL.createObjectURL(new Blob([it.thumb], { type: 'image/jpeg' })) : ''; if (u) qurls.push(u); return `<button class="ph wait${on('q:' + it.k)}" data-sk="q:${esc(it.k)}" aria-label="Waiting: ${esc(origName(it.name))}">${u ? `<img src="${u}" alt="">` : `<span>${esc(origName(it.name))}</span>`}</button>` }).join('') + '</div>';
  const days = {}; GAL.forEach((x, i) => { const d = x.p.split('/')[2]; (days[d] = days[d] || []).push(i) });
  h += Object.keys(days).sort().reverse().map(d => `<h3>${esc(dayLabel(d))} <small>${days[d].length}</small></h3><div class="grid">` + days[d].map(i => `<button class="ph${on('g:' + GAL[i].sha)}" data-gi="${i}" data-sk="g:${GAL[i].sha}" aria-label="Photo ${esc(origName(GAL[i].p))}"><img alt="" data-sha="${GAL[i].sha}"></button>`).join('') + '</div>').join('');
  if (!h) h = `<p class="note">${(await upLoad()) ? 'No photos for this trip yet.' : 'Set up the repository to see and upload photos.'}</p>`;
  $('gallery').innerHTML = h; $('gerr').textContent = gerr; selBar();
  $('gallery').querySelectorAll('img[data-sha]').forEach(im => thumbIO.observe(im));
}
// previews: from this phone's cache, else the repository's thumbs/ copy, else made from the photo (and saved back)
const TURL = new Map(), FULL = new Map();
async function thumbFor(x) {
  if (TURL.has(x.sha)) return TURL.get(x.sha);
  let b = await kvGet('th:' + x.sha), blob = b && new Blob([b], { type: 'image/jpeg' });
  if (!blob) {
    const c = await upLoad(); if (!c) return '';
    if (x.th) blob = await ghGet(c, fileUrl(thumbPath(x.p)), true);
    else { const full = await fullFor(x); blob = await makeThumb(full.blob); if (blob) ghPut(c, thumbPath(x.p), await blob.arrayBuffer()).catch(() => {}) }
    if (blob) await kvSet('th:' + x.sha, await blob.arrayBuffer());
  }
  const u = blob ? URL.createObjectURL(blob) : ''; TURL.set(x.sha, u); return u;
}
async function fullFor(x) {
  if (FULL.has(x.sha)) return FULL.get(x.sha);
  const c = await upLoad(), blob = await ghGet(c, fileUrl(x.p), true), f = { blob, url: URL.createObjectURL(blob) };
  FULL.set(x.sha, f); return f;
}
let tbusy = 0; const tq = [];
function thumbNext() {
  while (tbusy < 4 && tq.length) {
    const im = tq.shift(), x = GAL.find(g => g.sha === im.dataset.sha); if (!x || !im.isConnected) continue;
    tbusy++; thumbFor(x).then(u => { if (u) im.src = u; else im.parentNode.classList.add('none') }, () => im.parentNode.classList.add('none')).finally(() => { tbusy--; thumbNext() });
  }
}
const thumbIO = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) { thumbIO.unobserve(e.target); tq.push(e.target); thumbNext() } }), { rootMargin: '400px' });

// viewer: swipe through this trip's photos; the full photo loads when shown
function openViewer(i) {
  $('lbs').innerHTML = GAL.map((x, k) => `<figure data-vi="${k}"><img alt="${esc(origName(x.p))}" ${TURL.get(x.sha) ? `src="${TURL.get(x.sha)}"` : ''}><figcaption>${k + 1} / ${GAL.length} · ${esc(dayLabel(x.p.split('/')[2]))} · ${et(x.p.split('/')[3].replace(/^(\d\d)(\d\d).*/, '$1:$2'))}<button class="b dl" data-dl="${k}">Download</button><button class="b dl del" data-del="${k}">Delete</button></figcaption></figure>`).join('');
  $('lb').classList.add('on'); $('lbs').scrollLeft = i * $('lbs').clientWidth; $('lbx').focus();
  $('lbs').querySelectorAll('figure').forEach(f => fullIO.observe(f));
}
const fullIO = new IntersectionObserver(es => es.forEach(e => {
  if (!e.isIntersecting) return; fullIO.unobserve(e.target); const x = GAL[+e.target.dataset.vi], im = e.target.querySelector('img');
  fullFor(x).then(f => { if (im.isConnected) im.src = f.url }, () => { const c = e.target.querySelector('figcaption'); if (c && !c.querySelector('.err')) c.insertAdjacentHTML('afterbegin', '<span class="err">Full photo needs a connection · </span>') });
}), { root: null, threshold: 0.5 });
// delete: one commit per file (photo and its preview); the files stay in the repository's history
async function ghDel(c, path, sha, tries = 3) {
  const r = await fetch(`https://api.github.com/repos/${c.repo}/${fileUrl(path)}`, { method: 'DELETE', cache: 'no-store',
    headers: { authorization: 'Bearer ' + c.token, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'content-type': 'application/json' },
    body: JSON.stringify({ message: 'Photo delete: ' + path.split('/').pop(), sha }) });
  if (r.ok || r.status === 404) return; // 404: already gone
  if (r.status === 409 && tries > 1) { await new Promise(res => setTimeout(res, 1500)); return ghDel(c, path, sha, tries - 1) }
  let m = ''; try { m = (await r.json()).message || '' } catch (e) {} const e = new Error(m || 'HTTP ' + r.status); e.status = r.status; throw e;
}
async function deletePhotos(list, qks) {
  const n = list.length + qks.length; if (!n) return false;
  if (!confirm(`Delete ${n} photo${n > 1 ? 's' : ''}?` + (list.length ? ' They are removed from the backup repository (GitHub keeps them in its history).' : '') + (qks.length ? ` ${qks.length} not uploaded yet will be removed from this phone.` : ''))) return false;
  for (const k of qks) await kvDel(k); // queue keys, 'q:…'
  const c = list.length && await upLoad(); let done = 0, err = '';
  for (const x of list) {
    try {
      $('pstat').textContent = `Deleting ${done + 1} of ${list.length}…`;
      let ts = x.ts; if (!ts) ts = await ghGet(c, fileUrl(thumbPath(x.p))).then(m => m.sha, () => null); // preview made after the list loaded
      if (ts) await ghDel(c, thumbPath(x.p), ts);
      await ghDel(c, x.p, x.sha); done++;
      GAL = GAL.filter(g => g.sha !== x.sha); await kvDel('th:' + x.sha); FULL.delete(x.sha); TURL.delete(x.sha);
    } catch (e) { err = e.name === 'TypeError' ? 'Couldn’t reach GitHub: deleting needs a connection.' : e.status === 403 || e.status === 404 ? 'This token can’t delete in that repository.' : 'Delete failed: ' + e.message; break }
  }
  if (list.length) await kvSet('gl:' + TRIP_ID, GAL);
  toast(err ? `Deleted ${done + qks.length} of ${n}` : `Deleted ${n} photo${n > 1 ? 's' : ''}`); if (err) gerr = err;
  await upRender(); if (done) loadGallery(); return !err;
}
async function download(x) {
  try {
    toast('Downloading ' + origName(x.p) + '…'); const f = await fullFor(x);
    const a = document.createElement('a'); a.href = f.url; a.download = origName(x.p); document.body.appendChild(a); a.click(); a.remove();
  } catch (e) { toast('Couldn’t download: ' + (e.name === 'TypeError' ? 'offline' : e.message)) }
}

async function upRender(busy) {
  const builtin = !!(INDEX && INDEX.photos), waiting = (await qKeys()).length, done = (await kvGet('upcount')) || 0, err = !busy && (await kvGet('uperr')), set = builtin || !!(await kvGet('up'));
  const badge = document.querySelector('#tabs [data-t=photos] i'); if (badge) { badge.textContent = waiting || ''; badge.hidden = !waiting }
  if (!$('photos').classList.contains('on')) return;
  const pinned = builtin || !!(await kvGet('pin') || await kvGet('nopin'));
  // no backup for this passphrase (the travel companion's): say so instead of asking for a token they don't have
  const none = !set && !(INDEX && INDEX.admin); for (const x of ['padd', 'phint', 'prefresh', 'gallery', 'gerr']) $(x).hidden = none && !(x === 'gallery' && waiting);
  $('pstat').textContent = none ? 'Photo sharing isn’t set up for your passphrase, so please keep your photos in your phone’s own gallery.' + (waiting ? ` ${waiting} added earlier ${waiting > 1 ? 'are' : 'is'} only on this phone.` : '')
    : !pinned ? 'Backup needs the app to remember this phone: use Lock › Forget this phone, then unlock with “Remember on this phone” ticked. Photos you add now wait here.'
    : busy || [waiting ? `${waiting} waiting on this phone` : 'All uploaded', `${done} uploaded from this phone`].join(' · ') + (set ? builtin ? ` · ${UP ? UP.repo : INDEX.photos.repo}` : '' : '. Set up the repository to start uploading.');
  $('perr').textContent = err || ''; $('pnow').hidden = !waiting || !set || !pinned; $('pset').hidden = !pinned || builtin || none;
  $('pset').textContent = set ? 'Change repository' : 'Set up repository';
  if (!busy) drawGallery();
}
function openPhotos() { SEL = null; $('pform').hidden = true; $('pformerr').textContent = ''; GTRIP = null; upRender(); loadGallery(); pump() }
{
  const ua = navigator.userAgent;
  $('phint').textContent = IOS ? 'Tap Add photos, then Photo Library to pick from your gallery.'
    // Samsung Internet's own menu never lists Gallery, whatever the accept/multiple (tested on a phone, Dec 2026)
    : /SamsungBrowser/.test(ua) ? 'To pick from Gallery: open the Gallery app, select photos, tap Share, then Trips. Samsung Internet doesn’t list Gallery under Add photos.'
    : /Android/.test(ua) ? 'From your gallery: select photos there, tap Share, then Trips (needs the app on your home screen).' : '';
}
$('padd').onclick = () => $('pfile').click();
$('pfile').addEventListener('change', async e => { const f = [...e.target.files]; e.target.value = ''; await addPhotos(f) });
$('pnow').onclick = () => { kvSet('uperr', ''); pump() };
$('prefresh').onclick = () => { loadGallery(); pump() };
$('gallery').addEventListener('click', e => {
  const b = e.target.closest('[data-sk]'); if (!b) return;
  if (SEL) { const k = b.dataset.sk; SEL.has(k) ? SEL.delete(k) : SEL.add(k); b.classList.toggle('sel', SEL.has(k)); b.setAttribute('aria-pressed', SEL.has(k)); selBar() }
  else if (b.dataset.gi) openViewer(+b.dataset.gi);
});
/* ---------- select several: download or delete ---------- */
let SEL = null; // Set of 'g:<photo sha>' (in the repository) and 'q:<queue key>' (waiting on this phone), while selecting
function selBar() {
  const n = SEL ? SEL.size : 0; $('selbar').hidden = !SEL; $('psel').hidden = !!SEL || !document.querySelector('#gallery [data-sk]');
  $('selcount').textContent = n ? `${n} selected` : 'Tap photos to select';
  $('seldl').disabled = !SEL || ![...SEL].some(k => k.startsWith('g:')); $('seldel').disabled = !n;
}
function selMode(on) { SEL = on ? new Set() : null; drawGallery() }
$('psel').onclick = () => selMode(true);
$('selx').onclick = () => selMode(false);
$('selall').onclick = () => { const all = [...document.querySelectorAll('#gallery [data-sk]')].map(b => b.dataset.sk); SEL = SEL && SEL.size === all.length ? new Set() : new Set(all); drawGallery() };
$('seldl').onclick = async () => { for (const x of GAL.filter(x => SEL.has('g:' + x.sha))) { await download(x); await new Promise(r => setTimeout(r, 400)) } };
$('seldel').onclick = async () => { if (await deletePhotos(GAL.filter(x => SEL.has('g:' + x.sha)), [...SEL].filter(k => k.startsWith('q:')).map(k => k.slice(2)))) selMode(false) };
$('lbs').addEventListener('click', async e => {
  const b = e.target.closest('[data-dl]'), d = e.target.closest('[data-del]');
  if (b) download(GAL[+b.dataset.dl]);
  if (d && await deletePhotos([GAL[+d.dataset.del]], [])) $('lb').classList.remove('on');
});
$('pset').onclick = async () => { const f = $('pform'), c = await upStored(); f.hidden = !f.hidden; if (!f.hidden) { f.repo.value = c ? c.repo : f.repo.value || 'johnnyleezh/my-trips-photos'; f.token.value = ''; f.token.placeholder = c ? 'Unchanged' : 'github_pat_…'; f.repo.focus() } };
$('pform').addEventListener('submit', async e => {
  e.preventDefault(); const f = e.target, old = await upStored();
  const c = { repo: f.repo.value.trim().replace(/^https:\/\/github\.com\//, '').replace(/\.git$|\/$/g, ''), token: f.token.value.trim() || (old && old.token) || '' };
  if (!/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(c.repo)) { $('pformerr').textContent = 'Enter the repository as owner/name, e.g. johnnyleezh/my-trips-photos.'; return }
  if (!c.token) { $('pformerr').textContent = 'Enter the token.'; return }
  if (!(await sealKey())) { $('pformerr').textContent = 'Unlock first.'; return }
  f.querySelector('button').disabled = true; $('pformerr').textContent = 'Testing an upload…';
  try {
    await ghPut(c, `photos/.setup-test/${new Date().toISOString().slice(0, 10)}_${rnd(6)}.txt`, 'Photo backup test from the trips app. Safe to delete.');
    await upStore(c); await kvSet('uperr', ''); f.hidden = true; $('pformerr').textContent = ''; toast('Repository connected'); pump();
  } catch (x) { $('pformerr').textContent = upWhy(x) }
  f.querySelector('button').disabled = false; upRender();
});

boot();
})();
