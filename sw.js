// Service worker of the public site. Serves the site under app/ by decrypting files from x/.
// The sign-in page (index.html) makes the key and stores it in IndexedDB. Without a valid key, a page under app/
// goes back to the sign-in page. See scripts/public-gate/encrypt.js for the file format.
'use strict';
const ROOT = new URL('./', self.location).href;
const APP = ROOT + 'app/';
const DB = 'atlas-gate', STORE = 'kv';

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

function idb(mode, fn) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DB, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction(STORE, mode), req = fn(tx.objectStore(STORE));
      tx.oncomplete = () => { open.result.close(); resolve(req && req.result); };
      tx.onerror = () => { open.result.close(); reject(tx.error); };
    };
  });
}

let session = null;          // { key, exp }
let manifest = null, manifestAt = 0;

async function getKey() {
  if (!session) session = await idb('readonly', (s) => s.get('session')).catch(() => null);
  if (!session || !session.key || Date.now() > session.exp) { session = null; return null; }
  return session.key;
}

async function signOut() {
  session = null; manifest = null;
  await idb('readwrite', (s) => s.delete('session')).catch(() => {});
}

async function decryptFile(key, url, aad) {
  const res = await fetch(url, { cache: aad === 'manifest' ? 'no-cache' : 'default' });
  if (!res.ok) throw new Error('missing ' + url);
  const buf = new Uint8Array(await res.arrayBuffer());
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12), additionalData: new TextEncoder().encode(aad) }, key, buf.slice(12));
}

async function getManifest(key, fresh) {
  // A page load checks for a new build. Files a page loads reuse the copy it got.
  if (!manifest || fresh || Date.now() - manifestAt > 60000) {
    manifest = JSON.parse(new TextDecoder().decode(await decryptFile(key, ROOT + 'x/manifest', 'manifest')));
    manifestAt = Date.now();
  }
  return manifest;
}

function toSignIn(req) {
  const url = new URL(req.url);
  const next = url.pathname.slice(new URL(APP).pathname.length) + url.search;
  // The browser keeps the #hash of the original address across this redirect.
  return Response.redirect(ROOT + '?next=' + encodeURIComponent(next), 302);
}

async function serve(req) {
  const nav = req.mode === 'navigate';
  const key = await getKey();
  if (!key) return nav ? toSignIn(req) : new Response('Sign in first.', { status: 401 });
  try {
    const m = await getManifest(key, nav);
    let p = decodeURIComponent(new URL(req.url).pathname.slice(new URL(APP).pathname.length));
    if (p === '' || p.endsWith('/')) p += 'index.html';
    const f = m.files[p];
    if (!f) return new Response('Not found.', { status: 404, headers: { 'Content-Type': 'text/plain' } });
    const body = await decryptFile(key, ROOT + 'x/' + f.id, f.id);
    return new Response(body, { headers: { 'Content-Type': f.type, 'Cache-Control': 'no-store' } });
  } catch (e) {
    // A key that no longer opens the files (a new user name or password): sign in again.
    // Anything else, such as a dropped connection, is an ordinary error.
    if (e && e.name === 'OperationError') {
      await signOut();
      return nav ? toSignIn(req) : new Response('Sign in again.', { status: 401 });
    }
    return new Response('Could not load this file. Try again.', { status: 503, headers: { 'Content-Type': 'text/plain' } });
  }
}

self.addEventListener('message', (e) => {
  if (e.origin !== self.location.origin) return;
  if (e.data === 'signed-in') { session = null; manifest = null; }
  if (e.data === 'sign-out') e.waitUntil(signOut());
});

self.addEventListener('fetch', (e) => {
  if (e.request.method === 'GET' && e.request.url.startsWith(APP)) e.respondWith(serve(e.request));
});
