const CACHE = 'alpha-cloud-shell-v9.8';
const SHELL = [
  '/',
  '/static/styles.css?v=12',
  '/static/vendor/hls.min.js?v=1',
  '/static/upload_engine.js?v=5',
  '/static/v6_ui.js?v=3',
  '/static/app.js?v=25',
  '/static/alpha-auth.js',
  '/static/client_backup.js?v=2',
  '/static/manifest.json?v=6',
  '/static/assets/alpha-cloud-logo.png',
  '/static/assets/icon-192.png',
  '/static/assets/icon-512.png',
  '/static/assets/favicon-32.png',
  '/static/assets/favicon-64.png',
  '/static/assets/apple-touch-icon.png',
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).catch(() => {}));
  self.skipWaiting();
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k.startsWith('alpha-cloud-shell-') && k !== CACHE).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (
    e.request.method !== 'GET' ||
    url.origin !== self.location.origin ||
    !SHELL.includes(url.pathname + url.search)
  ) {
    return;
  }

  // Network-first for HTML shell so updates deploy instantaneously across devices
  if (url.pathname === '/') {
    e.respondWith(
      fetch(e.request)
        .then((res) => {
          if (res.ok && !res.redirected) {
            const copy = res.clone();
            caches.open(CACHE).then((c) => c.put(e.request, copy)).catch(() => {});
          }
          return res;
        })
        .catch(() => caches.match('/'))
    );
    return;
  }

  // Stale-while-revalidate for static assets (CSS/JS/icons)
  e.respondWith(
    caches.match(e.request).then((cached) => {
      const fresh = fetch(e.request)
        .then((res) => {
          if (res && res.ok) {
            const copy = res.clone();
            caches.open(CACHE).then((c) => c.put(e.request, copy)).catch(() => {});
          }
          return res;
        })
        .catch(() => cached);
      return cached || fresh;
    })
  );
});

// ---- Background Fetch API handlers (Chrome Android tab/PWA-close uploads) ----
async function notifyClients(msg) {
  const list = await self.clients.matchAll({ includeUncontrolled: true, type: 'window' });
  for (const c of list) c.postMessage(msg);
}

self.addEventListener('backgroundfetchsuccess', (event) => {
  const bg = event.registration;
  event.waitUntil((async () => {
    try {
      const records = await bg.matchAll();
      let uploadId = bg.id.replace(/^ac-/, '');
      let bgToken = '';
      if (records.length > 0) {
        const u = new URL(records[0].request.url);
        bgToken = u.searchParams.get('bg_token') || '';
      }
      const completeUrl = `/api/v2/uploads/${encodeURIComponent(uploadId)}/complete${bgToken ? `?bg_token=${encodeURIComponent(bgToken)}` : ''}`;
      const res = await fetch(completeUrl, { method: 'POST', credentials: 'same-origin' });
      let fname = '';
      if (res.ok) {
        const j = await res.json().catch(() => ({}));
        fname = (j.file && j.file.name) || '';
      }
      await event.updateUI({ title: res.ok ? `Uploaded ${fname || 'file'}` : 'Upload needs attention' });
      await notifyClients({ type: res.ok ? 'bg_upload_done' : 'bg_upload_fail', uploadId, filename: fname });
    } catch (err) {
      await notifyClients({ type: 'bg_upload_fail', uploadId: bg.id.replace(/^ac-/, ''), reason: String(err) });
    }
  })());
});

self.addEventListener('backgroundfetchfail', (event) => {
  const bg = event.registration;
  event.waitUntil(notifyClients({ type: 'bg_upload_fail', uploadId: bg.id.replace(/^ac-/, ''), reason: bg.failureReason || 'Transfer failed' }));
});

self.addEventListener('backgroundfetchabort', (event) => {
  const bg = event.registration;
  event.waitUntil(notifyClients({ type: 'bg_upload_fail', uploadId: bg.id.replace(/^ac-/, ''), reason: 'Cancelled' }));
});

self.addEventListener('backgroundfetchclick', (event) => {
  event.waitUntil(self.clients.openWindow('/#files'));
});
