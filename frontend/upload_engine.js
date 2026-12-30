// ============================================================================
// Alpha Cloud v5 — Turbo Parallel Resumable Upload Engine
// Zero-dependency: Parallel XHR + Adaptive Chunks + IndexedDB + Wake Lock +
// Background Fetch API (Chrome Android tab-close persistence) + Backoff Retry
// ============================================================================

(function () {
  'use strict';

  const IDB_NAME = 'alpha-cloud-uploads-v1';
  const IDB_STORE = 'sessions';
  const IDB_BLOBS = 'blobs';
  const MAX_IDB_BLOB_BYTES = 250 * 1024 * 1024; // 250 MiB safety cap for local persistence
  const BG_FETCH_MIN_BYTES = 16 * 1024 * 1024;  // Hand off ≥16 MiB files when Background Fetch is available
  const FAST_MULTIPART_MAX_BYTES = 512 * 1024;  // Fast single-request multipart for tiny files (< 512 KiB)
  const SMALL_FILE_CONCURRENCY = 6;
  const LARGE_FILE_CONCURRENCY = 2;
  const LARGE_FILE_THRESHOLD = 2 * 1024 * 1024;
  const MAX_RETRIES = 6;

  function isLanHost() {
    const h = window.location.hostname || '';
    return (
      h === 'localhost' ||
      h === '127.0.0.1' ||
      /^192\.168\./.test(h) ||
      /^10\./.test(h) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(h) ||
      /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(h)
    );
  }

  function isTunnelHost() {
    const h = window.location.hostname || '';
    return (
      h === 'alphainnovations.app' ||
      h.endsWith('.alphainnovations.app') ||
      h.endsWith('.cfargotunnel.com') ||
      h.endsWith('.trycloudflare.com')
    );
  }

  function defaultProfile() {
    if (isLanHost() && !isTunnelHost()) {
      return { chunkSize: 8 * 1024 * 1024, concurrency: 6 };
    }
    return { chunkSize: 4 * 1024 * 1024, concurrency: 6 };
  }

  function supportsBgFetch() {
    return (
      window.isSecureContext &&
      'serviceWorker' in navigator &&
      'BackgroundFetchManager' in window
    );
  }

  function fmtSpeed(bps) {
    if (!bps || bps <= 0) return '0 KB/s';
    if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(1)} MB/s`;
    return `${Math.round(bps / 1024)} KB/s`;
  }

  function fmtEta(secs) {
    if (!Number.isFinite(secs) || secs <= 0) return '';
    if (secs < 60) return `${Math.ceil(secs)}s left`;
    const m = Math.floor(secs / 60);
    const s = Math.ceil(secs % 60);
    return `${m}m ${s}s left`;
  }

  // Fast FNV-1a 64-bit fallback when WebCrypto crypto.subtle is unavailable (plain HTTP LAN)
  function fnv1aHex(bytes) {
    let h1 = 0x811c9dc5;
    let h2 = 0x84222325;
    for (let i = 0; i < bytes.length; i++) {
      h1 ^= bytes[i];
      h1 = Math.imul(h1, 0x01000193) >>> 0;
      h2 ^= bytes[bytes.length - 1 - i];
      h2 = Math.imul(h2, 0x01000193) >>> 0;
    }
    return h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
  }

  async function sha256HexIfAvailable(buf) {
    if (window.crypto && window.crypto.subtle && window.isSecureContext) {
      try {
        const d = await window.crypto.subtle.digest('SHA-256', buf);
        return Array.from(new Uint8Array(d)).map((b) => b.toString(16).padStart(2, '0')).join('');
      } catch (_) {}
    }
    return null;
  }

  async function computeFingerprint(file) {
    const sampleSize = 64 * 1024;
    const headBuf = await file.slice(0, Math.min(sampleSize, file.size)).arrayBuffer();
    const tailStart = Math.max(0, file.size - sampleSize);
    const tailBuf = file.size > sampleSize ? await file.slice(tailStart, file.size).arrayBuffer() : new ArrayBuffer(0);
    const merged = new Uint8Array(headBuf.byteLength + tailBuf.byteLength);
    merged.set(new Uint8Array(headBuf), 0);
    merged.set(new Uint8Array(tailBuf), headBuf.byteLength);
    const sha = await sha256HexIfAvailable(merged.buffer);
    const digest = sha ? sha.slice(0, 24) : fnv1aHex(merged);
    return `${file.size}:${file.lastModified || 0}:${digest}`;
  }

  // ---- Minimal IndexedDB Helper (Sessions + Bounded Blob Cache) ----
  let idbPromise = null;
  function openIdb() {
    if (idbPromise) return idbPromise;
    idbPromise = new Promise((resolve, reject) => {
      if (!window.indexedDB) return resolve(null);
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) db.createObjectStore(IDB_STORE, { keyPath: 'localId' });
        if (!db.objectStoreNames.contains(IDB_BLOBS)) db.createObjectStore(IDB_BLOBS);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
      req.onblocked = () => resolve(null);
    });
    return idbPromise;
  }

  async function idbPut(store, val, key) {
    const db = await openIdb();
    if (!db) return false;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(store, 'readwrite');
        const st = tx.objectStore(store);
        if (key !== undefined) st.put(val, key);
        else st.put(val);
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
        tx.onabort = () => resolve(false);
      } catch (_) { resolve(false); }
    });
  }

  async function idbGet(store, key) {
    const db = await openIdb();
    if (!db) return null;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(store, 'readonly');
        const req = tx.objectStore(store).get(key);
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => resolve(null);
      } catch (_) { resolve(null); }
    });
  }

  async function idbDel(store, key) {
    const db = await openIdb();
    if (!db) return;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(store, 'readwrite');
        tx.objectStore(store).delete(key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      } catch (_) { resolve(); }
    });
  }

  async function idbGetAll(store) {
    const db = await openIdb();
    if (!db) return [];
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(store, 'readonly');
        const req = tx.objectStore(store).getAll();
        req.onsuccess = () => resolve(req.result || []);
        req.onerror = () => resolve([]);
      } catch (_) { resolve([]); }
    });
  }

  async function canCacheBlob(byteSize) {
    if (byteSize > MAX_IDB_BLOB_BYTES) return false;
    if (navigator.storage && navigator.storage.estimate) {
      try {
        const est = await navigator.storage.estimate();
        const avail = (est.quota || 0) - (est.usage || 0);
        return avail > byteSize + 64 * 1024 * 1024;
      } catch (_) {}
    }
    return byteSize <= 64 * 1024 * 1024;
  }

  // ---- Screen Wake Lock Helper ----
  let wakeLock = null;
  async function updateWakeLock() {
    const anyActive = items.some((u) => u.status === 'uploading');
    if (anyActive && 'wakeLock' in navigator && document.visibilityState === 'visible') {
      if (!wakeLock) {
        try { wakeLock = await navigator.wakeLock.request('screen'); } catch (_) {}
        if (wakeLock) wakeLock.addEventListener('release', () => { wakeLock = null; });
      }
    } else if (!anyActive && wakeLock) {
      try { await wakeLock.release(); } catch (_) {}
      wakeLock = null;
    }
  }

  // ---- Upload Engine State ----
  const items = [];
  const interrupted = [];
  let ewmaBps = 0;
  let lastBatchStats = null; // { label, skipped, skippedBytes, updated, forbidden, startedAt }
  let bgFetchEnabled = localStorage.getItem('ac_bg_upload') !== '0';
  let onRenderCb = () => {};
  let onBatchDoneCb = () => {};
  let apiFn = null;
  let csrfFn = () => '';
  let deviceIdFn = () => '';
  let toastFn = () => {};
  let pumpScheduled = false;

  const metaSaveTimers = new Map();
  function saveItemMeta(u, immediate = false) {
    // NEVER store WhatsApp passphrases in IndexedDB!
    const write = () => idbPut(IDB_STORE, {
      localId: u.localId,
      uploadId: u.uploadId || null,
      filename: u.file ? u.file.name : u.filename,
      totalSize: u.totalSize,
      dirPath: u.dirPath,
      volumeId: u.volumeId,
      visibility: u.visibility,
      targetKind: u.targetKind,
      targetMeta: u.targetMeta || {},
      fingerprint: u.fingerprint || null,
      chunkSize: u.chunkSize || 0,
      totalChunks: u.totalChunks || 0,
      receivedChunks: Array.from(u.receivedSet || []),
      hasBlob: !!u.blobCached,
      status: u.status,
      updatedAt: Date.now(),
    });
    const prev = metaSaveTimers.get(u.localId);
    if (immediate) {
      if (prev) { clearTimeout(prev); metaSaveTimers.delete(u.localId); }
      write();
      return;
    }
    if (!prev) {
      metaSaveTimers.set(u.localId, setTimeout(() => { metaSaveTimers.delete(u.localId); write(); }, 1500));
    }
  }

  function removeItemPersistence(u) {
    const prev = metaSaveTimers.get(u.localId);
    if (prev) { clearTimeout(prev); metaSaveTimers.delete(u.localId); }
    idbDel(IDB_STORE, u.localId);
    idbDel(IDB_BLOBS, u.localId);
  }

  let lastRenderTs = 0;
  function scheduleRender(immediate = false) {
    const now = Date.now();
    if (immediate || now - lastRenderTs >= 250) {
      if (pumpScheduled) return;
      pumpScheduled = true;
      requestAnimationFrame(() => {
        pumpScheduled = false;
        lastRenderTs = Date.now();
        onRenderCb(getSnapshot());
      });
      return;
    }
    if (!pumpScheduled) {
      pumpScheduled = true;
      setTimeout(() => {
        pumpScheduled = false;
        lastRenderTs = Date.now();
        onRenderCb(getSnapshot());
      }, Math.max(40, 250 - (now - lastRenderTs)));
    }
  }

  function getSnapshot() {
    let totalBytes = 0;
    let doneBytes = 0;
    let allTotalBytes = 0;
    let allDoneBytes = 0;
    let speedBps = 0;
    let activeCount = 0;
    let doneCount = 0;
    let errorCount = 0;
    let queuedCount = 0;
    for (const u of items) {
      allTotalBytes += u.totalSize || 0;
      allDoneBytes += u.status === 'done' ? (u.totalSize || 0) : (u.uploadedBytes || 0);
      if (u.status === 'uploading' || u.status === 'queued' || u.status === 'background' || u.status === 'paused' || u.status === 'waiting_online' || u.status === 'finalizing') {
        totalBytes += u.totalSize || 0;
        doneBytes += u.uploadedBytes || 0;
      }
      if (u.status === 'uploading' || u.status === 'background' || u.status === 'finalizing') {
        activeCount++;
        speedBps += u.speedBps || 0;
      } else if (u.status === 'done') {
        doneCount++;
      } else if (u.status === 'error') {
        errorCount++;
      } else if (u.status === 'queued') {
        queuedCount++;
      }
    }
    const remBytes = Math.max(0, totalBytes - doneBytes);
    const eta = speedBps > 0 ? remBytes / speedBps : 0;
    const overallPct = allTotalBytes > 0 ? Math.min(100, Math.round((allDoneBytes / allTotalBytes) * 100)) : (items.length && doneCount === items.length ? 100 : 0);
    return {
      items: items.slice(),
      interrupted: interrupted.slice(),
      activeCount,
      doneCount,
      errorCount,
      queuedCount,
      totalCount: items.length,
      overallPct,
      allDoneBytes,
      allTotalBytes,
      speedBps,
      etaText: fmtEta(eta),
      bgFetchSupported: supportsBgFetch(),
      bgFetchEnabled,
      isTunnel: isTunnelHost(),
      batchStats: lastBatchStats ? { ...lastBatchStats } : null,
    };
  }

  function sendMultipartFast(u, onBytes, abortController) {
    return new Promise((resolve, reject) => {
      const fd = new FormData();
      fd.append('dir_path', u.dirPath || '/');
      fd.append('volume_id', u.volumeId || 'auto');
      fd.append('visibility', u.visibility || 'shared');
      fd.append('file', u.file, u.filename);

      const xhr = new XMLHttpRequest();
      xhr.open('POST', '/api/files/upload', true);
      xhr.withCredentials = true;
      const csrf = csrfFn();
      if (csrf) xhr.setRequestHeader('X-CSRF-Token', csrf);
      const did = deviceIdFn();
      if (did) xhr.setRequestHeader('X-Device-Id', did);
      xhr.timeout = 60000;

      let lastLoaded = 0;
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable) {
          const delta = ev.loaded - lastLoaded;
          lastLoaded = ev.loaded;
          if (delta > 0) onBytes(delta);
        }
      };

      const onAbort = () => xhr.abort();
      if (abortController) abortController.signal.addEventListener('abort', onAbort, { once: true });

      xhr.onload = () => {
        if (abortController) abortController.signal.removeEventListener('abort', onAbort);
        if (xhr.status >= 200 && xhr.status < 300) {
          if (u.totalSize > lastLoaded) onBytes(u.totalSize - lastLoaded);
          try { resolve(JSON.parse(xhr.responseText)); } catch (_) { resolve({ ok: true }); }
        } else {
          let detail = `HTTP ${xhr.status}`;
          try { detail = JSON.parse(xhr.responseText).detail || detail; } catch (_) {}
          const err = new Error(detail);
          err.status = xhr.status;
          reject(err);
        }
      };
      xhr.onerror = () => {
        if (abortController) abortController.signal.removeEventListener('abort', onAbort);
        reject(Object.assign(new Error('Network error'), { status: 0 }));
      };
      xhr.ontimeout = () => {
        if (abortController) abortController.signal.removeEventListener('abort', onAbort);
        reject(Object.assign(new Error('Upload timeout'), { status: 0 }));
      };
      xhr.onabort = () => {
        if (abortController) abortController.signal.removeEventListener('abort', onAbort);
        reject(Object.assign(new Error('Aborted'), { aborted: true }));
      };
      xhr.send(fd);
    });
  }

  function sendChunkXhr(url, blob, chunkSha, onBytes, abortController) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('PUT', url, true);
      xhr.withCredentials = true;
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      const csrf = csrfFn();
      if (csrf) xhr.setRequestHeader('X-CSRF-Token', csrf);
      const did = deviceIdFn();
      if (did) xhr.setRequestHeader('X-Device-Id', did);
      if (chunkSha) xhr.setRequestHeader('X-Chunk-Sha256', chunkSha);
      xhr.timeout = 120000;

      let lastLoaded = 0;
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable) {
          const delta = ev.loaded - lastLoaded;
          lastLoaded = ev.loaded;
          if (delta > 0) onBytes(delta);
        }
      };

      const onAbort = () => xhr.abort();
      if (abortController) abortController.signal.addEventListener('abort', onAbort, { once: true });

      xhr.onload = () => {
        if (abortController) abortController.signal.removeEventListener('abort', onAbort);
        if (xhr.status >= 200 && xhr.status < 300) {
          if (blob.size > lastLoaded) onBytes(blob.size - lastLoaded);
          try { resolve(JSON.parse(xhr.responseText)); } catch (_) { resolve({ ok: true }); }
        } else {
          let detail = `HTTP ${xhr.status}`;
          try { detail = JSON.parse(xhr.responseText).detail || detail; } catch (_) {}
          const err = new Error(detail);
          err.status = xhr.status;
          reject(err);
        }
      };
      xhr.onerror = () => {
        if (abortController) abortController.signal.removeEventListener('abort', onAbort);
        const err = new Error('Network error');
        err.status = 0;
        reject(err);
      };
      xhr.ontimeout = () => {
        if (abortController) abortController.signal.removeEventListener('abort', onAbort);
        const err = new Error('Chunk timeout');
        err.status = 0;
        reject(err);
      };
      xhr.onabort = () => {
        if (abortController) abortController.signal.removeEventListener('abort', onAbort);
        const err = new Error('Aborted');
        err.aborted = true;
        reject(err);
      };
      xhr.send(blob);
    });
  }

  async function tryStartBackgroundFetch(u, pendingIndices) {
    if (!supportsBgFetch() || !bgFetchEnabled || u.targetKind === 'whatsapp') return false;
    if (!u.bgToken || u.totalSize < BG_FETCH_MIN_BYTES) return false;
    if (pendingIndices.length > 16) return false; // Keep OS notification/storage friendly
    try {
      const reg = await navigator.serviceWorker.ready;
      if (!reg || !reg.backgroundFetch) return false;
      const requests = pendingIndices.map((idx) => {
        const start = idx * u.chunkSize;
        const end = Math.min(u.totalSize, start + u.chunkSize);
        const slice = u.file.slice(start, end);
        const url = `/api/v2/uploads/${encodeURIComponent(u.uploadId)}/chunks/${idx}?bg_token=${encodeURIComponent(u.bgToken)}`;
        return new Request(url, {
          method: 'POST',
          body: slice,
          credentials: 'same-origin',
        });
      });
      const bgId = `ac-${u.uploadId}`;
      const bg = await reg.backgroundFetch.fetch(bgId, requests, {
        title: `Uploading ${u.filename}`,
        icons: [{ src: '/static/assets/icon-192.png', sizes: '192x192', type: 'image/png' }],
        uploadTotal: pendingIndices.reduce((acc, idx) => acc + Math.min(u.chunkSize, u.totalSize - idx * u.chunkSize), 0),
      });
      u.status = 'background';
      u.bgId = bgId;
      u.bgTokenSaved = u.bgToken;
      saveItemMeta(u);
      bg.addEventListener('progress', () => {
        const baseBytes = receivedBytesExact(u);
        u.uploadedBytes = Math.min(u.totalSize, baseBytes + (bg.uploaded || 0));
        u.pct = u.totalSize ? Math.min(99, Math.round((u.uploadedBytes / u.totalSize) * 100)) : 0;
        scheduleRender();
      });
      scheduleRender();
      return true;
    } catch (_) {
      return false;
    }
  }

  function receivedBytesExact(u) {
    let bytes = 0;
    if (!u.receivedSet || !u.receivedSet.size) return 0;
    for (const idx of u.receivedSet) {
      const start = idx * u.chunkSize;
      bytes += Math.max(0, Math.min(u.totalSize, start + u.chunkSize) - start);
    }
    return Math.min(u.totalSize, bytes);
  }

  async function runUpload(u) {
    if (u.running || u.status === 'done' || u.status === 'paused' || u.status === 'cancelled') return;
    if (!u.file) {
      u.status = 'needs_file';
      scheduleRender();
      return;
    }
    if (!navigator.onLine) {
      u.status = 'waiting_online';
      scheduleRender();
      return;
    }

    u.running = true;
    u.status = 'uploading';
    u.error = '';
    u.abortControllers = new Set();
    u.startTs = Date.now();
    u.inFlightBytes = new Map();
    updateWakeLock();
    scheduleRender();

    try {
      // Fast single-request path for tiny Drive files (< 512 KiB): 3× fewer HTTP round-trips!
      if (u.targetKind === 'drive' && !u.uploadId && u.totalSize < FAST_MULTIPART_MAX_BYTES) {
        let tries = 0;
        while (u.status === 'uploading') {
          if (!navigator.onLine) {
            u.status = 'waiting_online';
            u.speedBps = 0;
            scheduleRender();
            return;
          }
          const ac = new AbortController();
          u.abortControllers.add(ac);
          let sentBytes = 0;
          const tStart = performance.now();
          try {
            const result = await sendMultipartFast(u, (delta) => {
              sentBytes += delta;
              u.uploadedBytes = Math.min(u.totalSize, sentBytes);
              u.pct = u.totalSize > 0 ? Math.min(99, Math.round((u.uploadedBytes / u.totalSize) * 100)) : 50;
              const dt = Math.max(0.05, (performance.now() - tStart) / 1000);
              u.speedBps = sentBytes / dt;
              scheduleRender();
            }, ac);
            u.abortControllers.delete(ac);
            u.status = 'done';
            u.pct = 100;
            u.uploadedBytes = u.totalSize;
            u.speedBps = 0;
            u.result = result;
            if (!u.skipIdb) removeItemPersistence(u);
            if (typeof u.onComplete === 'function') {
              try { u.onComplete(result); } catch (_) {}
            }
            scheduleRender();
            checkAllDone();
            return;
          } catch (err) {
            u.abortControllers.delete(ac);
            if (err.aborted || u.status !== 'uploading') return;
            if (err.status === 401 || err.status === 403 || err.status === 413) throw err;
            if (++tries >= MAX_RETRIES) throw err;
            const backoff = Math.min(8000, 400 * Math.pow(2, tries - 1));
            await new Promise((r) => setTimeout(r, backoff));
          }
        }
        return;
      }

      const prof = defaultProfile();
      if (!u.fingerprint) {
        u.fingerprint = await computeFingerprint(u.file);
      }
      if (!u.uploadId) {
        const init = await apiFn('/api/v2/uploads/init', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            dir_path: u.dirPath,
            filename: u.filename,
            total_size: u.totalSize,
            chunk_size: prof.chunkSize,
            volume_id: u.volumeId || 'auto',
            visibility: u.visibility || 'shared',
            fingerprint: u.fingerprint,
            target_kind: u.targetKind || 'drive',
            target_meta: u.targetMeta || {},
          }),
        });
        u.uploadId = init.upload_id;
        u.chunkSize = init.chunk_size;
        u.totalChunks = init.total_chunks;
        u.bgToken = init.bg_token;
        u.volumeId = init.volume_id;
        u.receivedSet = new Set(init.received_chunks || []);
        u.resumedFromServer = !!init.resumed;
        u.uploadedBytes = Number(init.received_bytes || 0);
        u.pct = u.totalSize ? Math.min(99, Math.round((u.uploadedBytes / u.totalSize) * 100)) : 5;
        if (init.resumed && u.receivedSet.size > 0) {
          toastFn(`Resuming ${u.filename} from ${u.pct}%`, 'sync', 2500);
        }
        saveItemMeta(u);
      } else {
        // Refresh exact server bitmap before continuing
        try {
          const st = await apiFn(`/api/v2/uploads/${encodeURIComponent(u.uploadId)}`);
          u.chunkSize = st.chunk_size;
          u.totalChunks = st.total_chunks;
          u.bgToken = st.bg_token || u.bgToken;
          u.receivedSet = new Set(st.received_chunks || []);
          u.uploadedBytes = Number(st.received_bytes || 0);
        } catch (e) {
          if (e.status === 404) {
            u.uploadId = null;
            u.receivedSet = new Set();
            u.running = false;
            return runUpload(u);
          }
          throw e;
        }
      }

      const pending = [];
      for (let i = 0; i < u.totalChunks; i++) {
        if (!u.receivedSet.has(i)) pending.push(i);
      }

      // Optional hand-off to Chrome Android Background Fetch API for tab/app-close survival
      if (pending.length > 0 && (await tryStartBackgroundFetch(u, pending))) {
        u.running = false;
        updateWakeLock();
        return;
      }

      // Adaptive parallel worker pool
      const concurrency = Math.max(1, Math.min(prof.concurrency, pending.length || 1));
      let cursor = 0;
      let firstError = null;
      let bytesWindow = 0;
      let lastSpeedTs = Date.now();
      const speedTimer = setInterval(() => {
        const now = Date.now();
        const dt = Math.max(0.25, (now - lastSpeedTs) / 1000);
        const inst = bytesWindow / dt;
        ewmaBps = ewmaBps ? ewmaBps * 0.6 + inst * 0.4 : inst;
        u.speedBps = inst;
        bytesWindow = 0;
        lastSpeedTs = now;
        scheduleRender();
      }, 600);

      async function worker() {
        while (!firstError && u.status === 'uploading') {
          const myPos = cursor++;
          if (myPos >= pending.length) break;
          const idx = pending[myPos];
          const start = idx * u.chunkSize;
          const end = Math.min(u.totalSize, start + u.chunkSize);
          const slice = u.file.slice(start, end);
          // Skip blocking per-chunk JS SHA-256 before send so bytes stream continuously;
          // server verifies full-file SHA-256 asynchronously after O(1) atomic rename!
          const chunkSha = null;

          let tries = 0;
          while (u.status === 'uploading') {
            if (!navigator.onLine) {
              u.status = 'waiting_online';
              throw Object.assign(new Error('Offline — waiting to resume'), { offline: true });
            }
            const ac = new AbortController();
            u.abortControllers.add(ac);
            let chunkSent = 0;
            u.inFlightBytes.set(idx, 0);
            try {
              await sendChunkXhr(
                `/api/v2/uploads/${encodeURIComponent(u.uploadId)}/chunks/${idx}`,
                slice,
                chunkSha,
                (delta) => {
                  chunkSent += delta;
                  bytesWindow += delta;
                  u.inFlightBytes.set(idx, chunkSent);
                  let sumInFlight = 0;
                  for (const v of u.inFlightBytes.values()) sumInFlight += v;
                  const baseDone = receivedBytesExact(u);
                  u.uploadedBytes = Math.min(u.totalSize, baseDone + sumInFlight);
                  u.pct = u.totalSize ? Math.min(99, Math.round((u.uploadedBytes / u.totalSize) * 100)) : 50;
                  scheduleRender();
                },
                ac,
              );
              u.abortControllers.delete(ac);
              u.inFlightBytes.delete(idx);
              u.receivedSet.add(idx);
              saveItemMeta(u);
              break;
            } catch (err) {
              u.abortControllers.delete(ac);
              u.inFlightBytes.delete(idx);
              if (err.aborted || u.status !== 'uploading') return;
              if (err.status === 401 || err.status === 403 || err.status === 404) {
                throw err;
              }
              if (++tries >= MAX_RETRIES) throw err;
              const backoff = Math.min(15000, 500 * Math.pow(2, tries - 1)) + Math.floor(Math.random() * 400);
              await new Promise((r) => setTimeout(r, backoff));
            }
          }
        }
      }

      try {
        await Promise.all(Array.from({ length: concurrency }, () => worker()));
      } catch (e) {
        firstError = e;
      } finally {
        clearInterval(speedTimer);
      }

      if (u.status === 'paused' || u.status === 'cancelled' || u.status === 'waiting_online') {
        u.speedBps = 0;
        saveItemMeta(u, true);
        scheduleRender(true);
        return;
      }
      if (firstError) {
        if (firstError.offline || !navigator.onLine) {
          u.status = 'waiting_online';
          u.speedBps = 0;
          saveItemMeta(u, true);
          scheduleRender(true);
          return;
        }
        throw firstError;
      }

      // Finalize on server (O(1) atomic rename for drive/media, streaming encrypt for WhatsApp!)
      u.status = 'finalizing';
      u.pct = 99;
      u.speedBps = 0;
      scheduleRender();
      const compBody = u.targetKind === 'whatsapp' && u.ephemeralPassphrase
        ? JSON.stringify({ passphrase: u.ephemeralPassphrase })
        : '{}';
      const result = await apiFn(`/api/v2/uploads/${encodeURIComponent(u.uploadId)}/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: compBody,
      });
      u.ephemeralPassphrase = null;
      u.status = 'done';
      u.pct = 100;
      u.uploadedBytes = u.totalSize;
      u.result = result;
      removeItemPersistence(u);
      if (typeof u.onComplete === 'function') {
        try { u.onComplete(result); } catch (_) {}
      }
      scheduleRender();
      checkAllDone();
    } catch (e) {
      u.status = 'error';
      u.error = e.message || 'Upload failed';
      u.speedBps = 0;
      saveItemMeta(u, true);
      toastFn(`Upload failed: ${u.filename} — ${u.error}`, 'danger');
      scheduleRender(true);
    } finally {
      u.running = false;
      u.abortControllers = new Set();
      updateWakeLock();
      pumpQueue();
    }
  }

  function checkAllDone() {
    const busy = items.some((u) => u.status === 'uploading' || u.status === 'queued' || u.status === 'finalizing' || u.status === 'background');
    if (!busy && items.some((u) => u.status === 'done')) {
      onBatchDoneCb();
    }
  }

  function pumpQueue() {
    let activeTotal = 0;
    let activeLarge = 0;
    for (const u of items) {
      if (u.running) {
        activeTotal++;
        if (u.totalSize >= LARGE_FILE_THRESHOLD) activeLarge++;
      }
    }
    if (activeTotal >= SMALL_FILE_CONCURRENCY) return;
    for (const u of items) {
      if (activeTotal >= SMALL_FILE_CONCURRENCY) break;
      if (u.status !== 'queued') continue;
      const isLarge = u.totalSize >= LARGE_FILE_THRESHOLD;
      if (isLarge) {
        if (activeLarge >= LARGE_FILE_CONCURRENCY) continue;
        activeLarge++;
      }
      activeTotal++;
      runUpload(u);
    }
  }

  function setBatchStats(stats) {
    lastBatchStats = stats ? { ...stats } : null;
    scheduleRender(true);
  }

  async function enqueueEntries(entries, opts = {}) {
    const list = Array.from(entries || []);
    if (!list.length) return [];
    const created = [];
    const isLargeBatch = list.length > 40;
    if (opts.batchStats) {
      lastBatchStats = { ...opts.batchStats };
    }
    for (const entry of list) {
      const file = entry.file || entry;
      if (!file || typeof file.name !== 'string') continue;
      const dirPath = entry.dirPath || opts.dirPath || '/';
      const localId = `up-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const skipIdb = isLargeBatch && file.size < FAST_MULTIPART_MAX_BYTES;
      const u = {
        localId,
        uploadId: null,
        file,
        filename: file.name,
        relPath: entry.relPath || file.name,
        totalSize: file.size,
        dirPath,
        volumeId: opts.volumeId || 'auto',
        visibility: opts.visibility || 'shared',
        targetKind: opts.targetKind || 'drive',
        targetMeta: opts.targetMeta || {},
        ephemeralPassphrase: opts.passphrase || null, // RAM ONLY!
        onComplete: opts.onComplete || null,
        chunkSize: 0,
        totalChunks: 1,
        receivedSet: new Set(),
        uploadedBytes: 0,
        pct: 0,
        speedBps: 0,
        status: 'queued',
        error: '',
        running: false,
        blobCached: false,
        skipIdb,
      };
      // Cache blobs only for reasonable batch sizes & non-sensitive uploads
      if (!isLargeBatch && u.targetKind !== 'whatsapp' && file.size >= 256 * 1024 && (await canCacheBlob(file.size))) {
        u.blobCached = await idbPut(IDB_BLOBS, file, localId);
      }
      if (!skipIdb) saveItemMeta(u);
      items.push(u);
      created.push(u);
    }
    scheduleRender(true);
    pumpQueue();
    return created;
  }

  async function enqueue(fileList, opts = {}) {
    const files = Array.from(fileList || []);
    return enqueueEntries(files.map((file) => ({ file, dirPath: opts.dirPath || '/' })), opts);
  }

  function pause(localId) {
    const u = items.find((x) => x.localId === localId);
    if (!u) return;
    u.status = 'paused';
    if (u.abortControllers) u.abortControllers.forEach((ac) => ac.abort());
    u.speedBps = 0;
    saveItemMeta(u);
    updateWakeLock();
    scheduleRender();
  }

  function resume(localId) {
    const u = items.find((x) => x.localId === localId);
    if (!u) return;
    u.status = 'queued';
    scheduleRender();
    pumpQueue();
  }

  function retry(localId) {
    resume(localId);
  }

  async function cancel(localId) {
    const idx = items.findIndex((x) => x.localId === localId);
    if (idx < 0) return;
    const u = items[idx];
    u.status = 'cancelled';
    if (u.abortControllers) u.abortControllers.forEach((ac) => ac.abort());
    if (u.bgId && 'serviceWorker' in navigator) {
      navigator.serviceWorker.ready.then((reg) => reg.backgroundFetch && reg.backgroundFetch.get(u.bgId))
        .then((bg) => bg && bg.abort && bg.abort())
        .catch(() => {});
    }
    if (u.uploadId) {
      apiFn(`/api/v2/uploads/${encodeURIComponent(u.uploadId)}`, { method: 'DELETE' }).catch(() => {});
    }
    removeItemPersistence(u);
    items.splice(idx, 1);
    updateWakeLock();
    scheduleRender();
    pumpQueue();
  }

  function clearFinished() {
    for (let i = items.length - 1; i >= 0; i--) {
      if (items[i].status === 'done') items.splice(i, 1);
    }
    if (!items.length) lastBatchStats = null;
    scheduleRender();
  }

  function setBgFetchEnabled(val) {
    bgFetchEnabled = !!val;
    localStorage.setItem('ac_bg_upload', bgFetchEnabled ? '1' : '0');
    scheduleRender();
  }

  async function syncInterrupted() {
    if (!apiFn) return;
    try {
      const [srvResp, idbMetas] = await Promise.all([
        apiFn('/api/v2/uploads/active').catch(() => ({ uploads: [] })),
        idbGetAll(IDB_STORE),
      ]);
      const srvList = srvResp.uploads || [];
      const activeIds = new Set(items.map((x) => x.uploadId).filter(Boolean));
      const idbByUpId = new Map();
      for (const m of idbMetas) {
        if (m.uploadId) idbByUpId.set(m.uploadId, m);
      }

      interrupted.length = 0;
      for (const s of srvList) {
        if (activeIds.has(s.upload_id)) continue;
        // Skip zero-knowledge WhatsApp items after restart (passphrase is never persisted)
        if (s.target_kind === 'whatsapp') continue;
        const meta = idbByUpId.get(s.upload_id);
        const blob = meta && meta.hasBlob ? await idbGet(IDB_BLOBS, meta.localId) : null;
        interrupted.push({
          uploadId: s.upload_id,
          localId: meta ? meta.localId : `srv-${s.upload_id}`,
          filename: s.filename,
          virtualPath: s.virtual_path,
          dirPath: s.virtual_path.split('/').slice(0, -1).join('/') || '/',
          volumeId: s.volume_id,
          visibility: s.visibility,
          targetKind: s.target_kind,
          totalSize: s.total_size,
          receivedBytes: s.received_bytes,
          chunkSize: s.chunk_size,
          totalChunks: s.total_chunks,
          receivedChunks: s.received_chunks || [],
          fingerprint: s.fingerprint,
          pct: s.total_size ? Math.min(99, Math.round((s.received_bytes / s.total_size) * 100)) : 0,
          file: blob || null,
        });
      }
      // Clean stale IDB records whose server sessions no longer exist
      const srvIds = new Set(srvList.map((s) => s.upload_id));
      for (const m of idbMetas) {
        if (m.uploadId && !srvIds.has(m.uploadId) && !items.some((x) => x.localId === m.localId)) {
          idbDel(IDB_STORE, m.localId);
          idbDel(IDB_BLOBS, m.localId);
        }
      }
      scheduleRender();
    } catch (_) {}
  }

  async function resumeInterrupted(uploadId, repickedFile = null) {
    const idx = interrupted.findIndex((x) => x.uploadId === uploadId);
    if (idx < 0) return;
    const rec = interrupted[idx];
    const file = repickedFile || rec.file;
    if (!file) return;
    if (repickedFile) {
      const fp = await computeFingerprint(repickedFile);
      if ((rec.fingerprint && fp !== rec.fingerprint) || repickedFile.size !== rec.totalSize) {
        toastFn('Selected file does not match the interrupted upload', 'warn');
        return;
      }
    }
    interrupted.splice(idx, 1);
    const u = {
      localId: rec.localId,
      uploadId: rec.uploadId,
      file,
      filename: rec.filename,
      totalSize: rec.totalSize,
      dirPath: rec.dirPath,
      volumeId: rec.volumeId,
      visibility: rec.visibility,
      targetKind: rec.targetKind,
      targetMeta: {},
      chunkSize: rec.chunkSize,
      totalChunks: rec.totalChunks,
      receivedSet: new Set(rec.receivedChunks),
      uploadedBytes: rec.receivedBytes,
      pct: rec.pct,
      speedBps: 0,
      status: 'queued',
      error: '',
      running: false,
      blobCached: !!rec.file,
      fingerprint: rec.fingerprint,
    };
    items.push(u);
    scheduleRender();
    pumpQueue();
  }

  async function discardInterrupted(uploadId) {
    const idx = interrupted.findIndex((x) => x.uploadId === uploadId);
    if (idx < 0) return;
    const rec = interrupted[idx];
    interrupted.splice(idx, 1);
    await apiFn(`/api/v2/uploads/${encodeURIComponent(uploadId)}`, { method: 'DELETE' }).catch(() => {});
    idbDel(IDB_STORE, rec.localId);
    idbDel(IDB_BLOBS, rec.localId);
    scheduleRender();
  }

  function handleSwMessage(data) {
    if (!data || !data.type) return;
    if (data.type === 'bg_upload_done') {
      const u = items.find((x) => x.uploadId === data.uploadId);
      if (u) {
        u.status = 'done';
        u.pct = 100;
        u.uploadedBytes = u.totalSize;
        removeItemPersistence(u);
        if (typeof u.onComplete === 'function') {
          try { u.onComplete({ file: { name: data.filename || u.filename } }); } catch (_) {}
        }
        scheduleRender();
        checkAllDone();
      }
      toastFn(`Background upload complete: ${data.filename || 'file'}`, 'ok');
      onBatchDoneCb();
    } else if (data.type === 'bg_upload_fail') {
      const u = items.find((x) => x.uploadId === data.uploadId);
      if (u) {
        u.status = 'error';
        u.error = data.reason || 'Background upload interrupted';
        scheduleRender();
      }
    }
  }

  function init(cfg) {
    apiFn = cfg.api;
    csrfFn = cfg.getCsrf || (() => '');
    deviceIdFn = cfg.getDeviceId || (() => '');
    toastFn = cfg.toast || (() => {});
    onRenderCb = cfg.onRender || (() => {});
    onBatchDoneCb = cfg.onBatchDone || (() => {});

    window.addEventListener('online', () => {
      let resumed = false;
      for (const u of items) {
        if (u.status === 'waiting_online') {
          u.status = 'queued';
          resumed = true;
        }
      }
      if (resumed) {
        toastFn('Back online — resuming uploads', 'sync');
        pumpQueue();
      }
    });

    window.addEventListener('offline', () => {
      for (const u of items) {
        if (u.status === 'uploading') {
          u.status = 'waiting_online';
          if (u.abortControllers) u.abortControllers.forEach((ac) => ac.abort());
        }
      }
      scheduleRender();
    });

    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') updateWakeLock();
    });

    window.addEventListener('beforeunload', (e) => {
      const fgActive = items.some((u) => u.status === 'uploading' || u.status === 'finalizing');
      if (fgActive) {
        e.preventDefault();
        e.returnValue = '';
      }
    });

    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.addEventListener('message', (ev) => handleSwMessage(ev.data));
    }
  }

  window.AlphaUpload = {
    init,
    enqueue,
    enqueueEntries,
    setBatchStats,
    pause,
    resume,
    retry,
    cancel,
    clearFinished,
    setBgFetchEnabled,
    syncInterrupted,
    resumeInterrupted,
    discardInterrupted,
    getSnapshot,
    fmtSpeed,
    fmtEta,
    computeFingerprint,
    supportsBgFetch,
  };
})();
