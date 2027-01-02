// ============================================================================
// Alpha Cloud v7 — Batch Ops, Streaming ZIP, FTS5 Global Search,
// Playlists (wired to AlphaMusic), Media Meta/Poster/Subs, Photos YYYY/MM &
// Similar Photos (dHash), Sessions, App Passwords, TOTP 2FA, Quotas,
// Encrypted Online Backups & Automation Rules
// (Zero inline onclick XSS — pure data-action delegated event handling)
// ============================================================================

(function () {
  'use strict';

  const selectedIds = new Set();
  let playlistsCache = [];
  let playlistShuffle = false;
  let playlistRepeat = false;

  function getDriveItems() {
    if (window.AlphaState && typeof window.AlphaState.driveItems === 'function') {
      return window.AlphaState.driveItems() || [];
    }
    return [];
  }

  function toggleSelect(fileId, checked) {
    if (checked) selectedIds.add(fileId);
    else selectedIds.delete(fileId);
    document.querySelectorAll('.drive-sel-chk').forEach((c) => {
      if (c.dataset.fileId === fileId) c.checked = !!checked;
    });
    renderBatchBar();
  }

  function clearSelection() {
    selectedIds.clear();
    document.querySelectorAll('.drive-sel-chk').forEach((c) => { c.checked = false; });
    renderBatchBar();
  }

  function selectAllVisible() {
    const items = getDriveItems();
    const allSel = items.length > 0 && items.every((x) => selectedIds.has(x.id));
    if (allSel) {
      clearSelection();
      return;
    }
    for (const it of items) selectedIds.add(it.id);
    document.querySelectorAll('.drive-sel-chk').forEach((c) => { c.checked = true; });
    renderBatchBar();
  }

  function renderBatchBar() {
    const bar = document.getElementById('driveBatchBar');
    const cnt = document.getElementById('driveBatchCount');
    if (!bar || !cnt) return;
    const n = selectedIds.size;
    bar.classList.toggle('hidden', n === 0);
    cnt.textContent = `${n} selected`;
    const inTrash = typeof currentDriveMode !== 'undefined' && currentDriveMode === 'trash';
    const trashBtn = document.getElementById('batchTrashBtn');
    const restoreBtn = document.getElementById('batchRestoreBtn');
    if (trashBtn) trashBtn.classList.toggle('hidden', inTrash);
    if (restoreBtn) restoreBtn.classList.toggle('hidden', !inTrash);
  }

  async function runBatch(action) {
    const ids = Array.from(selectedIds);
    if (!ids.length) return;
    const body = { action, file_ids: ids };
    if (action === 'move') {
      const r = await openFormModal({
        title: `Move ${ids.length} item(s)`,
        fields: [{ name: 'dir', label: 'Destination folder', value: '/', required: true }],
        submitText: 'Move',
      });
      if (!r) return;
      body.target_dir = r.dir.trim() || '/';
    } else if (action === 'visibility') {
      const r = await openFormModal({
        title: `Set Visibility (${ids.length} item(s))`,
        fields: [{
          name: 'vis',
          label: 'Visibility',
          type: 'select',
          value: 'shared',
          options: [
            { value: 'shared', label: 'Shared (all users)' },
            { value: 'private', label: 'Private (owner only)' },
          ],
        }],
        submitText: 'Apply',
      });
      if (!r) return;
      body.visibility = r.vis;
    } else if (action === 'delete') {
      const ok = await confirmModal({
        title: `Delete ${ids.length} item(s) permanently?`,
        message: 'This cannot be undone.',
        confirmText: 'Delete Forever',
        danger: true,
      });
      if (!ok) return;
    }
    try {
      const res = await api('/api/files/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      toast(`Updated ${res.processed} item(s)${res.errors?.length ? ` (${res.errors.length} failed)` : ''}`, res.errors?.length ? 'warn' : 'ok');
      clearSelection();
      refreshCurrentDriveView({ fromHistory: true });
      loadOverview();
    } catch (e) { toast(e.message, 'danger'); }
  }

  // Zero-RAM streaming ZIP download via short-lived token URL
  async function triggerStreamingZip(payload, label) {
    toast(label || 'Preparing ZIP bundle…', 'sync', 2500);
    try {
      const d = await api('/api/files/download-zip?mode=token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!d || !d.url) throw new Error('ZIP link missing');
      const a = document.createElement('a');
      a.href = d.url;
      a.download = 'alpha-cloud-bundle.zip';
      document.body.appendChild(a);
      a.click();
      a.remove();
      toast('ZIP download started', 'ok');
    } catch (e) { toast(e.message, 'danger'); }
  }

  function downloadSelectedZip() {
    const ids = Array.from(selectedIds);
    if (!ids.length) return;
    return triggerStreamingZip({ file_ids: ids }, `Building ZIP (${ids.length} item${ids.length === 1 ? '' : 's'})…`);
  }

  function downloadFolderZip() {
    return triggerStreamingZip({ dir_path: currentPath || '/' }, 'Zipping current folder…');
  }

  // ---- Unified FTS5 Search modal (Drive + Media) ----
  async function runUnifiedFtsPrompt() {
    const res = await openFormModal({
      title: 'Instant FTS5 Search (Drive + Media)',
      fields: [{ name: 'q', label: 'Search query', placeholder: 'Movie title, filename, path…', required: true }],
      submitText: 'Search',
    });
    if (!res || !res.q.trim()) return;
    try {
      const d = await api(`/api/files/search?q=${encodeURIComponent(res.q.trim())}`);
      const hits = d.results || [];
      const html = hits.length ? `<div class="list-clean">${hits.map((h) => `
        <div class="list-item">
          <div class="grow">
            <div class="item-title">${esc(h.title || h.name)} <span class="badge">${esc(h.type)}</span></div>
            <div class="item-meta truncate">${esc(h.subtitle || '')}</div>
          </div>
          ${h.type === 'media'
            ? `<button type="button" class="xs primary" data-v6="fts-play" data-id="${esc(h.id)}">Play</button>`
            : `<button type="button" class="xs" data-v6="fts-open" data-id="${esc(h.id)}">Open</button>`}
        </div>`).join('')}</div>` : '<div class="muted" style="padding:16px 0;">No matches found.</div>';
      infoModal({ title: `Search: ${res.q.trim()}`, html });
    } catch (e) { toast(e.message, 'danger'); }
  }

  // ---- Photos YYYY/MM Organizer ----
  async function organizePhotosByDate() {
    const ok = await confirmModal({
      title: 'Organize Photos into YYYY/MM?',
      message: 'Moves files inside /Photos and /Camera into /Photos/YYYY/MM/ folders based on EXIF capture date (local timezone).',
      confirmText: 'Organize',
    });
    if (!ok) return;
    try {
      const r = await api('/api/photos/organize-by-date', { method: 'POST' });
      toast(`Organized ${r.moved || 0} file(s), ${r.skipped || 0} unchanged`, 'ok');
      loadPhotos();
    } catch (e) { toast(e.message, 'danger'); }
  }

  // ---- Perceptual Duplicate Photos (64-bit dHash) ----
  async function findSimilarPhotos() {
    toast('Scanning perceptual photo hashes…', 'sync', 2000);
    try {
      const d = await api('/api/photos/similar?distance=6');
      const groups = d.groups || [];
      if (!groups.length) {
        return toast('No visually similar duplicate photos found', 'ok');
      }
      const html = `<div class="stack-sm">${groups.map((g) => `
        <div class="card" style="padding:10px 12px;">
          <div class="between" style="margin-bottom:6px;">
            <span class="badge brand">${g.count} similar</span>
            <span class="mono muted" style="font-size:11px;">dHash ${esc(g.phash)}</span>
          </div>
          <div class="list-clean">${(g.items || []).map((it) => `
            <div class="list-item" style="padding:6px 0;">
              <img src="/api/photos/${encodeURIComponent(it.id)}/thumb" alt="" style="width:40px;height:40px;object-fit:cover;border-radius:6px;flex-shrink:0;" />
              <div class="grow">
                <div class="item-title truncate" style="font-size:12.5px;">${esc(it.name)}</div>
                <div class="item-meta tnum truncate">${fmtBytes(it.size_bytes)} · dist ${it.distance}</div>
              </div>
              <button type="button" class="xs" data-v6="fts-open" data-id="${esc(it.id)}">View</button>
            </div>`).join('')}</div>
        </div>`).join('')}</div>`;
      infoModal({ title: `Similar Photos (${groups.length} group${groups.length === 1 ? '' : 's'})`, html });
    } catch (e) { toast(e.message, 'danger'); }
  }

  // ---- Media Polish: Edit Metadata, Upload Poster, Upload Subtitle ----
  async function editCurrentMediaMeta() {
    if (!vpCurrent) return;
    const r = await openFormModal({
      title: 'Edit Media Details',
      fields: [
        { name: 'title', label: 'Title', value: vpCurrent.title || '', required: true },
        { name: 'year', label: 'Year (optional)', value: vpCurrent.year || '' },
        { name: 'overview', label: 'Overview', value: vpCurrent.overview || '' },
      ],
      submitText: 'Save',
    });
    if (!r) return;
    try {
      const body = { title: r.title.trim(), overview: r.overview };
      if (r.year && Number(r.year) > 1800) body.year = Number(r.year);
      await api(`/api/media/${encodeURIComponent(vpCurrent.id)}/meta`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      toast('Media metadata updated', 'ok');
      openVideoPlayer(vpCurrent.id);
    } catch (e) { toast(e.message, 'danger'); }
  }

  async function uploadPosterForCurrent(files) {
    if (!vpCurrent || !files || !files.length) return;
    const fd = new FormData();
    fd.append('file', files[0]);
    try {
      await api(`/api/media/${encodeURIComponent(vpCurrent.id)}/poster`, { method: 'POST', body: fd });
      toast('Poster updated', 'ok');
      const v = document.getElementById('vpVideo');
      if (v) v.poster = `/api/media/${encodeURIComponent(vpCurrent.id)}/poster?t=${Date.now()}`;
      if (currentTab === 'media') loadMediaHome();
    } catch (e) { toast(e.message, 'danger'); }
  }

  async function uploadSubtitleForCurrent(files) {
    if (!vpCurrent || !files || !files.length) return;
    const f = files[0];
    const fd = new FormData();
    fd.append('lang', 'en');
    fd.append('label', f.name.replace(/\.(srt|vtt)$/i, ''));
    fd.append('file', f);
    try {
      await api(`/api/media/${encodeURIComponent(vpCurrent.id)}/subtitles`, { method: 'POST', body: fd });
      toast('Subtitle added (.srt converted to VTT)', 'ok');
      openVideoPlayer(vpCurrent.id);
    } catch (e) { toast(e.message, 'danger'); }
  }

  // ---- Audio Playlists (wired to AlphaMusic in app.js) ----
  async function loadPlaylists() {
    const box = document.getElementById('mediaPlaylistsBox');
    if (!box) return;
    try {
      const d = await api('/api/media/playlists');
      playlistsCache = d.playlists || [];
      box.innerHTML = playlistsCache.length ? playlistsCache.map((pl) => `
        <div class="list-item">
          <div class="grow">
            <div class="item-title">${esc(pl.name)} <span class="badge">${pl.count} track${pl.count === 1 ? '' : 's'}</span></div>
            <div class="item-meta truncate">${pl.tracks.map((t) => esc(t.title)).join(', ') || 'Empty playlist'}</div>
          </div>
          <div class="row-nowrap" style="gap:6px;">
            ${pl.count ? `<button type="button" class="xs primary" data-v6="pl-play" data-id="${esc(pl.id)}">Play</button>` : ''}
            <button type="button" class="xs danger" data-v6="pl-del" data-id="${esc(pl.id)}" data-name="${esc(pl.name)}">Delete</button>
          </div>
        </div>`).join('') : '<div class="muted" style="font-size:12.5px;padding:12px 16px;">No playlists yet — create one to organize your music.</div>';
    } catch (_) {}
  }

  async function createPlaylistPrompt() {
    const r = await openFormModal({
      title: 'New Music Playlist',
      fields: [{ name: 'name', label: 'Playlist name', placeholder: 'e.g. Road Trip', required: true }],
      submitText: 'Create',
    });
    if (!r) return;
    try {
      await api('/api/media/playlists', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: r.name.trim() }),
      });
      toast('Playlist created', 'ok');
      loadPlaylists();
    } catch (e) { toast(e.message, 'danger'); }
  }

  async function deletePlaylist(pid, name) {
    const ok = await confirmModal({ title: 'Delete Playlist?', message: `Remove "${name}"? Audio files are not deleted.`, confirmText: 'Delete', danger: true });
    if (!ok) return;
    try {
      await api(`/api/media/playlists/${encodeURIComponent(pid)}`, { method: 'DELETE' });
      toast('Playlist deleted', 'ok');
      loadPlaylists();
    } catch (e) { toast(e.message, 'danger'); }
  }

  function playPlaylist(pid) {
    const pl = playlistsCache.find((p) => p.id === pid);
    if (!pl || !pl.tracks.length) return;
    if (window.AlphaMusic && typeof window.AlphaMusic.playQueue === 'function') {
      window.AlphaMusic.playQueue(pl.tracks.slice(), playlistShuffle, playlistRepeat);
      toast(`Playing "${pl.name}"${playlistShuffle ? ' (shuffled)' : ''}`, 'ok', 2000);
    }
  }

  function toggleShuffle() {
    playlistShuffle = !playlistShuffle;
    if (window.AlphaMusic && typeof window.AlphaMusic.setShuffle === 'function') {
      window.AlphaMusic.setShuffle(playlistShuffle);
    }
    const btn = document.getElementById('plShuffleBtn');
    if (btn) btn.classList.toggle('primary', playlistShuffle);
    toast(`Shuffle ${playlistShuffle ? 'ON' : 'OFF'}`, 'sync', 1600);
  }

  function toggleRepeat() {
    playlistRepeat = !playlistRepeat;
    if (window.AlphaMusic && typeof window.AlphaMusic.setRepeat === 'function') {
      window.AlphaMusic.setRepeat(playlistRepeat);
    }
    const btn = document.getElementById('plRepeatBtn');
    if (btn) btn.classList.toggle('primary', playlistRepeat);
    toast(`Repeat ${playlistRepeat ? 'ON' : 'OFF'}`, 'sync', 1600);
  }

  // ---- Active Sessions Manager ----
  async function loadSessionsCard() {
    const box = document.getElementById('sessionsList');
    if (!box) return;
    try {
      const d = await api('/api/auth/sessions');
      const list = d.sessions || [];
      box.innerHTML = list.map((s) => `
        <div class="list-item">
          <div class="grow">
            <div class="item-title mono">${esc(s.ip || 'unknown')} ${s.is_current ? '<span class="badge ok">This session</span>' : ''}</div>
            <div class="item-meta truncate">${esc(s.user_agent || 'Browser')} · ${new Date(s.created_at * 1000).toLocaleString()}</div>
          </div>
          ${s.is_current ? '' : `<button type="button" class="xs danger" data-v6="sess-revoke" data-id="${esc(s.id)}">Revoke</button>`}
        </div>`).join('') || '<div class="muted" style="padding:12px;">No active sessions.</div>';
    } catch (_) {}
  }

  async function revokeSession(prefix) {
    try {
      await api(`/api/auth/sessions/${encodeURIComponent(prefix)}`, { method: 'DELETE' });
      toast('Session revoked', 'ok');
      loadSessionsCard();
    } catch (e) { toast(e.message, 'danger'); }
  }

  // ---- App Passwords (WebDAV with TOTP 2FA enabled!) ----
  async function loadAppPasswordsCard() {
    const box = document.getElementById('appPasswordsList');
    if (!box) return;
    try {
      const d = await api('/api/auth/app-passwords');
      const list = d.app_passwords || [];
      box.innerHTML = list.length ? list.map((p) => `
        <div class="list-item">
          <div class="grow">
            <div class="item-title">${esc(p.label)} <span class="badge">${esc(p.scope)}</span></div>
            <div class="item-meta">Created ${new Date(p.created_at * 1000).toLocaleDateString()}${p.last_used_at ? ` · Used ${fmtRelTime(p.last_used_at)}` : ' · Never used'}</div>
          </div>
          <button type="button" class="xs danger" data-v6="apppw-del" data-id="${esc(p.id)}">Revoke</button>
        </div>`).join('') : '<div class="muted" style="padding:12px 16px;font-size:12.5px;">No app passwords yet. Required for WebDAV when 2FA is enabled.</div>';
    } catch (_) {}
  }

  async function createAppPassword() {
    const r = await openFormModal({
      title: 'New WebDAV App Password',
      fields: [{ name: 'label', label: 'Device label', placeholder: 'e.g. Windows Laptop VLC', required: true }],
      submitText: 'Generate',
    });
    if (!r) return;
    try {
      const d = await api('/api/auth/app-passwords', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ label: r.label.trim() }),
      });
      infoModal({
        title: `App Password: ${d.label}`,
        html: `<div class="stack">
          <div class="callout warn"><div style="font-size:12.5px;">Copy this now — it will never be shown again. Use it as your WebDAV password alongside username <strong>${esc(currentUser?.username || '')}</strong>.</div></div>
          <div class="row-nowrap"><input class="full mono" readonly value="${esc(d.password)}" /><button type="button" class="sm primary" data-v6="copy-val" data-val="${esc(d.password)}" data-msg="App password copied">Copy</button></div>
        </div>`,
      });
      loadAppPasswordsCard();
    } catch (e) { toast(e.message, 'danger'); }
  }

  async function deleteAppPassword(id) {
    try {
      await api(`/api/auth/app-passwords/${encodeURIComponent(id)}`, { method: 'DELETE' });
      toast('App password revoked', 'ok');
      loadAppPasswordsCard();
    } catch (e) { toast(e.message, 'danger'); }
  }

  // ---- TOTP 2FA ----
  async function loadTotpCard() {
    const badge = document.getElementById('totpStatusBadge');
    const enBtn = document.getElementById('totpSetupBtn');
    const disBtn = document.getElementById('totpDisableBtn');
    if (!badge) return;
    try {
      const d = await api('/api/auth/totp/status');
      badge.textContent = d.enabled ? 'Enabled' : 'Off';
      badge.className = `badge ${d.enabled ? 'ok' : ''}`;
      if (enBtn) enBtn.classList.toggle('hidden', !!d.enabled);
      if (disBtn) disBtn.classList.toggle('hidden', !d.enabled);
    } catch (_) {}
  }

  async function setupTotp() {
    try {
      const d = await api('/api/auth/totp/setup', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      infoModal({
        title: 'Set Up Authenticator 2FA',
        html: `<div class="stack">
          <div class="muted" style="font-size:12.5px;">Add this secret key manually in Google Authenticator, Authy, or Bitwarden:</div>
          <div class="row-nowrap"><input class="full mono" readonly value="${esc(d.secret)}" /><button type="button" class="sm primary" data-v6="copy-val" data-val="${esc(d.secret)}" data-msg="2FA secret copied">Copy</button></div>
          <div class="muted" style="font-size:11.5px;">URI: <span class="mono" style="overflow-wrap:anywhere;">${esc(d.otpauth_uri)}</span></div>
          <form class="row" id="totpEnableForm">
            <input name="code" class="grow mono" maxlength="6" placeholder="6-digit code" required />
            <button type="submit" class="primary sm">Enable 2FA</button>
          </form>
        </div>`,
      });
      const form = document.getElementById('totpEnableForm');
      if (form) form.addEventListener('submit', (e) => { e.preventDefault(); confirmEnableTotp(form.code.value); });
    } catch (e) { toast(e.message, 'danger'); }
  }

  async function confirmEnableTotp(code) {
    try {
      await api('/api/auth/totp/enable', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: String(code || '').trim() }),
      });
      closeGenericModal();
      toast('Two-factor authentication enabled!', 'ok');
      loadTotpCard();
    } catch (e) { toast(e.message, 'danger'); }
  }

  async function disableTotp() {
    const r = await openFormModal({
      title: 'Disable Two-Factor Auth',
      fields: [{ name: 'password', label: 'Confirm your password', type: 'password', required: true }],
      submitText: 'Disable 2FA',
      danger: true,
    });
    if (!r) return;
    try {
      await api('/api/auth/totp/disable', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: r.password }),
      });
      toast('Two-factor authentication disabled', 'ok');
      loadTotpCard();
    } catch (e) { toast(e.message, 'danger'); }
  }

  // ---- Per-User Quotas ----
  async function loadQuotasCard() {
    const myEl = document.getElementById('myQuotaMeta');
    if (myEl) {
      try {
        const q = await api('/api/auth/quota');
        myEl.textContent = q.unlimited
          ? `${fmtBytes(q.used_bytes)} used · Unlimited quota`
          : `${fmtBytes(q.used_bytes)} / ${fmtBytes(q.quota_bytes)}`;
      } catch (_) {}
    }
    const box = document.getElementById('adminQuotasList');
    if (!box || !currentUser || currentUser.role !== 'admin') return;
    try {
      const d = await api('/api/admin/quotas');
      box.innerHTML = (d.quotas || []).map((u) => `
        <div class="list-item">
          <div class="grow">
            <div class="item-title">${esc(u.username)} <span class="badge">${esc(u.role)}</span></div>
            <div class="item-meta">${fmtBytes(u.used_bytes)} used · Quota: ${u.quota_bytes > 0 ? fmtBytes(u.quota_bytes) : 'Unlimited'}</div>
          </div>
          <button type="button" class="xs" data-v6="quota-set" data-uid="${u.id}" data-name="${esc(u.username)}" data-cur="${u.quota_bytes > 0 ? (u.quota_bytes / 1073741824).toFixed(1) : 0}">Set Quota</button>
        </div>`).join('');
    } catch (_) {}
  }

  async function setUserQuota(uid, uname, curGb) {
    const r = await openFormModal({
      title: `Storage Quota for ${uname}`,
      note: 'Enter 0 for unlimited storage.',
      fields: [{ name: 'gb', label: 'Limit (GiB)', type: 'number', value: curGb, required: true }],
      submitText: 'Save',
    });
    if (!r) return;
    try {
      await api(`/api/admin/users/${uid}/quota`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ quota_gb: Number(r.gb) || 0 }),
      });
      toast('Quota updated', 'ok');
      loadQuotasCard();
    } catch (e) { toast(e.message, 'danger'); }
  }

  // ---- Automated Encrypted SQLite Backups ----
  async function loadBackupsCard() {
    const box = document.getElementById('backupsList');
    if (!box || !currentUser || currentUser.role !== 'admin') return;
    try {
      const d = await api('/api/admin/backups');
      const list = d.backups || [];
      box.innerHTML = list.length ? list.map((b) => `
        <div class="list-item">
          <div class="grow">
            <div class="item-title mono">${esc(b.name)} ${b.encrypted ? '<span class="badge ok">Encrypted</span>' : '<span class="badge warn">Legacy</span>'}</div>
            <div class="item-meta">${fmtBytes(b.size_bytes)} · ${new Date(b.created_at * 1000).toLocaleString()}</div>
          </div>
          <div class="row-nowrap" style="gap:6px;">
            <a class="btn xs" href="/api/admin/backups/${encodeURIComponent(b.name)}/download">Download</a>
            <button type="button" class="xs danger" data-v6="bak-del" data-id="${esc(b.name)}">Delete</button>
          </div>
        </div>`).join('') : '<div class="muted" style="padding:12px 16px;font-size:12.5px;">No backups yet. Daily encrypted snapshots run automatically.</div>';
    } catch (_) {}
  }

  async function createBackupNow() {
    toast('Creating compressed encrypted SQLite snapshot…', 'sync', 2500);
    try {
      const snap = await api('/api/admin/backups', { method: 'POST' });
      const ratio = snap.raw_size_bytes ? ` (${Math.round((1 - snap.size_bytes / snap.raw_size_bytes) * 100)}% smaller)` : '';
      toast(`Backup created (${fmtBytes(snap.size_bytes)}${ratio})${snap.mirrored_to ? ` · Mirrored to ${snap.mirrored_to}` : ''}`, 'ok');
      loadBackupsCard();
    } catch (e) { toast(e.message, 'danger'); }
  }

  async function deleteBackup(name) {
    const ok = await confirmModal({ title: 'Delete Backup?', message: name, confirmText: 'Delete', danger: true });
    if (!ok) return;
    try {
      await api(`/api/admin/backups/${encodeURIComponent(name)}`, { method: 'DELETE' });
      toast('Backup deleted', 'ok');
      loadBackupsCard();
    } catch (e) { toast(e.message, 'danger'); }
  }

  // ---- Automation Rules (Admin) ----
  async function loadAutomationsCard() {
    const box = document.getElementById('automationsList');
    if (!box || !currentUser || currentUser.role !== 'admin') return;
    try {
      const d = await api('/api/automations');
      const list = d.rules || [];
      box.innerHTML = list.length ? list.map((r) => `
        <div class="list-item">
          <div class="grow">
            <div class="item-title">${esc(r.name)} <span class="badge">${esc(r.kind)}</span> ${r.last_status ? `<span class="badge ${r.last_status === 'ok' ? 'ok' : 'warn'}">${esc(r.last_status)}</span>` : ''}</div>
            <div class="item-meta">Every ${r.interval_hours}h${r.last_run_at ? ` · Last run ${fmtRelTime(r.last_run_at)}` : ' · Pending'}</div>
          </div>
          <div class="row-nowrap" style="gap:6px;">
            <button type="button" class="xs ${r.enabled ? '' : 'primary'}" data-v6="auto-tog" data-id="${esc(r.id)}" data-en="${r.enabled ? '0' : '1'}">${r.enabled ? 'Pause' : 'Enable'}</button>
            <button type="button" class="xs danger" data-v6="auto-del" data-id="${esc(r.id)}">Delete</button>
          </div>
        </div>`).join('') : '<div class="muted" style="padding:12px 16px;font-size:12.5px;">No custom rules yet — daily backups & hourly upload GC run automatically.</div>';
    } catch (_) {}
  }

  async function createAutomationRule() {
    const r = await openFormModal({
      title: 'New Automation Rule',
      fields: [
        { name: 'name', label: 'Rule name', placeholder: 'e.g. Weekly Photo Organizer', required: true },
        {
          name: 'kind',
          label: 'Task',
          type: 'select',
          value: 'low_space_check',
          options: [
            { value: 'low_space_check', label: 'Low-space volume check' },
            { value: 'backup_snapshot', label: 'Encrypted SQLite backup' },
            { value: 'upload_gc', label: 'Orphaned upload cleanup' },
            { value: 'photo_organize', label: 'Organize photos YYYY/MM' },
            { value: 'integrity_scrub', label: 'Integrity scrub check' },
          ],
        },
        { name: 'hours', label: 'Interval (hours)', type: 'number', value: '24', required: true },
      ],
      submitText: 'Create Rule',
    });
    if (!r) return;
    try {
      await api('/api/automations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: r.name.trim(), kind: r.kind, interval_hours: Number(r.hours) || 24 }),
      });
      toast('Automation rule added', 'ok');
      loadAutomationsCard();
    } catch (e) { toast(e.message, 'danger'); }
  }

  function loadSettingsCards() {
    loadSessionsCard();
    loadConnectedAppsCard();
    loadAppPasswordsCard();
    loadTotpCard();
    loadQuotasCard();
    loadBackupsCard();
    loadAutomationsCard();
    const davUrl = `${window.location.origin}/dav/`;
    const el = document.getElementById('webdavUrlVal');
    if (el) el.textContent = davUrl;
  }

  // ---- Sign in with Alpha Cloud (OAuth 2.0 / OIDC) ----
  let oauthClientsCache = [];
  let oauthMetaCache = null;

  async function loadOAuthClientsCard() {
    const box = document.getElementById('oauthClientsList');
    if (!box) return;
    if (!currentUser || currentUser.role !== 'admin') {
      box.innerHTML = '<div class="empty-state" style="padding:14px;"><span>Admin only</span></div>';
      return;
    }
    try {
      const d = await api('/api/admin/oauth/clients');
      oauthMetaCache = d;
      oauthClientsCache = d.clients || [];
      if (!oauthClientsCache.length) {
        box.innerHTML = '<div class="empty-state" style="padding:18px;"><strong>No connected apps yet</strong><span>Click <b>+ Register App</b> to add "Sign in with Alpha Cloud" to any of your apps.</span></div>';
        return;
      }
      box.innerHTML = oauthClientsCache.map((c) => `
        <div class="list-item" style="gap:12px;flex-wrap:wrap;">
          <div class="grow" style="min-width:220px;">
            <div class="row" style="gap:6px;align-items:center;flex-wrap:wrap;">
              <span class="item-title">${esc(c.name)}</span>
              <span class="badge ${c.enabled ? 'ok' : ''}">${c.enabled ? 'Active' : 'Disabled'}</span>
              <span class="badge">${esc(c.client_type === 'confidential' ? 'Backend' : 'SPA / Mobile')}</span>
              ${c.trusted ? '<span class="badge ok">Instant SSO</span>' : ''}
            </div>
            <div class="item-meta mono" style="font-size:11.5px;overflow-wrap:anywhere;">ID: ${esc(c.client_id)} · ${c.active_tokens || 0} active token(s)</div>
            <div class="item-meta" style="font-size:11.5px;overflow-wrap:anywhere;">Redirects: ${esc((c.redirect_uris || []).join(', '))}</div>
          </div>
          <div class="row" style="gap:6px;flex-wrap:wrap;">
            <button type="button" class="xs primary" data-v6="oauth-snippet" data-id="${esc(c.client_id)}">Snippet</button>
            <button type="button" class="xs" data-v6="oauth-toggle" data-id="${esc(c.client_id)}" data-en="${c.enabled ? '0' : '1'}">${c.enabled ? 'Disable' : 'Enable'}</button>
            ${c.client_type === 'confidential' ? `<button type="button" class="xs" data-v6="oauth-rotate" data-id="${esc(c.client_id)}" data-name="${esc(c.name)}">Rotate Secret</button>` : ''}
            <button type="button" class="xs danger" data-v6="oauth-del" data-id="${esc(c.client_id)}" data-name="${esc(c.name)}">Delete</button>
          </div>
        </div>
      `).join('');
    } catch (e) {
      box.innerHTML = `<div class="empty-state" style="padding:14px;"><span>${esc(e.message)}</span></div>`;
    }
  }

  function buildSdkSnippet(client) {
    const issuer = (oauthMetaCache && oauthMetaCache.issuer) || window.location.origin;
    const redir = (client.redirect_uris && client.redirect_uris[0]) || `${window.location.origin}/auth/callback`;
    return `<script src="${issuer}/static/alpha-auth.js"></script>
<div id="alpha-login-btn"></div>
<script>
  AlphaAuth.init({
    serverUrl: '${issuer}',
    clientId: '${client.client_id}',
    redirectUri: '${redir}',
    scope: '${client.scopes || 'openid profile role offline_access'}',
  });

  // Complete sign-in after redirect (safe to call on every page load)
  AlphaAuth.handleCallback().catch((e) => console.error(e));

  AlphaAuth.onAuthStateChanged((user) => {
    if (user) console.log('Signed in as', user.username, 'role:', user.role);
  });

  AlphaAuth.renderButton('#alpha-login-btn', {
    mode: 'popup', // or 'redirect'
    onSuccess: (session) => console.log('ID Token:', session.idToken),
    onOffline: () => showLocalPasswordLogin(), // fallback if Alpha Cloud is off
  });
</script>`;
  }

  function showOAuthSnippet(clientId) {
    const c = oauthClientsCache.find((x) => x.client_id === clientId);
    if (!c) return;
    const snippet = buildSdkSnippet(c);
    infoModal({
      title: `Integrate "${c.name}"`,
      html: `<div class="stack">
        <div class="muted" style="font-size:12.5px;">Drop this into your app's login page. If Alpha Cloud is offline or unreachable, <code>onOffline()</code> fires automatically so users can sign in with local credentials.</div>
        <pre class="log-terminal" style="max-height:260px;overflow:auto;font-size:11.5px;white-space:pre-wrap;">${esc(snippet)}</pre>
        <div class="row">
          <button type="button" class="sm primary" data-v6="copy-val" data-val="${esc(snippet)}" data-msg="SDK snippet copied">Copy Snippet</button>
          <button type="button" class="sm" data-v6="copy-val" data-val="${esc(c.client_id)}" data-msg="Client ID copied">Copy Client ID</button>
        </div>
      </div>`,
    });
  }

  function showOAuthDocs() {
    const issuer = (oauthMetaCache && oauthMetaCache.issuer) || window.location.origin;
    const urls = [
      ['Issuer', issuer],
      ['OIDC Discovery', `${issuer}/.well-known/openid-configuration`],
      ['JWKS (EdDSA public key)', `${issuer}/oauth/jwks`],
      ['Health / Online check', `${issuer}/oauth/health`],
      ['Drop-in JS SDK', `${issuer}/static/alpha-auth.js`],
    ];
    infoModal({
      title: 'Alpha Cloud Identity Endpoints',
      html: `<div class="stack">
        <div class="muted" style="font-size:12.5px;">Standard OAuth 2.0 + OpenID Connect (Authorization Code + PKCE S256, Ed25519/EdDSA JWTs). Works with any OIDC library in JS, Python, Rust, Go, or mobile apps.</div>
        <div class="list-clean">
          ${urls.map(([label, val]) => `
            <div class="list-item" style="gap:8px;">
              <div class="grow">
                <div class="item-title" style="font-size:12.5px;">${esc(label)}</div>
                <div class="item-meta mono" style="font-size:11px;overflow-wrap:anywhere;">${esc(val)}</div>
              </div>
              <button type="button" class="xs" data-v6="copy-val" data-val="${esc(val)}" data-msg="${esc(label)} copied">Copy</button>
            </div>
          `).join('')}
        </div>
      </div>`,
    });
  }

  async function registerOAuthClient() {
    const r = await openFormModal({
      title: 'Register Connected App',
      fields: [
        { name: 'name', label: 'App Name', placeholder: 'e.g. Alpha Finance', required: true },
        {
          name: 'client_type',
          label: 'App Type',
          type: 'select',
          value: 'public',
          options: [
            { value: 'public', label: 'SPA / Mobile / Web (PKCE, no secret)' },
            { value: 'confidential', label: 'Server Backend (Client Secret + PKCE)' },
          ],
        },
        { name: 'redirect_uris', label: 'Allowed Redirect URIs (comma or space separated)', placeholder: 'http://localhost:3000/auth/callback', required: true },
        { name: 'allowed_origins', label: 'Allowed CORS Origins (optional, auto-derived from redirects)', placeholder: 'http://localhost:3000' },
        { name: 'scopes', label: 'Allowed Scopes', value: 'openid profile role offline_access' },
        {
          name: 'trusted',
          label: 'Instant One-Click SSO',
          type: 'select',
          value: '1',
          options: [
            { value: '1', label: 'Yes — instant login when already signed in to Alpha Cloud' },
            { value: '0', label: 'No — always ask confirmation before signing in' },
          ],
        },
      ],
      submitText: 'Register App',
    });
    if (!r) return;
    try {
      const created = await api('/api/admin/oauth/clients', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: r.name.trim(),
          client_type: r.client_type,
          redirect_uris: r.redirect_uris.split(/[\s,]+/).filter(Boolean),
          allowed_origins: (r.allowed_origins || '').split(/[\s,]+/).filter(Boolean),
          scopes: (r.scopes || 'openid profile role offline_access').trim(),
          trusted: r.trusted === '1',
        }),
      });
      await loadOAuthClientsCard();
      if (created.client_secret) {
        infoModal({
          title: `App Registered: ${created.name}`,
          html: `<div class="stack">
            <div class="callout warn"><div style="font-size:12.5px;">Copy this <strong>client_secret</strong> now — it is shown only once and stored hashed.</div></div>
            <div class="muted" style="font-size:12px;">Client ID</div>
            <div class="row-nowrap"><input class="full mono" readonly value="${esc(created.client_id)}" /><button type="button" class="sm" data-v6="copy-val" data-val="${esc(created.client_id)}" data-msg="Client ID copied">Copy</button></div>
            <div class="muted" style="font-size:12px;">Client Secret</div>
            <div class="row-nowrap"><input class="full mono" readonly value="${esc(created.client_secret)}" /><button type="button" class="sm primary" data-v6="copy-val" data-val="${esc(created.client_secret)}" data-msg="Client secret copied">Copy</button></div>
          </div>`,
        });
      } else {
        toast(`Registered "${created.name}"`, 'ok');
        showOAuthSnippet(created.client_id);
      }
    } catch (e) { toast(e.message, 'danger'); }
  }

  async function loadConnectedAppsCard() {
    const box = document.getElementById('connectedAppsList');
    if (!box) return;
    try {
      const d = await api('/api/auth/connected-apps');
      const apps = d.apps || [];
      if (!apps.length) {
        box.innerHTML = '<div class="empty-state" style="padding:14px;"><span>You haven\'t signed in to any external apps yet.</span></div>';
        return;
      }
      box.innerHTML = apps.map((a) => `
        <div class="list-item" style="gap:10px;">
          <div class="grow">
            <div class="item-title">${esc(a.name)}</div>
            <div class="item-meta">Scopes: ${esc(a.scope)} · ${a.active_sessions || 0} active token(s)</div>
          </div>
          <button type="button" class="xs danger" data-v6="oauth-revoke-mine" data-id="${esc(a.client_id)}" data-name="${esc(a.name)}">Revoke</button>
        </div>
      `).join('');
    } catch (e) {
      box.innerHTML = `<div class="empty-state" style="padding:14px;"><span>${esc(e.message)}</span></div>`;
    }
  }

  // ---- Single global delegated click handler (zero inline JS string XSS!) ----
  document.addEventListener('click', (ev) => {
    const btn = ev.target.closest('[data-v6]');
    if (!btn) return;
    const act = btn.dataset.v6;
    const id = btn.dataset.id || '';
    const name = btn.dataset.name || '';
    if (act === 'fts-play') { closeGenericModal(); switchTab('media'); openVideoPlayer(id); }
    else if (act === 'fts-open') {
      closeGenericModal();
      switchTab('files');
      if (typeof openDrivePreviewById === 'function') openDrivePreviewById(id);
      else openDrivePreview(id);
    }
    else if (act === 'pl-play') playPlaylist(id);
    else if (act === 'pl-del') deletePlaylist(id, name);
    else if (act === 'sess-revoke') revokeSession(id);
    else if (act === 'apppw-del') deleteAppPassword(id);
    else if (act === 'quota-set') setUserQuota(Number(btn.dataset.uid), name, btn.dataset.cur);
    else if (act === 'bak-del') deleteBackup(id);
    else if (act === 'auto-tog') {
      api(`/api/automations/${encodeURIComponent(id)}/toggle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: btn.dataset.en === '1' }),
      }).then(() => loadAutomationsCard()).catch((e) => toast(e.message, 'danger'));
    }
    else if (act === 'auto-del') {
      api(`/api/automations/${encodeURIComponent(id)}`, { method: 'DELETE' })
        .then(() => { toast('Rule removed', 'ok'); loadAutomationsCard(); })
        .catch((e) => toast(e.message, 'danger'));
    }
    else if (act === 'copy-val') copyText(btn.dataset.val || '', btn.dataset.msg || 'Copied');
    else if (act === 'oauth-new') registerOAuthClient();
    else if (act === 'oauth-docs') showOAuthDocs();
    else if (act === 'oauth-snippet') showOAuthSnippet(id);
    else if (act === 'oauth-toggle') {
      api(`/api/admin/oauth/clients/${encodeURIComponent(id)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: btn.dataset.en === '1' }),
      }).then(() => { toast('Updated app status', 'ok'); loadOAuthClientsCard(); }).catch((e) => toast(e.message, 'danger'));
    }
    else if (act === 'oauth-rotate') {
      confirmModal({
        title: `Rotate secret for "${name}"?`,
        message: 'The existing client_secret will stop working immediately.',
        confirmText: 'Rotate Secret',
        danger: true,
      }).then((ok) => {
        if (!ok) return;
        api(`/api/admin/oauth/clients/${encodeURIComponent(id)}/rotate-secret`, { method: 'POST' })
          .then((d) => infoModal({
            title: `New Secret: ${name}`,
            html: `<div class="stack"><div class="callout warn"><div style="font-size:12.5px;">Copy now — shown only once.</div></div><div class="row-nowrap"><input class="full mono" readonly value="${esc(d.client_secret)}" /><button type="button" class="sm primary" data-v6="copy-val" data-val="${esc(d.client_secret)}" data-msg="New secret copied">Copy</button></div></div>`,
          }))
          .catch((e) => toast(e.message, 'danger'));
      });
    }
    else if (act === 'oauth-del') {
      confirmModal({
        title: `Delete "${name}"?`,
        message: 'All active tokens and consents for this app will be revoked.',
        confirmText: 'Delete App',
        danger: true,
      }).then((ok) => {
        if (!ok) return;
        api(`/api/admin/oauth/clients/${encodeURIComponent(id)}`, { method: 'DELETE' })
          .then(() => { toast('App deleted', 'ok'); loadOAuthClientsCard(); })
          .catch((e) => toast(e.message, 'danger'));
      });
    }
    else if (act === 'oauth-revoke-mine') {
      confirmModal({
        title: `Revoke "${name}"?`,
        message: 'This app will be signed out of your Alpha Cloud account.',
        confirmText: 'Revoke Access',
        danger: true,
      }).then((ok) => {
        if (!ok) return;
        api(`/api/auth/connected-apps/${encodeURIComponent(id)}`, { method: 'DELETE' })
          .then(() => { toast('Access revoked', 'ok'); loadConnectedAppsCard(); })
          .catch((e) => toast(e.message, 'danger'));
      });
    }
  });

  window.V6UI = {
    selectedIds,
    toggleSelect,
    clearSelection,
    selectAllVisible,
    renderBatchBar,
    runBatch,
    downloadSelectedZip,
    downloadFolderZip,
    runUnifiedFtsPrompt,
    organizePhotosByDate,
    findSimilarPhotos,
    editCurrentMediaMeta,
    uploadPosterForCurrent,
    uploadSubtitleForCurrent,
    loadPlaylists,
    createPlaylistPrompt,
    deletePlaylist,
    playPlaylist,
    toggleShuffle,
    toggleRepeat,
    loadSessionsCard,
    revokeSession,
    loadAppPasswordsCard,
    createAppPassword,
    deleteAppPassword,
    loadTotpCard,
    setupTotp,
    confirmEnableTotp,
    disableTotp,
    loadQuotasCard,
    setUserQuota,
    loadBackupsCard,
    createBackupNow,
    deleteBackup,
    loadAutomationsCard,
    createAutomationRule,
    loadOAuthClientsCard,
    loadConnectedAppsCard,
    loadSettingsCards,
  };
})();
