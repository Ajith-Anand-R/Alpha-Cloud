// ============================================================================
// Alpha Cloud v6 — Batch Ops, Streaming ZIP, FTS5 Global Search,
// Playlists, Media Meta/Poster/Subs, Photos YYYY/MM, Sessions, TOTP 2FA,
// Quotas, Online Backups, WebDAV & HTTPS Setup Guides
// ============================================================================

(function () {
  'use strict';

  const selectedIds = new Set();
  let playlistsCache = [];
  let playlistShuffle = false;
  let playlistRepeat = false;

  function toggleSelect(fileId, checked) {
    if (checked) selectedIds.add(fileId);
    else selectedIds.delete(fileId);
    renderBatchBar();
  }

  function clearSelection() {
    selectedIds.clear();
    document.querySelectorAll('.drive-sel-chk').forEach((c) => { c.checked = false; });
    renderBatchBar();
  }

  function selectAllVisible() {
    const items = window.currentDriveItems || [];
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
        fields: [{ name: 'vis', label: 'Visibility', type: 'select', value: 'shared', options: [{ value: 'shared', label: 'Shared (all users)' }, { value: 'private', label: 'Private (owner only)' }] }],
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

  async function downloadSelectedZip() {
    const ids = Array.from(selectedIds);
    if (!ids.length) return;
    toast('Building ZIP bundle…', 'sync', 2500);
    try {
      const res = await fetch('/api/files/download-zip', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '', 'X-Device-Id': deviceId || '' },
        body: JSON.stringify({ file_ids: ids }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `alpha-cloud-${ids.length}-items.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      toast('ZIP download started', 'ok');
    } catch (e) { toast(e.message, 'danger'); }
  }

  async function downloadFolderZip() {
    toast('Zipping current folder…', 'sync', 2500);
    try {
      const res = await fetch('/api/files/download-zip', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '', 'X-Device-Id': deviceId || '' },
        body: JSON.stringify({ dir_path: currentPath || '/' }),
      });
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || `HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `alpha-cloud-folder.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (e) { toast(e.message, 'danger'); }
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
            ? `<button type="button" class="xs primary" onclick="closeGenericModal(); switchTab('media'); openVideoPlayer('${esc(h.id)}')">Play</button>`
            : `<button type="button" class="xs" onclick="closeGenericModal(); switchTab('files'); openDrivePreview('${esc(h.id)}')">Open</button>`}
        </div>`).join('')}</div>` : '<div class="muted" style="padding:16px 0;">No matches found.</div>';
      infoModal({ title: `Search: ${res.q.trim()}`, html });
    } catch (e) { toast(e.message, 'danger'); }
  }

  // ---- Photos YYYY/MM Organizer ----
  async function organizePhotosByDate() {
    const ok = await confirmModal({
      title: 'Organize Photos into YYYY/MM?',
      message: 'Moves files inside /Photos and /Camera into /Photos/YYYY/MM/ folders based on EXIF capture date.',
      confirmText: 'Organize',
    });
    if (!ok) return;
    try {
      const r = await api('/api/photos/organize-by-date', { method: 'POST' });
      toast(`Organized ${r.moved || 0} file(s), ${r.skipped || 0} unchanged`, 'ok');
      loadPhotos();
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

  // ---- Audio Playlists ----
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
            ${pl.count ? `<button type="button" class="xs primary" onclick="V6UI.playPlaylist('${esc(pl.id)}')">Play</button>` : ''}
            <button type="button" class="xs danger" onclick="V6UI.deletePlaylist('${esc(pl.id)}','${esc(pl.name)}')">Delete</button>
          </div>
        </div>`).join('') : '<div class="muted" style="font-size:12.5px;padding:10px 0;">No playlists yet — create one to organize your music.</div>';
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
    const list = pl.tracks.slice();
    if (playlistShuffle) list.sort(() => Math.random() - 0.5);
    if (typeof playMusicTrack === 'function') {
      window.audioQueue = list;
      playMusicTrack(list[0].id, list[0].title, list[0].artist || '');
    }
  }

  function toggleShuffle() { playlistShuffle = !playlistShuffle; toast(`Shuffle ${playlistShuffle ? 'ON' : 'OFF'}`, 'sync', 1600); }
  function toggleRepeat() { playlistRepeat = !playlistRepeat; toast(`Repeat ${playlistRepeat ? 'ON' : 'OFF'}`, 'sync', 1600); }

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
          ${s.is_current ? '' : `<button type="button" class="xs danger" onclick="V6UI.revokeSession('${esc(s.id)}')">Revoke</button>`}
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
      const d = await api('/api/auth/totp/setup', { method: 'POST' });
      infoModal({
        title: 'Set Up Authenticator 2FA',
        html: `<div class="stack">
          <div class="muted" style="font-size:12.5px;">Add this secret key manually in Google Authenticator, Authy, or Bitwarden:</div>
          <div class="row-nowrap"><input class="full mono" readonly value="${esc(d.secret)}" /><button type="button" class="sm primary" onclick="copyText('${esc(d.secret)}','2FA secret copied')">Copy</button></div>
          <div class="muted" style="font-size:11.5px;">URI: <span class="mono" style="overflow-wrap:anywhere;">${esc(d.otpauth_uri)}</span></div>
          <form class="row" onsubmit="event.preventDefault(); V6UI.confirmEnableTotp(this.code.value);">
            <input name="code" class="grow mono" maxlength="6" placeholder="6-digit code" required />
            <button type="submit" class="primary sm">Enable 2FA</button>
          </form>
        </div>`,
      });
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
          <button type="button" class="xs" onclick="V6UI.setUserQuota(${u.id},'${esc(u.username)}',${u.quota_bytes > 0 ? (u.quota_bytes / 1073741824).toFixed(1) : 0})">Set Quota</button>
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

  // ---- Automated Online Backups ----
  async function loadBackupsCard() {
    const box = document.getElementById('backupsList');
    if (!box || !currentUser || currentUser.role !== 'admin') return;
    try {
      const d = await api('/api/admin/backups');
      const list = d.backups || [];
      box.innerHTML = list.length ? list.map((b) => `
        <div class="list-item">
          <div class="grow">
            <div class="item-title mono">${esc(b.name)}</div>
            <div class="item-meta">${fmtBytes(b.size_bytes)} · ${new Date(b.created_at * 1000).toLocaleString()}</div>
          </div>
          <div class="row-nowrap" style="gap:6px;">
            <a class="btn xs" href="/api/admin/backups/${encodeURIComponent(b.name)}/download">Download</a>
            <button type="button" class="xs danger" onclick="V6UI.deleteBackup('${esc(b.name)}')">Delete</button>
          </div>
        </div>`).join('') : '<div class="muted" style="padding:12px 16px;font-size:12.5px;">No backups yet. Daily snapshots run automatically.</div>';
    } catch (_) {}
  }

  async function createBackupNow() {
    toast('Creating online SQLite snapshot…', 'sync', 2500);
    try {
      const snap = await api('/api/admin/backups', { method: 'POST' });
      toast(`Backup created (${fmtBytes(snap.size_bytes)})${snap.mirrored_to ? ` · Mirrored to ${snap.mirrored_to}` : ''}`, 'ok');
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

  function loadSettingsCards() {
    loadSessionsCard();
    loadTotpCard();
    loadQuotasCard();
    loadBackupsCard();
    const davUrl = `${window.location.origin}/dav/`;
    const el = document.getElementById('webdavUrlVal');
    if (el) el.textContent = davUrl;
  }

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
    loadTotpCard,
    setupTotp,
    confirmEnableTotp,
    disableTotp,
    loadQuotasCard,
    setUserQuota,
    loadBackupsCard,
    createBackupNow,
    deleteBackup,
    loadSettingsCards,
  };
})();
