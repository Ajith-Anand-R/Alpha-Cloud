'use strict';

// ============================================================================
// Alpha Cloud — Quiet Precision PWA Client (v3)
// Real-time SSE sync • Zero external deps • Full API compatibility
// ============================================================================

const STORAGE_KEYS = {
  deviceId: 'alpha_cloud_device_id',
  deviceName: 'alpha_cloud_device_name',
  theme: 'alpha_cloud_theme',
  prefs: 'alpha_cloud_prefs',
  syncSeq: 'alpha_cloud_sync_seq',
  overviewCache: 'alpha_cloud_overview_cache',
  sessionHint: 'alpha_cloud_session_hint',
};

const DEFAULT_PREFS = {
  theme: 'amoled',
  drive_view: 'grid',
  photo_density: 'comfortable',
  sidebar_collapsed: false,
  auto_sync_toasts: true,
  compact_numbers: false,
};

let csrfToken = '';
let currentUser = null;
let needsSetup = false;
let currentTab = 'overview';
let currentPath = '/';
let currentDriveMode = 'browse'; // 'browse' | 'recent' | 'favorites' | 'trash' | 'search'
let driveSortMode = 'name_asc';
let currentDriveItems = [];
let currentPhotoItems = [];
let currentAlbums = [];
let currentSelectedAlbum = '';
let cameraBackupSources = [];
let currentCamId = '';
let lastCamStatus = null;
let lastCamEventsCache = [];
let camEventFilter = 'all';
let musicQueue = [];
let cctvTimer = null;
let cctvPc = null;
let cctvRtcSessionId = null;
let cctvUseWebRtc = true;
let cctvTalkWs = null;
let cctvTalkCtx = null;
let cctvTalkStream = null;
let cctvTalkProc = null;
let lastOverviewData = null;
let devicesList = [];
let recentEvents = [];
let auditLogsCache = [];
let activeLogAppId = null;
let activeLogAppName = '';
let prefs = { ...DEFAULT_PREFS };
let syncSeq = Number(localStorage.getItem(STORAGE_KEYS.syncSeq) || '0') || 0;
let syncState = 'connecting'; // 'live' | 'syncing' | 'offline'
let sseSource = null;
let sseRetryMs = 1500;
let sseRetryTimer = null;
let overviewTimer = null;
let refreshDebounce = {};
let cmdSelectedIdx = 0;
let cmdFiltered = [];
let lightboxIndex = -1;
let lightboxSource = [];
let uploadQueue = [];
let uploadRunning = false;
let lastFocusedEl = null;

const deviceId = getOrCreateDeviceId();
const localTabChannel = ('BroadcastChannel' in window) ? new BroadcastChannel('alpha-cloud-sync') : null;

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/static/sw.js', { scope: '/' }).catch(() => {});
}

// ============================================================================
// UTILITIES & ICONS
// ============================================================================

function getOrCreateDeviceId() {
  let id = localStorage.getItem(STORAGE_KEYS.deviceId);
  if (!id) {
    const rand = (window.crypto && crypto.randomUUID)
      ? crypto.randomUUID().slice(0, 12)
      : Math.random().toString(36).slice(2, 14);
    const kind = /mobi|android|iphone|ipad/i.test(navigator.userAgent) ? 'mob' : 'desk';
    id = `ac-${kind}-${rand}`;
    localStorage.setItem(STORAGE_KEYS.deviceId, id);
  }
  return id;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

// Safe JS string-literal escaping inside HTML onclick/onkeydown attributes
// (prevents HTML entity decoding from turning &#39; back into an unescaped quote).
function escJs(s) {
  return String(s ?? '').replace(/[\\'\"<>&\n\r\u2028\u2029]/g, (c) => ({
    '\\': '\\\\',
    "'": '\\u0027',
    '"': '\\u0022',
    '<': '\\u003c',
    '>': '\\u003e',
    '&': '\\u0026',
    '\n': '\\n',
    '\r': '\\r',
    '\u2028': '\\u2028',
    '\u2029': '\\u2029',
  }[c]));
}

function fmtBytes(b) {
  if (b == null || Number.isNaN(Number(b))) return '--';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let n = Number(b), i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i === 0 ? 0 : (n >= 100 ? 0 : 1))} ${units[i]}`;
}

function fmtUptime(s) {
  if (s == null) return '--';
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function fmtRelTime(ts) {
  if (!ts) return 'never';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - Number(ts));
  if (diff < 10) return 'just now';
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function fmtDayHeading(dayStr) {
  const today = new Date();
  const fmt = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  if (dayStr === fmt(today)) return 'Today';
  const y = new Date(today.getTime() - 86400000);
  if (dayStr === fmt(y)) return 'Yesterday';
  const parsed = new Date(`${dayStr}T12:00:00`);
  if (!Number.isNaN(parsed.getTime())) {
    return parsed.toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' });
  }
  return dayStr;
}

function friendlyInterfaceName(raw) {
  const lower = String(raw || '').toLowerCase();
  if (lower.includes('tun') || lower.includes('tailscale') || /\b100\.\d+\./.test(lower)) return 'Tailscale VPN';
  if (lower.includes('wlan') || lower.includes('wifi') || lower.includes('wl')) return 'Local Wi-Fi';
  if (lower.includes('eth') || lower.includes('en')) return 'Ethernet LAN';
  if (lower.includes('usb') || lower.includes('rndis')) return 'USB Network';
  if (lower.includes('lo')) return 'Localhost';
  return 'Network Interface';
}

function iconSvg(kind, cls = 'ic') {
  const paths = {
    folder: '<path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/>',
    image: '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.09-3.09a2 2 0 0 0-2.82 0L6 21"/>',
    video: '<path d="m22 8-6 4 6 4V8Z"/><rect x="2" y="6" width="14" height="12" rx="2"/>',
    audio: '<path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/>',
    pdf: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><path d="M9 15h6"/>',
    code: '<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>',
    archive: '<rect x="2" y="4" width="20" height="5" rx="1"/><path d="M4 9v9a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9"/><path d="M10 13h4"/>',
    file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>',
    desktop: '<rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/>',
    mobile: '<rect x="5" y="2" width="14" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/>',
    tablet: '<rect x="4" y="2" width="16" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/>',
    download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
    star: '<polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>',
    share: '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/>',
    edit: '<path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/>',
    shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    check: '<polyline points="20 6 9 17 4 12"/>',
    trash: '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/>',
    restore: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>',
    sync: '<path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/>',
    server: '<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>',
    wifi: '<path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/>',
    copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2m-7.07-14.07 1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2m-15.66 6.36 1.41-1.41m11.32-11.32 1.41-1.41"/>',
    moon: '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
    lock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    app: '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m6 8 4 4-4 4"/><line x1="12" y1="16" x2="18" y2="16"/>',
    play: '<polygon points="5 3 19 12 5 21 5 3"/>',
    more: '<circle cx="12" cy="5" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="12" cy="19" r="1.5"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.604.852.997 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/>',
    alert: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
    eye: '<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>',
    eyeOff: '<path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" y1="2" x2="22" y2="22"/>',
  };
  return `<svg class="${cls}" viewBox="0 0 24 24" aria-hidden="true">${paths[kind] || paths.file}</svg>`;
}

function fileCategory(mime, name) {
  const m = (mime || '').toLowerCase();
  const ext = (name || '').split('.').pop().toLowerCase();
  if (m.startsWith('image/')) return 'image';
  if (m.startsWith('video/')) return 'video';
  if (m.startsWith('audio/')) return 'audio';
  if (m === 'application/pdf' || ext === 'pdf') return 'pdf';
  if (['zip', 'tar', 'gz', '7z', 'rar', 'xz'].includes(ext)) return 'archive';
  if (m.startsWith('text/') || ['js', 'ts', 'py', 'json', 'yaml', 'yml', 'html', 'css', 'md', 'sh', 'sql', 'xml', 'toml', 'ini', 'log', 'rs'].includes(ext)) return 'code';
  return 'file';
}

function fileIconColor(cat, isDir) {
  if (isDir) return { bg: 'var(--brand-soft)', fg: 'var(--brand-bright)' };
  const map = {
    image: { bg: 'var(--ok-soft)', fg: 'var(--ok-text)' },
    video: { bg: 'var(--purple-soft)', fg: 'var(--purple)' },
    audio: { bg: 'var(--danger-soft)', fg: 'var(--danger-text)' },
    pdf: { bg: 'var(--danger-soft)', fg: 'var(--danger-text)' },
    code: { bg: 'var(--info-soft)', fg: 'var(--info)' },
    archive: { bg: 'var(--warn-soft)', fg: 'var(--warn-text)' },
    file: { bg: 'var(--surface-hover)', fg: 'var(--text-sec)' },
  };
  return map[cat] || map.file;
}

function folderTheme(name) {
  const n = String(name || '').toLowerCase();
  if (/^(photos?|pictures?|dcim|camera|images?|wallpapers?|screenshots?)$/.test(n)) {
    return { back: '#0F766E', front: '#14B8A6', emblem: 'image' };
  }
  if (/^(movies?|videos?|series|cinema|shows?|films?|clips?|anime)$/.test(n)) {
    return { back: '#6D28D9', front: '#8B5CF6', emblem: 'video' };
  }
  if (/^(music|audio|songs?|podcasts?|tracks?|sound|flac)$/.test(n)) {
    return { back: '#BE123C', front: '#F43F5E', emblem: 'audio' };
  }
  if (/^(backups?|whatsapp|vault|archives?|snapshots?|sync)$/.test(n)) {
    return { back: '#B45309', front: '#F59E0B', emblem: 'shield' };
  }
  if (/^(code|projects?|dev|src|repos?|git|scripts?|apps?)$/.test(n)) {
    return { back: '#4338CA', front: '#6366F1', emblem: 'code' };
  }
  if (/^(downloads?|transfers?|incoming|temp)$/.test(n)) {
    return { back: '#15803D', front: '#22C55E', emblem: 'download' };
  }
  if (/^(cctv|live ?cam|recordings?|cameras?|surveillance)$/.test(n)) {
    return { back: '#B91C1C', front: '#EF4444', emblem: 'cam' };
  }
  if (/^(documents?|docs?|pdfs?|notes?|books?|work|office)$/.test(n)) {
    return { back: '#0369A1', front: '#38BDF8', emblem: 'doc' };
  }
  return { back: '#1D4ED8', front: '#3B82F6', emblem: 'default' };
}

function folderLogoSvg(name, size = 56) {
  const t = folderTheme(name);
  const w = Math.round(size);
  const h = Math.round(size * 0.86);
  let emblemSvg = '';
  switch (t.emblem) {
    case 'image':
      emblemSvg = '<rect x="27" y="29" width="18" height="14" rx="2.5" fill="rgba(255,255,255,0.22)" stroke="#fff" stroke-width="1.6"/><circle cx="32.5" cy="34" r="1.8" fill="#fff"/><path d="M29.5 41l4-4 3 3 2.5-2.5 3.5 3.5" stroke="#fff" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>';
      break;
    case 'video':
      emblemSvg = '<circle cx="36" cy="36" r="9" fill="rgba(255,255,255,0.22)"/><path d="M33.5 31.8L41 36l-7.5 4.2v-8.4z" fill="#fff"/>';
      break;
    case 'audio':
      emblemSvg = '<path d="M33 41V31l9-2v10" stroke="#fff" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/><circle cx="30.5" cy="41" r="2.6" fill="#fff"/><circle cx="39.5" cy="39" r="2.6" fill="#fff"/>';
      break;
    case 'shield':
      emblemSvg = '<path d="M36 27l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V30l7.5-3z" fill="rgba(255,255,255,0.22)" stroke="#fff" stroke-width="1.6" stroke-linejoin="round"/><path d="M33 36l2.2 2.2L39.5 34" stroke="#fff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>';
      break;
    case 'code':
      emblemSvg = '<path d="M32 31.5L27.5 36l4.5 4.5M40 31.5l4.5 4.5-4.5 4.5M37.5 30l-3 12" stroke="#fff" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>';
      break;
    case 'download':
      emblemSvg = '<path d="M36 29v11M36 40l-4.5-4.5M36 40l4.5-4.5M29 43h14" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>';
      break;
    case 'cam':
      emblemSvg = '<rect x="27" y="31" width="13" height="10" rx="2.5" fill="rgba(255,255,255,0.22)" stroke="#fff" stroke-width="1.6"/><path d="M40 34.5l5-2.5v8l-5-2.5v-3z" fill="#fff"/><circle cx="31" cy="34.5" r="1.3" fill="#fff"/>';
      break;
    case 'doc':
      emblemSvg = '<path d="M29 31h14M29 36h14M29 41h9" stroke="#fff" stroke-width="2" stroke-linecap="round"/>';
      break;
    default:
      emblemSvg = '<path d="M18 30h14" stroke="rgba(255,255,255,0.38)" stroke-width="2" stroke-linecap="round"/>';
      break;
  }
  return `<svg class="folder-logo-svg" width="${w}" height="${h}" viewBox="0 0 72 62" fill="none" aria-hidden="true">
    <path d="M4 15C4 9.477 8.477 5 14 5H25.2C27.5 5 29.7 5.95 31.3 7.6L34.7 11.1C35.8 12.25 37.3 12.9 38.9 12.9H58C63.523 12.9 68 17.377 68 22.9V48C68 53.523 63.523 58 58 58H14C8.477 58 4 53.523 4 48V15Z" fill="${t.back}"/>
    <rect x="10" y="13.5" width="52" height="12" rx="4" fill="rgba(255,255,255,0.22)"/>
    <path d="M4 23C4 19.41 6.91 16.5 10.5 16.5H61.5C65.09 16.5 68 19.41 68 23V48C68 53.523 63.523 58 58 58H14C8.477 58 4 53.523 4 48V23Z" fill="${t.front}"/>
    <path d="M4 23C4 19.41 6.91 16.5 10.5 16.5H61.5C65.09 16.5 68 19.41 68 23V25.6C68 22.01 65.09 19.1 61.5 19.1H10.5C6.91 19.1 4 22.01 4 25.6V23Z" fill="rgba(255,255,255,0.34)"/>
    <path d="M4 47.5V48C4 53.523 8.477 58 14 58H58C63.523 58 68 53.523 68 48V47.5C68 52.2 63.523 55.6 58 55.6H14C8.477 55.6 4 52.2 4 47.5Z" fill="rgba(0,0,0,0.16)"/>
    ${emblemSvg}
  </svg>`;
}

function fileLogoSvg(cat, name, size = 50) {
  const extRaw = String(name || '').includes('.') ? String(name).split('.').pop().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 4) : '';
  const palette = {
    image: { body: '#0D9488', fold: '#5EEAD4', tag: '#115E59', label: extRaw || 'IMG' },
    video: { body: '#7C3AED', fold: '#C4B5FD', tag: '#4C1D95', label: extRaw || 'VID' },
    audio: { body: '#E11D48', fold: '#FDA4AF', tag: '#881337', label: extRaw || 'AUD' },
    pdf: { body: '#DC2626', fold: '#FCA5A5', tag: '#7F1D1D', label: 'PDF' },
    code: { body: '#2563EB', fold: '#93C5FD', tag: '#1E3A8A', label: extRaw || 'CODE' },
    archive: { body: '#D97706', fold: '#FCD34D', tag: '#78350F', label: extRaw || 'ZIP' },
    file: { body: '#475569', fold: '#CBD5E1', tag: '#1E293B', label: extRaw || 'FILE' },
  };
  const p = palette[cat] || palette.file;
  const w = Math.round(size);
  const h = Math.round(size * 1.12);
  const fontSize = p.label.length >= 4 ? '9.5' : '11';
  return `<svg class="file-logo-svg" width="${w}" height="${h}" viewBox="0 0 48 54" fill="none" aria-hidden="true">
    <path d="M4 7C4 3.686 6.686 1 10 1H31L44 14V47C44 50.314 41.314 53 38 53H10C6.686 53 4 50.314 4 47V7Z" fill="${p.body}"/>
    <path d="M31 1L44 14H35C32.791 14 31 12.209 31 10V1Z" fill="${p.fold}"/>
    <path d="M12 20H30M12 25.5H36M12 31H26" stroke="rgba(255,255,255,0.45)" stroke-width="2.2" stroke-linecap="round"/>
    <rect x="8" y="36" width="32" height="12" rx="4" fill="${p.tag}"/>
    <text x="24" y="45.3" text-anchor="middle" fill="#FFFFFF" font-size="${fontSize}" font-weight="800" font-family="ui-sans-serif, system-ui, sans-serif" letter-spacing="0.04em">${esc(p.label)}</text>
  </svg>`;
}

function setBar(wrapId, fillId, pct, thresholds = { warn: 75, danger: 90 }) {
  const wrap = document.getElementById(wrapId);
  const fill = document.getElementById(fillId);
  if (!fill) return;
  const clamped = pct == null ? 0 : Math.max(0, Math.min(100, Number(pct)));
  fill.style.width = `${clamped}%`;
  if (wrap) {
    wrap.classList.remove('ok', 'warn', 'danger');
    if (wrapId === 'ovBatBarWrap') {
      wrap.classList.add(clamped < 20 ? 'danger' : clamped < 40 ? 'warn' : 'ok');
    } else {
      wrap.classList.add(clamped >= thresholds.danger ? 'danger' : clamped >= thresholds.warn ? 'warn' : 'ok');
    }
  }
}

function skeletonRowsHtml(count = 3, pad = false) {
  return Array.from({ length: count }, () => `
    <div class="skeleton-row" style="${pad ? 'padding:12px 20px;' : ''}">
      <div class="skeleton skeleton-circle"></div>
      <div class="grow stack-sm">
        <div class="skeleton" style="width:${42 + Math.floor(Math.random() * 28)}%;height:13px;"></div>
        <div class="skeleton" style="width:${25 + Math.floor(Math.random() * 20)}%;height:10px;"></div>
      </div>
    </div>`).join('');
}

function copyText(text, msg = 'Copied to clipboard') {
  if (!text) return;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => toast(msg, 'ok')).catch(() => fallbackCopy(text, msg));
  } else {
    fallbackCopy(text, msg);
  }
}

function fallbackCopy(text, msg) {
  const ta = document.createElement('textarea');
  ta.value = text;
  document.body.appendChild(ta);
  ta.select();
  document.execCommand('copy');
  ta.remove();
  toast(msg, 'ok');
}

function toggleSearchClear(inputId, btnId) {
  const inp = document.getElementById(inputId);
  const btn = document.getElementById(btnId);
  if (inp && btn) btn.classList.toggle('hidden', !inp.value);
}

let fileSearchTimer = null;
let fileSearchSeq = 0;
let fileSearchAbort = null;
let fileSearchQueryActive = '';

function setFilesSearchUi(active) {
  const tab = document.getElementById('tab-files');
  const doneBtn = document.getElementById('filesSearchDoneBtn');
  const inp = document.getElementById('fileSearchIn');
  const hasVal = !!(inp && inp.value.trim());
  const on = !!(active || hasVal);
  if (tab) tab.classList.toggle('files-searching', on);
  if (doneBtn) doneBtn.classList.toggle('hidden', !on);
}

function exitFilesSearchFocus() {
  const inp = document.getElementById('fileSearchIn');
  if (inp) inp.blur();
  if (!inp || !inp.value.trim()) setFilesSearchUi(false);
}

function onFileSearchBlur() {
  setTimeout(() => {
    const inp = document.getElementById('fileSearchIn');
    if (document.activeElement === inp) return;
    if (!inp || !inp.value.trim()) setFilesSearchUi(false);
  }, 160);
}

function onFileSearchInput(val) {
  toggleSearchClear('fileSearchIn', 'fileSearchClear');
  setFilesSearchUi(true);
  clearTimeout(fileSearchTimer);
  const q = String(val || '').trim();
  if (!q) {
    if (fileSearchAbort) { try { fileSearchAbort.abort(); } catch (_) {} fileSearchAbort = null; }
    fileSearchQueryActive = '';
    const sb = document.getElementById('filesSearchStatus');
    if (sb) sb.classList.add('hidden');
    if (currentDriveMode === 'search') browsePath(currentPath, { fromHistory: true });
    return;
  }
  const sb = document.getElementById('filesSearchStatus');
  const sbt = document.getElementById('filesSearchStatusText');
  if (sb && sbt) {
    sb.classList.remove('hidden');
    sbt.textContent = `Searching “${q}”…`;
  }
  fileSearchTimer = setTimeout(() => {
    searchFiles({ fromHistory: true, instant: true });
  }, 90);
}

function highlightMatch(text, query) {
  const s = String(text ?? '');
  const q = String(query || '').trim();
  if (!q) return esc(s);
  const idx = s.toLowerCase().indexOf(q.toLowerCase());
  if (idx < 0) return esc(s);
  return `${esc(s.slice(0, idx))}<mark class="search-hl">${esc(s.slice(idx, idx + q.length))}</mark>${esc(s.slice(idx + q.length))}`;
}

function clearFileSearch() {
  clearTimeout(fileSearchTimer);
  if (fileSearchAbort) { try { fileSearchAbort.abort(); } catch (_) {} fileSearchAbort = null; }
  fileSearchQueryActive = '';
  const inp = document.getElementById('fileSearchIn');
  if (inp) { inp.value = ''; inp.blur(); }
  toggleSearchClear('fileSearchIn', 'fileSearchClear');
  const sb = document.getElementById('filesSearchStatus');
  if (sb) sb.classList.add('hidden');
  setFilesSearchUi(false);
  browsePath(currentPath, { fromHistory: true });
}

function clearPhotoSearch() {
  const inp = document.getElementById('photoSearchIn');
  if (inp) inp.value = '';
  toggleSearchClear('photoSearchIn', 'photoSearchClear');
  loadPhotos();
}

function debounceRefresh(key, fn, delay = 220) {
  clearTimeout(refreshDebounce[key]);
  refreshDebounce[key] = setTimeout(fn, delay);
}

function updateOfflineBanner() {
  const banner = document.getElementById('offlineBanner');
  if (banner) banner.classList.toggle('hidden', navigator.onLine);
}

// ============================================================================
// TOASTS & ACCESSIBLE MODALS / SHEETS
// ============================================================================

function toast(message, kind = 'ok', duration = 3000, action = null) {
  const stack = document.getElementById('toastStack');
  if (!stack) return;
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  const ic = kind === 'danger' ? 'alert' : kind === 'sync' ? 'sync' : kind === 'warn' ? 'shield' : 'check';
  const msgSpan = document.createElement('span');
  msgSpan.textContent = String(message ?? '');
  el.innerHTML = iconSvg(ic, 'ic ic-sm');
  el.appendChild(msgSpan);
  if (action && action.label && typeof action.onClick === 'function') {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'toast-action';
    btn.textContent = action.label;
    btn.onclick = () => {
      el.remove();
      action.onClick();
    };
    el.appendChild(btn);
  }
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transform = 'translateY(8px)';
    el.style.transition = 'opacity 0.18s ease, transform 0.18s ease';
    setTimeout(() => el.remove(), 200);
  }, duration);
}

let genericModalResolve = null;

function rememberFocus() {
  lastFocusedEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
}

function restoreFocus() {
  if (lastFocusedEl && document.contains(lastFocusedEl)) {
    try { lastFocusedEl.focus(); } catch (_) {}
  }
  lastFocusedEl = null;
}

// ============================================================================
// MOBILE BACK BUTTON & BROWSER HISTORY MANAGER
// ============================================================================

const overlayStack = [];
let isHandlingPopState = false;
let ignoreNextPopCount = 0;
let pendingCloseBack = false;
let historyReady = false;

function currentNavState(overlay = null) {
  const st = {
    ac: 1,
    tab: currentTab || 'overview',
    driveMode: currentDriveMode || 'browse',
    drivePath: currentPath || '/',
  };
  if (overlay) st.overlay = overlay;
  return st;
}

function navHashFor(st) {
  if (st.tab === 'files' && st.driveMode === 'browse' && st.drivePath && st.drivePath !== '/') {
    return `#files:${encodeURIComponent(st.drivePath)}`;
  }
  return `#${st.tab}`;
}

function pushNavHistory(replace = false) {
  if (!historyReady || isHandlingPopState || !window.history || !window.history.pushState) return;
  const st = currentNavState();
  const hash = navHashFor(st);
  if (pendingCloseBack) {
    pendingCloseBack = false;
    window.history.replaceState(st, '', hash);
    return;
  }
  const cur = window.history.state;
  if (!replace && cur && cur.ac && !cur.overlay && cur.tab === st.tab && cur.driveMode === st.driveMode && cur.drivePath === st.drivePath) {
    return;
  }
  if (replace) window.history.replaceState(st, '', hash);
  else window.history.pushState(st, '', hash);
}

function notifyOverlayOpen(id) {
  if (!historyReady || !window.history || !window.history.pushState) {
    if (!overlayStack.includes(id)) overlayStack.push(id);
    return;
  }
  if (overlayStack.includes(id)) return;
  overlayStack.push(id);
  const st = currentNavState(id);
  if (pendingCloseBack) {
    pendingCloseBack = false;
    window.history.replaceState(st, '', window.location.hash || navHashFor(st));
  } else {
    window.history.pushState(st, '', window.location.hash || navHashFor(st));
  }
}

function notifyOverlayClose(id) {
  const idx = overlayStack.lastIndexOf(id);
  if (idx >= 0) overlayStack.splice(idx, 1);
  if (isHandlingPopState || !historyReady || !window.history || !window.history.back) return;
  if (window.history.state && window.history.state.overlay === id) {
    pendingCloseBack = true;
    queueMicrotask(() => {
      if (!pendingCloseBack) return;
      pendingCloseBack = false;
      if (window.history.state && window.history.state.overlay === id) {
        ignoreNextPopCount++;
        window.history.back();
      }
    });
  }
}

function closeOverlayById(id) {
  if (id === 'cmdPalette') closeCmdPalette();
  else if (id === 'syncDrawer') closeSyncDrawer();
  else if (id === 'previewModal') closePreview();
  else if (id === 'registerAppModal') closeModal('registerAppModal');
  else if (id === 'genericModal') closeGenericModal(null);
  else if (id === 'videoPlayerModal') closeVideoPlayer();
  else if (id === 'sidebar') closeSidebar();
}

function getFallbackOpenOverlay() {
  if (!document.getElementById('cmdBackdrop').classList.contains('hidden')) return 'cmdPalette';
  if (!document.getElementById('syncDrawerBackdrop').classList.contains('hidden')) return 'syncDrawer';
  if (!document.getElementById('previewModal').classList.contains('hidden')) return 'previewModal';
  if (!document.getElementById('registerAppModal').classList.contains('hidden')) return 'registerAppModal';
  if (!document.getElementById('genericModal').classList.contains('hidden')) return 'genericModal';
  if (!document.getElementById('videoPlayerModal').classList.contains('hidden')) return 'videoPlayerModal';
  if (document.getElementById('sidebar').classList.contains('open')) return 'sidebar';
  return null;
}

window.addEventListener('popstate', (e) => {
  if (ignoreNextPopCount > 0) {
    ignoreNextPopCount--;
    return;
  }
  if (!currentUser) return;
  pendingCloseBack = false;
  isHandlingPopState = true;
  try {
    const topId = overlayStack.length ? overlayStack[overlayStack.length - 1] : getFallbackOpenOverlay();
    if (topId) {
      closeOverlayById(topId);
      return;
    }
    const st = e.state;
    if (st && st.ac && TAB_TITLES[st.tab]) {
      const needTab = st.tab !== currentTab;
      if (st.tab === 'files') {
        currentDriveMode = st.driveMode || 'browse';
        currentPath = st.drivePath || '/';
        if (needTab) {
          switchTab('files', { fromHistory: true });
        } else if (currentDriveMode === 'recent') {
          loadRecentFiles({ fromHistory: true });
        } else if (currentDriveMode === 'favorites') {
          loadFavFiles({ fromHistory: true });
        } else if (currentDriveMode === 'trash') {
          loadTrashFiles({ fromHistory: true });
        } else {
          browsePath(currentPath, { fromHistory: true });
        }
      } else if (needTab) {
        switchTab(st.tab, { fromHistory: true });
      }
      return;
    }
    if (currentTab !== 'overview') {
      switchTab('overview', { fromHistory: true });
    }
  } finally {
    isHandlingPopState = false;
  }
});

function closeGenericModal(result = null) {
  document.getElementById('genericModal').classList.add('hidden');
  document.getElementById('genericModalBody').innerHTML = '';
  notifyOverlayClose('genericModal');
  if (genericModalResolve) {
    const res = genericModalResolve;
    genericModalResolve = null;
    res(result);
  }
  restoreFocus();
}

function openFormModal({ title, fields = [], submitText = 'Confirm', note = '', danger = false }) {
  rememberFocus();
  return new Promise((resolve) => {
    genericModalResolve = resolve;
    document.getElementById('genericModalTitle').textContent = title;
    const body = document.getElementById('genericModalBody');
    const noteHtml = note ? `<div class="muted" style="font-size:13.5px;line-height:1.5;">${esc(note)}</div>` : '';
    const fieldsHtml = fields.map((f) => {
      if (f.type === 'checkbox') {
        return `<label class="row" style="cursor:pointer;font-size:13.5px;">
          <input type="checkbox" data-field="${esc(f.name)}" ${f.value ? 'checked' : ''} style="width:18px;height:18px;min-height:18px;accent-color:var(--brand);" />
          <span>${esc(f.label)}</span>
        </label>`;
      }
      if (f.type === 'select') {
        return `<div class="auth-field">
          <label>${esc(f.label)}</label>
          <select class="full" data-field="${esc(f.name)}">${f.options.map((o) => `<option value="${esc(o.value)}" ${String(o.value) === String(f.value) ? 'selected' : ''}>${esc(o.label)}</option>`).join('')}</select>
        </div>`;
      }
      return `<div class="auth-field">
        <label>${esc(f.label)}</label>
        <input class="full ${f.mono ? 'mono' : ''}" type="${esc(f.type || 'text')}" data-field="${esc(f.name)}" value="${esc(f.value ?? '')}" placeholder="${esc(f.placeholder || '')}" ${f.required ? 'required' : ''} />
      </div>`;
    }).join('');
    body.innerHTML = `<form id="gmForm" class="stack">${noteHtml}${fieldsHtml}
      <div class="row" style="justify-content:flex-end;margin-top:6px;">
        <button type="button" onclick="closeGenericModal(null)">Cancel</button>
        <button type="submit" class="${danger ? 'danger' : 'primary'}">${esc(submitText)}</button>
      </div></form>`;
    document.getElementById('genericModal').classList.remove('hidden');
    notifyOverlayOpen('genericModal');
    const first = body.querySelector('input, select');
    if (first) setTimeout(() => first.focus(), 40);
    body.querySelector('#gmForm').onsubmit = (e) => {
      e.preventDefault();
      const out = {};
      body.querySelectorAll('[data-field]').forEach((el) => {
        out[el.dataset.field] = el.type === 'checkbox' ? el.checked : el.value;
      });
      closeGenericModal(out);
    };
  });
}

async function confirmModal({ title, message, confirmText = 'Confirm', danger = false }) {
  const res = await openFormModal({ title, note: message, submitText: confirmText, danger, fields: [] });
  return res !== null;
}

function infoModal({ title, html }) {
  rememberFocus();
  if (genericModalResolve) {
    const resolve = genericModalResolve;
    genericModalResolve = null;
    resolve(null);
  }
  document.getElementById('genericModalTitle').textContent = title;
  document.getElementById('genericModalBody').innerHTML = `${html}<div class="row" style="justify-content:flex-end;margin-top:8px;"><button type="button" class="primary" onclick="closeGenericModal(null)">Done</button></div>`;
  document.getElementById('genericModal').classList.remove('hidden');
  notifyOverlayOpen('genericModal');
}

function openModal(id) {
  rememberFocus();
  const el = document.getElementById(id);
  el.classList.remove('hidden');
  notifyOverlayOpen(id);
  const first = el.querySelector('input, select, button');
  if (first) setTimeout(() => first.focus(), 40);
}
function closeModal(id) {
  document.getElementById(id).classList.add('hidden');
  notifyOverlayClose(id);
  restoreFocus();
}

// ============================================================================
// API CLIENT
// ============================================================================

async function api(url, opts = {}) {
  const headers = Object.assign({ 'X-Device-Id': deviceId }, opts.headers || {});
  if (csrfToken && opts.method && opts.method !== 'GET') {
    headers['X-CSRF-Token'] = csrfToken;
  }
  const res = await fetch(url, Object.assign({}, opts, { headers, credentials: 'same-origin' }));
  if (res.status === 401 && !url.startsWith('/api/auth/')) {
    disconnectSyncStream();
    clearSessionHint();
    showAuthView();
    throw new Error('Unauthorized');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.detail || data.error || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

// ============================================================================
// THEME & SYNCED PREFERENCES (3 themes: amoled | slate | light)
// ============================================================================

const THEME_META = {
  amoled: { label: 'AMOLED', color: '#000000' },
  slate: { label: 'Slate', color: '#1c1e24' },
  light: { label: 'White', color: '#f5f6fa' },
};

function normalizeTheme(mode) {
  if (mode === 'slate') return 'slate';
  if (mode === 'light') return 'light';
  return 'amoled';
}

function applyTheme(mode) {
  const resolved = normalizeTheme(mode);
  document.documentElement.setAttribute('data-theme', resolved);
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', THEME_META[resolved].color);
  localStorage.setItem(STORAGE_KEYS.theme, resolved);
  const lbl = THEME_META[resolved].label;

  const btnLbl = document.getElementById('themeBtnLabel');
  const icon = document.getElementById('themeIcon');
  const sel = document.getElementById('prefThemeSel');
  if (btnLbl) btnLbl.textContent = lbl;
  if (sel) sel.value = resolved;
  if (icon) {
    icon.innerHTML = resolved === 'light'
      ? '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2m-7.07-14.07 1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2m-15.66 6.36 1.41-1.41m11.32-11.32 1.41-1.41"/>'
      : (resolved === 'slate'
        ? '<circle cx="12" cy="12" r="9"/><path d="M12 3v18"/>'
        : '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>');
  }
  document.querySelectorAll('[data-theme-opt]').forEach((b) => {
    const active = b.dataset.themeOpt === resolved;
    b.classList.toggle('active', active);
    b.setAttribute('aria-checked', String(active));
  });
}

function applyPrefs(newPrefs, saveLocal = true) {
  prefs = Object.assign({}, DEFAULT_PREFS, prefs, newPrefs || {});
  if (saveLocal) localStorage.setItem(STORAGE_KEYS.prefs, JSON.stringify(prefs));

  applyTheme(prefs.theme);

  const sidebar = document.getElementById('sidebar');
  const collapseBtn = document.getElementById('sidebarCollapseBtn');
  if (sidebar && window.innerWidth > 860) {
    const collapsed = !!prefs.sidebar_collapsed;
    sidebar.classList.toggle('collapsed', collapsed);
    if (collapseBtn) {
      collapseBtn.setAttribute('aria-expanded', String(!collapsed));
      collapseBtn.setAttribute('aria-label', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
      collapseBtn.setAttribute('data-tooltip', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
      collapseBtn.title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
    }
  }

  const gridBtn = document.getElementById('driveViewGridBtn');
  const listBtn = document.getElementById('driveViewListBtn');
  if (gridBtn && listBtn) {
    gridBtn.classList.toggle('active', prefs.drive_view !== 'list');
    listBtn.classList.toggle('active', prefs.drive_view === 'list');
  }
  const gWrap = document.getElementById('filesGridView');
  const lWrap = document.getElementById('filesListView');
  if (gWrap && lWrap) {
    gWrap.classList.toggle('hidden', prefs.drive_view === 'list');
    lWrap.classList.toggle('hidden', prefs.drive_view !== 'list');
  }

  document.querySelectorAll('[data-density]').forEach((b) => {
    b.classList.toggle('active', b.dataset.density === prefs.photo_density);
  });
  document.querySelectorAll('.photo-grid').forEach((g) => {
    g.classList.remove('compact', 'spacious');
    if (prefs.photo_density === 'compact') g.classList.add('compact');
    if (prefs.photo_density === 'spacious') g.classList.add('spacious');
  });

  // Sync Settings & Drawer controls
  const autoT = document.getElementById('prefAutoToasts');
  const stAutoT = document.getElementById('settingsToastsChk');
  const stDrive = document.getElementById('settingsDriveViewSel');
  const stDens = document.getElementById('settingsPhotoDensSel');
  const stCol = document.getElementById('settingsCollapseChk');
  if (autoT) autoT.checked = !!prefs.auto_sync_toasts;
  if (stAutoT) stAutoT.checked = !!prefs.auto_sync_toasts;
  if (stDrive) stDrive.value = prefs.drive_view || 'grid';
  if (stDens) stDens.value = prefs.photo_density || 'comfortable';
  if (stCol) stCol.checked = !!prefs.sidebar_collapsed;
}

async function savePrefs(partial) {
  applyPrefs(partial, true);
  if (localTabChannel) localTabChannel.postMessage({ type: 'prefs', prefs });
  if (!currentUser) return;
  try {
    await api('/api/sync/preferences', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ preferences: partial }),
    });
  } catch (_) {}
}

function cycleTheme() {
  const order = ['amoled', 'slate', 'light'];
  const cur = normalizeTheme(prefs.theme);
  const next = order[(order.indexOf(cur) + 1) % order.length];
  savePrefs({ theme: next });
}

function setDriveView(mode) {
  savePrefs({ drive_view: mode });
  renderFiles(currentDriveItems, currentDriveMode === 'trash');
}

function setPhotoDensity(mode) {
  savePrefs({ photo_density: mode });
}

function toggleSidebarCollapse() {
  savePrefs({ sidebar_collapsed: !prefs.sidebar_collapsed });
}

(function initLocalState() {
  try {
    const savedPrefs = JSON.parse(localStorage.getItem(STORAGE_KEYS.prefs) || '{}');
    const savedTheme = localStorage.getItem(STORAGE_KEYS.theme);
    if (savedTheme && !savedPrefs.theme) savedPrefs.theme = savedTheme;
    savedPrefs.theme = normalizeTheme(savedPrefs.theme);
    applyPrefs(savedPrefs, false);
  } catch (_) {
    applyTheme('amoled');
  }
  updateOfflineBanner();
})();

// ============================================================================
// REAL-TIME CROSS-DEVICE SYNC ENGINE
// ============================================================================

function setSyncStatus(state, text) {
  syncState = state;
  const pill = document.getElementById('syncPill');
  const txt = document.getElementById('syncPillText');
  const sub = document.getElementById('sidebarSyncSub');
  const devState = document.getElementById('devStreamStateKpi');
  const onlineCnt = Math.max(1, devicesList.filter((d) => d.online).length);
  if (pill) pill.className = `sync-pill ${state}`;
  if (txt) txt.textContent = text;
  if (sub) sub.textContent = state === 'live' ? `Live · ${onlineCnt} online` : (state === 'offline' ? 'Offline' : 'Syncing…');
  if (devState) devState.textContent = state === 'live' ? 'Connected live' : (state === 'offline' ? 'Offline mode' : 'Reconnecting…');
  const drawerMeta = document.getElementById('drawerStreamMeta');
  const stSeq = document.getElementById('settingsSyncMeta');
  if (drawerMeta) drawerMeta.textContent = `SSE ${state.toUpperCase()} · seq #${syncSeq}`;
  if (stSeq) stSeq.textContent = `${state.toUpperCase()} · seq #${syncSeq}`;
  updateOfflineBanner();
}

function flashSyncPill() {
  const pill = document.getElementById('syncPill');
  if (!pill) return;
  pill.classList.add('flash');
  setTimeout(() => pill.classList.remove('flash'), 400);
}

function recordSeq(seq) {
  const n = Number(seq || 0);
  if (n > syncSeq) {
    syncSeq = n;
    localStorage.setItem(STORAGE_KEYS.syncSeq, String(syncSeq));
  }
  const feedSeq = document.getElementById('ovFeedSeq');
  const drawerMeta = document.getElementById('drawerStreamMeta');
  const devSeq = document.getElementById('devSeqKpi');
  const stSeq = document.getElementById('settingsSyncMeta');
  if (feedSeq) feedSeq.textContent = `#${syncSeq}`;
  if (drawerMeta) drawerMeta.textContent = `SSE ${syncState.toUpperCase()} · seq #${syncSeq}`;
  if (devSeq) devSeq.textContent = `#${syncSeq}`;
  if (stSeq) stSeq.textContent = `${syncState.toUpperCase()} · seq #${syncSeq}`;
}

function connectSyncStream() {
  disconnectSyncStream();
  if (!currentUser || !('EventSource' in window)) return;
  setSyncStatus('syncing', 'Syncing');
  const url = `/api/sync/stream?device_id=${encodeURIComponent(deviceId)}&since=${syncSeq}&tab=${encodeURIComponent(currentTab)}`;
  const es = new EventSource(url, { withCredentials: true });
  sseSource = es;

  const eventTypes = [
    'connected', 'heartbeat', 'devices_updated', 'device_revoked',
    'preferences_updated', 'file_uploaded', 'file_updated', 'file_deleted',
    'folder_created', 'share_created', 'storage_scanned', 'album_updated',
    'cctv_updated', 'cctv_synced', 'apps_updated', 'admin_updated',
    'media_updated', 'vault_updated', 'job_updated',
  ];
  eventTypes.forEach((t) => es.addEventListener(t, (e) => {
    try {
      const evt = JSON.parse(e.data);
      handleSyncEvent(evt, false);
    } catch (_) {}
  }));

  es.onopen = () => {
    sseRetryMs = 1500;
    const onlineCnt = Math.max(1, devicesList.filter((d) => d.online).length);
    setSyncStatus('live', `${onlineCnt} online`);
  };

  es.onerror = () => {
    if (!currentUser) return;
    setSyncStatus(navigator.onLine ? 'syncing' : 'offline', navigator.onLine ? 'Reconnecting' : 'Offline');
    es.close();
    sseSource = null;
    clearTimeout(sseRetryTimer);
    sseRetryTimer = setTimeout(connectSyncStream, sseRetryMs);
    sseRetryMs = Math.min(12000, Math.round(sseRetryMs * 1.6));
  };
}

function disconnectSyncStream() {
  clearTimeout(sseRetryTimer);
  if (sseSource) {
    sseSource.close();
    sseSource = null;
  }
}

async function catchUpSync() {
  if (!currentUser) return;
  try {
    const d = await api(`/api/sync/changes?since=${syncSeq}&limit=80`);
    if (Array.isArray(d.events)) {
      for (const evt of d.events) handleSyncEvent(evt, true);
    }
    if (d.seq) recordSeq(d.seq);
    loadDevices();
  } catch (_) {}
}

async function forceResync() {
  setSyncStatus('syncing', 'Syncing');
  await Promise.allSettled([catchUpSync(), loadOverview(), loadDevices()]);
  if (currentTab === 'files') refreshCurrentDriveView();
  if (currentTab === 'photos') { loadAlbums(); loadPhotos(); }
  if (currentTab === 'apps') loadApps();
  if (currentTab === 'storage') loadStorage();
  if (currentTab === 'security') loadSecurity();
  const onlineCnt = Math.max(1, devicesList.filter((d) => d.online).length);
  setSyncStatus('live', `${onlineCnt} online`);
  flashSyncPill();
  toast('Synced with Alpha Cloud', 'sync', 2000);
}

function describeEvent(evt) {
  const p = evt.payload || {};
  const who = evt.actor || 'Device';
  switch (evt.type) {
    case 'file_uploaded': return `${who} uploaded ${p.name || 'a file'}`;
    case 'folder_created': return `${who} created folder ${p.path || ''}`;
    case 'file_updated':
      if (p.action === 'favorite') return `${who} ${p.favorite ? 'starred' : 'unstarred'} ${p.name || 'a file'}`;
      if (p.action === 'trash') return `${who} moved ${p.name || 'a file'} to trash`;
      if (p.action === 'restore') return `${who} restored ${p.name || 'a file'}`;
      return `${who} updated ${p.name || 'a file'}`;
    case 'file_deleted': return `${who} permanently deleted a file`;
    case 'share_created': return `${who} shared ${p.name || 'a file'}`;
    case 'storage_scanned': return p.auto
      ? `Auto-indexed (+${p.added || 0} new)`
      : `${who} scanned storage (+${p.added || 0} files)`;
    case 'album_updated': return `${who} updated album ${p.name || ''}`;
    case 'cctv_synced': return `${who} synced ${p.synced || 0} camera clips`;
    case 'cctv_updated': return `${who} updated camera settings`;
    case 'apps_updated': return `${who} ${p.action || 'updated'} app ${p.name || p.id || ''}`;
    case 'admin_updated': return `${who} added user ${p.username || ''}`;
    case 'preferences_updated': return `${who} synced preferences`;
    case 'devices_updated': return p.device_name ? `${p.device_name} ${p.online === false ? 'went offline' : 'connected'}` : `${who} device activity`;
    default: return evt.type;
  }
}

// Group consecutive identical activity messages (fixes repeated "Alpha synced preferences" noise!)
function groupEvents(list) {
  const grouped = [];
  for (const ev of list) {
    const label = describeEvent(ev);
    const prev = grouped[grouped.length - 1];
    if (prev && prev.label === label) {
      prev.count++;
    } else {
      grouped.push({ ...ev, label, count: 1 });
    }
  }
  return grouped;
}

function handleSyncEvent(evt, isCatchup) {
  if (!evt || !evt.type) return;
  if (evt.seq) recordSeq(evt.seq);
  const fromSelf = evt.source_device_id && evt.source_device_id === deviceId;

  if (evt.type === 'connected' || evt.type === 'heartbeat') {
    const cnt = Math.max(1, (evt.payload && evt.payload.online_devices) || 1);
    setSyncStatus('live', `${cnt} online`);
    if (evt.type === 'connected') loadDevices();
    return;
  }
  if (evt.type === 'device_revoked') {
    if (evt.payload && evt.payload.device_id === deviceId) {
      toast('This device was signed out remotely', 'warn', 4500);
      logout(true);
      return;
    }
    loadDevices();
    return;
  }

  if (evt.type !== 'devices_updated') {
    recentEvents.unshift(evt);
    if (recentEvents.length > 40) recentEvents.pop();
    renderSyncFeed();
  }

  flashSyncPill();

  if (!fromSelf && !isCatchup && evt.type === 'preferences_updated' && evt.payload && evt.payload.preferences) {
    applyPrefs(evt.payload.preferences, true);
  }

  const scope = evt.scope;
  if (scope === 'devices') {
    debounceRefresh('devices', loadDevices, 180);
  } else if (scope === 'files' || scope === 'storage') {
    debounceRefresh('overview', loadOverview, 300);
    if (currentTab === 'files' && !fromSelf) debounceRefresh('files', () => refreshCurrentDriveView(), 240);
    if (currentTab === 'storage') debounceRefresh('storage', loadStorage, 300);
    if (currentTab === 'photos' && (evt.payload?.is_media || scope === 'storage')) debounceRefresh('photos', () => { loadAlbums(); loadPhotos(); }, 350);
  } else if (scope === 'photos') {
    if (currentTab === 'photos') debounceRefresh('photos', () => { loadAlbums(); loadPhotos(); }, 250);
  } else if (scope === 'cctv') {
    if (currentTab === 'cctv') debounceRefresh('cctv', loadCameras, 250);
  } else if (scope === 'apps') {
    debounceRefresh('overview', loadOverview, 300);
    if (currentTab === 'apps') debounceRefresh('apps', loadApps, 200);
  } else if (scope === 'media') {
    if (currentTab === 'media' && !fromSelf) debounceRefresh('media', loadMediaHome, 350);
    if (currentTab === 'music' && !fromSelf) debounceRefresh('music', () => loadMediaHome().then(() => renderMusicPage()), 350);
  } else if (scope === 'vault') {
    if (currentTab === 'whatsapp') debounceRefresh('vault', loadWhatsappVault, 250);
    debounceRefresh('overview', loadOverview, 400);
  } else if (scope === 'jobs') {
    if (currentTab === 'settings') debounceRefresh('jobs', loadJobsPanel, 250);
  } else if (scope === 'admin') {
    if (currentTab === 'security') debounceRefresh('security', loadSecurity, 250);
  }

  if (!fromSelf && !isCatchup && prefs.auto_sync_toasts && !['devices_updated', 'preferences_updated'].includes(evt.type)) {
    toast(describeEvent(evt), 'sync', 2900);
  }
}

if (localTabChannel) {
  localTabChannel.onmessage = (e) => {
    const msg = e.data || {};
    if (msg.type === 'prefs' && msg.prefs) applyPrefs(msg.prefs, false);
    if (msg.type === 'logout') {
      disconnectSyncStream();
      clearSessionHint();
      currentUser = null;
      showAuthView();
    }
  };
}

window.addEventListener('online', () => {
  updateOfflineBanner();
  if (!currentUser) return;
  toast('Back online — syncing changes', 'sync', 2200);
  connectSyncStream();
  catchUpSync();
});

window.addEventListener('offline', () => {
  updateOfflineBanner();
  setSyncStatus('offline', 'Offline');
});

document.addEventListener('visibilitychange', () => {
  if (!document.hidden && currentUser) {
    catchUpSync();
    if (!sseSource || sseSource.readyState === 2) connectSyncStream();
  }
});

// ============================================================================
// AUTHENTICATION & BOOTSTRAP
// ============================================================================

function toggleAuthPassword() {
  const inp = document.getElementById('authPass');
  const btn = document.getElementById('authPwToggle');
  const showing = inp.type === 'text';
  inp.type = showing ? 'password' : 'text';
  btn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
  btn.innerHTML = iconSvg(showing ? 'eye' : 'eyeOff', 'ic ic-sm');
}

function checkCapsLock(e) {
  const hint = document.getElementById('capsLockHint');
  if (hint && e && typeof e.getModifierState === 'function') {
    hint.classList.toggle('hidden', !e.getModifierState('CapsLock'));
  }
}

function saveSessionHint(user) {
  try {
    if (!user || !user.username) return;
    localStorage.setItem(STORAGE_KEYS.sessionHint, JSON.stringify({
      username: user.username,
      role: user.role || 'member',
      ts: Date.now(),
    }));
  } catch (_) {}
}

function readSessionHint() {
  try {
    const h = JSON.parse(localStorage.getItem(STORAGE_KEYS.sessionHint) || 'null');
    return (h && h.username) ? h : null;
  } catch (_) {
    return null;
  }
}

function clearSessionHint() {
  try {
    localStorage.removeItem(STORAGE_KEYS.sessionHint);
  } catch (_) {}
}

function hydrateUserChrome(user) {
  const initial = (user.username || 'A').charAt(0).toUpperCase();
  document.getElementById('userBadge').textContent = user.username;
  document.getElementById('userRole').textContent = user.role || 'member';
  document.getElementById('userAvatar').textContent = initial;
  document.getElementById('settingsAvatar').textContent = initial;
  document.getElementById('settingsUserName').textContent = user.username;
  document.getElementById('settingsUserRole').textContent = `${user.role || 'member'} account`;
  document.getElementById('settingsDevIdBtn').textContent = deviceId;
  document.getElementById('heroGreeting').textContent = `Welcome back, ${user.username}`;
}

function showAuthView() {
  clearInterval(overviewTimer);
  clearInterval(cctvTimer);
  stopLiveCctv(false);
  disconnectSyncStream();
  document.documentElement.setAttribute('data-boot', 'auth');
  document.getElementById('appView').classList.add('hidden');
  const authView = document.getElementById('authView');
  authView.classList.remove('hidden');
  const card = authView.querySelector('.auth-card');
  if (card) card.classList.remove('leaving', 'shake');
}

function shakeAuthCard() {
  const card = document.querySelector('#authView .auth-card');
  if (!card) return;
  card.classList.remove('shake');
  void card.offsetWidth;
  card.classList.add('shake');
}

async function boot() {
  try {
    const cached = JSON.parse(localStorage.getItem(STORAGE_KEYS.overviewCache) || 'null');
    if (cached) lastOverviewData = cached;
  } catch (_) {}

  // Optimistic instant shell entry when a session hint exists — ZERO login flash!
  const hint = readSessionHint();
  if (hint) {
    document.documentElement.setAttribute('data-boot', 'app');
    document.getElementById('authView').classList.add('hidden');
    document.getElementById('appView').classList.remove('hidden');
    hydrateUserChrome(hint);
    if (lastOverviewData) renderOverview(lastOverviewData);
  }

  // Run /api/health and /api/auth/me in PARALLEL instead of sequentially!
  const [healthRes, meRes] = await Promise.allSettled([
    fetch('/api/health', { credentials: 'same-origin' }).then((r) => r.json()),
    api('/api/auth/me'),
  ]);

  if (healthRes.status === 'fulfilled' && healthRes.value) {
    needsSetup = !!healthRes.value.needs_setup;
    if (needsSetup) {
      document.getElementById('authSubtitle').textContent = 'First-run setup — create your admin account';
      document.getElementById('authSubmitBtn').innerHTML = '<span>Create Admin Account</span>';
      document.getElementById('authPass').placeholder = 'Minimum 8 characters';
      document.getElementById('authPass').autocomplete = 'new-password';
    }
  }

  if (meRes.status === 'fulfilled' && meRes.value) {
    const me = meRes.value;
    csrfToken = me.csrf_token || '';
    saveSessionHint(me);
    if (me.preferences) applyPrefs(me.preferences, true);
    if (me.sync_seq) recordSeq(me.sync_seq);
    enterDashboard(me);
    return;
  }

  // Explicitly unauthorized (session actually expired / logged out) → show login screen
  const err = meRes.status === 'rejected' ? meRes.reason : null;
  if (err && (err.status === 401 || err.status === 403)) {
    clearSessionHint();
    showAuthView();
    return;
  }

  // Transient network/server error: keep cached shell if user already has a session hint
  if (hint) {
    updateOfflineBanner();
    if (!navigator.onLine) setSyncStatus('offline', 'Offline');
    else setSyncStatus('syncing', 'Reconnecting');
    return;
  }

  // Otherwise (e.g. cold boot with no session hint), reveal login cleanly
  clearSessionHint();
  showAuthView();
}

async function submitAuth() {
  const u = document.getElementById('authUser').value.trim();
  const p = document.getElementById('authPass').value;
  const errEl = document.getElementById('authErr');
  const btn = document.getElementById('authSubmitBtn');
  if (!u || !p) {
    errEl.textContent = 'Please enter both username and password.';
    shakeAuthCard();
    return;
  }
  if (needsSetup && p.length < 8) {
    errEl.textContent = 'Password must be at least 8 characters.';
    shakeAuthCard();
    return;
  }
  errEl.textContent = '';
  btn.disabled = true;
  const origHtml = btn.innerHTML;
  btn.innerHTML = `${iconSvg('sync', 'ic ic-sm spin')}<span>${needsSetup ? 'Creating…' : 'Signing in…'}</span>`;
  let succeeded = false;
  try {
    if (needsSetup) {
      await api('/api/auth/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: u, password: p }),
      });
      needsSetup = false;
      toast('Admin account created', 'ok');
    }
    const totpCode = (document.getElementById('authTotp')?.value || '').trim();
    const res = await api('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(totpCode ? { username: u, password: p, totp_code: totpCode } : { username: u, password: p }),
    });
    const tw = document.getElementById('authTotpWrap');
    if (tw) tw.classList.add('hidden');
    if (document.getElementById('authTotp')) document.getElementById('authTotp').value = '';
    csrfToken = res.csrf_token || '';
    saveSessionHint(res.user);
    if (res.sync_seq) recordSeq(res.sync_seq);
    succeeded = true;
    const card = document.querySelector('#authView .auth-card');
    if (card) card.classList.add('leaving');
    await new Promise((r) => setTimeout(r, 170));
    enterDashboard(res.user);
  } catch (e) {
    if (e.message && /two-factor|authenticator|6-digit/i.test(e.message)) {
      const tw = document.getElementById('authTotpWrap');
      if (tw) { tw.classList.remove('hidden'); document.getElementById('authTotp')?.focus(); }
    }
    errEl.textContent = e.message;
    shakeAuthCard();
  } finally {
    btn.disabled = false;
    btn.innerHTML = origHtml;
    if (succeeded) {
      const card = document.querySelector('#authView .auth-card');
      if (card) card.classList.remove('leaving');
    }
  }
}

async function enterDashboard(user) {
  currentUser = user;
  saveSessionHint(user);
  document.documentElement.setAttribute('data-boot', 'app');
  document.getElementById('authView').classList.add('hidden');
  document.getElementById('appView').classList.remove('hidden');

  hydrateUserChrome(user);

  if (lastOverviewData) {
    renderOverview(lastOverviewData);
  } else {
    const devSkel = document.getElementById('ovDevicesList');
    const feedSkel = document.getElementById('ovSyncFeed');
    if (devSkel) devSkel.innerHTML = skeletonRowsHtml(3, true);
    if (feedSkel) feedSkel.innerHTML = skeletonRowsHtml(3, true);
  }

  try {
    const state = await api('/api/sync/state');
    if (state.preferences) applyPrefs(state.preferences, true);
    if (Array.isArray(state.devices)) {
      devicesList = state.devices;
      renderDevices();
    }
    if (Array.isArray(state.recent_events)) {
      recentEvents = state.recent_events.slice().reverse().filter((e) => e.type !== 'devices_updated');
      renderSyncFeed();
    }
    recordSeq(state.seq);
  } catch (_) {}

  connectSyncStream();
  initUploadEngineOnce();
  if (window.AlphaUpload) window.AlphaUpload.syncInterrupted();
  let startTab = currentTab || 'overview';
  const rawHash = (window.location.hash || '').replace(/^#/, '');
  if (rawHash.startsWith('files:')) {
    startTab = 'files';
    try { currentPath = decodeURIComponent(rawHash.slice(6)) || '/'; } catch (_) {}
  } else if (rawHash && TAB_TITLES[rawHash]) {
    startTab = rawHash;
  }
  historyReady = true;
  if (!window.history.state || !window.history.state.ac) {
    currentTab = startTab;
    pushNavHistory(true);
  }
  switchTab(startTab, { fromHistory: true });

  if (overviewTimer) clearInterval(overviewTimer);
  overviewTimer = setInterval(() => {
    if (!document.hidden && currentUser) loadOverview();
  }, 15000);
}

async function logout(silent = false) {
  if (!silent) {
    await api('/api/auth/logout', { method: 'POST' }).catch(() => {});
  }
  disconnectSyncStream();
  clearSessionHint();
  if (localTabChannel) localTabChannel.postMessage({ type: 'logout' });
  csrfToken = '';
  currentUser = null;
  devicesList = [];
  recentEvents = [];
  currentDriveItems = [];
  currentPhotoItems = [];
  lastOverviewData = null;
  musicQueue = [];
  musicIdx = -1;
  try { localStorage.removeItem(STORAGE_KEYS.overviewCache); } catch (_) {}
  try { musicClose(); } catch (_) {}
  if (window.V6UI && typeof window.V6UI.clearSelection === 'function') window.V6UI.clearSelection();
  overlayStack.length = 0;
  pendingCloseBack = false;
  historyReady = false;
  document.getElementById('authPass').value = '';
  showAuthView();
}

// ============================================================================
// NAVIGATION
// ============================================================================

function toggleSidebar() {
  const sb = document.getElementById('sidebar');
  const bd = document.getElementById('sidebarBackdrop');
  const open = sb.classList.toggle('open');
  bd.classList.toggle('hidden', !open);
  if (open) notifyOverlayOpen('sidebar');
  else notifyOverlayClose('sidebar');
}

function closeSidebar() {
  const sb = document.getElementById('sidebar');
  const wasOpen = sb.classList.contains('open');
  sb.classList.remove('open');
  document.getElementById('sidebarBackdrop').classList.add('hidden');
  if (wasOpen) notifyOverlayClose('sidebar');
}

const TAB_TITLES = {
  overview: 'Library',
  files: 'Files',
  photos: 'Photos',
  media: 'Movies & Series',
  music: 'Music',
  cctv: 'Camera',
  devices: 'Devices',
  admin: 'System Health',
  storage: 'Storage',
  apps: 'Apps & Logs',
  whatsapp: 'Vault',
  security: 'Security',
  settings: 'Settings',
  more: 'More',
};

const MORE_CHILD_TABS = new Set(['more', 'music', 'cctv', 'devices', 'admin', 'storage', 'apps', 'whatsapp', 'security', 'settings']);

function switchTab(tab, opts = {}) {
  const prevTab = currentTab;
  if (prevTab === 'cctv' && tab !== 'cctv') {
    stopLiveCctv(false);
    clearInterval(cctvTimer);
  }
  if (prevTab === 'files' && tab !== 'files' && window.V6UI && typeof window.V6UI.clearSelection === 'function') {
    window.V6UI.clearSelection();
  }
  currentTab = tab;
  hideFileContextMenu();
  document.querySelectorAll('.tab-panel').forEach((el) => el.classList.add('hidden'));
  const panel = document.getElementById(`tab-${tab}`);
  if (panel) panel.classList.remove('hidden');

  document.querySelectorAll('.nav-btn').forEach((b) => {
    const active = b.dataset.tab === tab;
    b.classList.toggle('active', active);
    if (b.dataset.tab) b.setAttribute('aria-current', active ? 'page' : 'false');
  });
  document.querySelectorAll('.bnav-btn').forEach((b) => {
    const active = b.dataset.tab === 'more' ? MORE_CHILD_TABS.has(tab) : b.dataset.tab === tab;
    b.classList.toggle('active', active);
    if (b.dataset.tab) b.setAttribute('aria-current', active ? 'page' : 'false');
  });

  document.getElementById('pageTitle').textContent = TAB_TITLES[tab] || tab;
  closeSidebar();
  if (!opts.fromHistory && (prevTab !== tab || pendingCloseBack)) {
    pushNavHistory(false);
  }

  if (currentUser) {
    const savedDevName = localStorage.getItem(STORAGE_KEYS.deviceName) || '';
    api('/api/sync/devices/ping', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        device_id: deviceId,
        active_tab: tab,
        sync_cursor: syncSeq,
        ...(savedDevName && !savedDevName.includes(' on ') ? { device_name: savedDevName } : {}),
      }),
    }).catch(() => {});
  }

  if (tab === 'overview') { loadOverview(); loadDevices(); loadOverviewContent(); }
  else if (tab === 'media') { loadMediaHome(); }
  else if (tab === 'music') { loadMediaHome().then(() => renderMusicPage()); if (window.V6UI && window.V6UI.loadPlaylists) window.V6UI.loadPlaylists(); }
  else if (tab === 'files') { loadVolumeSelect(); refreshCurrentDriveView({ fromHistory: true }); }
  else if (tab === 'photos') { loadAlbums(); loadPhotos(); }
  else if (tab === 'cctv') loadCameras();
  else if (tab === 'whatsapp') { loadWhatsappVault(); }
  else if (tab === 'admin') { loadOverview(); loadDevices(); loadJobsPanel(); }
  else if (tab === 'storage') loadStorage();
  else if (tab === 'apps') loadApps();
  else if (tab === 'devices') { loadDevices(); renderSyncFeed(); }
  else if (tab === 'security') { loadSecurity(); if (window.V6UI && window.V6UI.loadOAuthClientsCard) window.V6UI.loadOAuthClientsCard(); }
  else if (tab === 'settings') {
    applyPrefs(prefs, false);
    const me = devicesList.find((d) => d.device_id === deviceId);
    const el = document.getElementById('settingsDeviceName');
    if (el) el.textContent = me ? me.device_name : 'This Device';
    loadJobsPanel();
    loadTmdbSetting();
    if (window.V6UI) window.V6UI.loadSettingsCards();
  }
}

// ============================================================================
// SYNC DRAWER & DEVICES
// ============================================================================

function openSyncDrawer() {
  rememberFocus();
  document.getElementById('syncDrawerBackdrop').classList.remove('hidden');
  notifyOverlayOpen('syncDrawer');
  loadDevices();
}
function closeSyncDrawer() {
  document.getElementById('syncDrawerBackdrop').classList.add('hidden');
  notifyOverlayClose('syncDrawer');
  restoreFocus();
}

async function loadDevices() {
  if (!currentUser) return;
  try {
    const d = await api('/api/sync/devices');
    devicesList = d.devices || [];
    renderDevices();
    const onlineCnt = Math.max(1, d.online_count || devicesList.filter((x) => x.online).length);
    if (syncState === 'live') setSyncStatus('live', `${onlineCnt} online`);
  } catch (_) {}
}

function renderDevices() {
  const onlineCnt = devicesList.filter((d) => d.online).length;
  const totalCnt = devicesList.length;
  const me = devicesList.find((d) => d.device_id === deviceId);
  const myName = me ? me.device_name : (localStorage.getItem(STORAGE_KEYS.deviceName) || 'This Device');
  if (me && me.device_name && !me.device_name.includes(' on ')) {
    localStorage.setItem(STORAGE_KEYS.deviceName, me.device_name);
  }

  const devLabel = document.getElementById('thisDeviceLabel');
  const stDevName = document.getElementById('settingsDeviceName');
  if (devLabel) devLabel.textContent = myName;
  if (stDevName) stDevName.textContent = myName;

  const navCnt = document.getElementById('navDevCount');
  if (navCnt) navCnt.textContent = String(onlineCnt || 1);

  const ovDev = document.getElementById('ovDevices');
  const ovSyncMeta = document.getElementById('ovSyncMeta');
  const ovDevBar = document.getElementById('ovDevBar');
  const ovDevDot = document.getElementById('ovDevDot');
  if (ovDev) ovDev.textContent = `${onlineCnt} online`;
  if (ovSyncMeta) ovSyncMeta.textContent = `${totalCnt} registered · seq #${syncSeq}`;
  if (ovDevBar) ovDevBar.style.width = totalCnt ? `${Math.round((onlineCnt / totalCnt) * 100)}%` : '0%';
  if (ovDevDot) ovDevDot.className = `status-dot ${onlineCnt > 0 ? 'online' : 'offline'}`;
  const ovSumDev = document.getElementById('ovSummaryDevices');
  const ovSumDevSub = document.getElementById('ovSummaryDevicesSub');
  if (ovSumDev) ovSumDev.textContent = `${onlineCnt} online`;
  if (ovSumDevSub) ovSumDevSub.textContent = `${totalCnt} registered · synced`;

  const devOnlineKpi = document.getElementById('devOnlineKpi');
  const devTotalKpi = document.getElementById('devTotalKpi');
  if (devOnlineKpi) devOnlineKpi.textContent = String(onlineCnt);
  if (devTotalKpi) devTotalKpi.textContent = String(totalCnt);

  const dSub = document.getElementById('drawerSyncSubtitle');
  if (dSub) dSub.textContent = `${onlineCnt} online · ${totalCnt} registered`;

  const makeRow = (d, showNetBadge = true) => {
    const isMe = d.device_id === deviceId;
    const icon = d.device_type === 'mobile' ? 'mobile' : d.device_type === 'tablet' ? 'tablet' : 'desktop';
    const netBadge = d.is_tailscale
      ? '<span class="badge info">Tailscale</span>'
      : (d.is_lan ? '<span class="badge ok">LAN</span>' : '');
    return `<div class="list-item">
      <div class="item-icon ${d.online ? 'ok' : ''}">${iconSvg(icon, 'ic ic-sm')}</div>
      <div class="grow">
        <div class="row-nowrap" style="gap:6px;">
          <span class="status-dot ${d.online ? 'online' : 'offline'}" aria-hidden="true"></span>
          <span class="item-title truncate">${esc(d.device_name)}</span>
          ${isMe ? '<span class="badge brand">This device</span>' : ''}
        </div>
        <div class="item-meta truncate">
          ${esc(d.browser)} · ${esc(d.os_name)} · ${d.online ? `Active now` : fmtRelTime(d.last_seen_at)}
        </div>
      </div>
      <div class="row-nowrap shrink-0" style="gap:4px;">
        ${showNetBadge ? netBadge : ''}
        <button type="button" class="icon-btn sm ghost" onclick="renameDevice('${escJs(d.device_id)}','${escJs(d.device_name)}')" aria-label="Rename ${esc(d.device_name)}" title="Rename">${iconSvg('edit', 'ic ic-sm')}</button>
        ${!isMe ? `<button type="button" class="icon-btn sm ghost" style="color:var(--danger-text);" onclick="revokeDevice('${escJs(d.device_id)}','${escJs(d.device_name)}')" aria-label="Sign out ${esc(d.device_name)}" title="Sign out remotely">${iconSvg('trash', 'ic ic-sm')}</button>` : ''}
      </div>
    </div>`;
  };

  const emptyHtml = `<div class="empty-state" style="padding:24px;"><span>No devices registered yet.</span></div>`;
  const ovBox = document.getElementById('ovDevicesList');
  const drBox = document.getElementById('drawerDevicesList');
  const pgBox = document.getElementById('devicesPageList');
  if (ovBox) ovBox.innerHTML = devicesList.slice(0, 4).map((d) => makeRow(d, false)).join('') || emptyHtml;
  if (drBox) drBox.innerHTML = devicesList.map((d) => makeRow(d, true)).join('') || emptyHtml;
  if (pgBox) pgBox.innerHTML = devicesList.map((d) => makeRow(d, true)).join('') || emptyHtml;
}

function renderSyncFeed() {
  const grouped = groupEvents(recentEvents);
  const emptyHtml = `<div class="empty-state" style="padding:28px 16px;"><span>Activity from your phones and computers will appear here live.</span></div>`;
  const makeItems = (items) => items.map((ev) => {
    const ic = ev.scope === 'files' ? 'folder' : ev.scope === 'photos' ? 'image' : ev.scope === 'cctv' ? 'video' : ev.scope === 'apps' ? 'app' : 'sync';
    return `<div class="list-item">
      <div class="item-icon">${iconSvg(ic, 'ic ic-sm')}</div>
      <div class="grow truncate">
        <span class="item-title" style="font-size:13px;font-weight:500;">${esc(ev.label)}</span>
        ${ev.count > 1 ? ` <span class="badge" style="margin-left:4px;">×${ev.count}</span>` : ''}
      </div>
      <span class="muted tnum shrink-0" style="font-size:11.5px;">${fmtRelTime(ev.ts)}</span>
    </div>`;
  }).join('');

  const ovBox = document.getElementById('ovSyncFeed');
  if (ovBox) ovBox.innerHTML = grouped.length ? makeItems(grouped.slice(0, 5)) : emptyHtml;

  const devBox = document.getElementById('devicesFeedList');
  const devCnt = document.getElementById('devFeedCount');
  const clrBtn = document.getElementById('clearFeedBtn');
  if (devBox) devBox.innerHTML = grouped.length ? makeItems(grouped.slice(0, 20)) : emptyHtml;
  if (devCnt) devCnt.textContent = `${recentEvents.length} event${recentEvents.length === 1 ? '' : 's'}`;
  if (clrBtn) clrBtn.classList.toggle('hidden', !(currentUser && currentUser.role === 'admin' && recentEvents.length > 0));
}

async function clearSyncEvents() {
  const ok = await confirmModal({
    title: 'Clear Activity Feed?',
    message: 'All recorded sync activity events will be removed permanently.',
    confirmText: 'Clear Activity',
    danger: true,
  });
  if (!ok) return;
  try {
    await api('/api/sync/events', { method: 'DELETE' });
    recentEvents = [];
    renderSyncFeed();
    toast('Activity feed cleared', 'ok');
  } catch (e) { toast(e.message, 'danger'); }
}

async function renameCurrentDevice() {
  const me = devicesList.find((d) => d.device_id === deviceId);
  await renameDevice(deviceId, me ? me.device_name : 'My Device');
}

async function renameDevice(id, oldName) {
  const res = await openFormModal({
    title: 'Rename Device',
    fields: [{ name: 'name', label: 'Device name', value: oldName, placeholder: 'e.g. Pixel Phone or Work Laptop', required: true }],
    submitText: 'Save',
  });
  if (!res || !res.name.trim()) return;
  try {
    const trimmed = res.name.trim();
    await api(`/api/sync/devices/${encodeURIComponent(id)}/rename`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_name: trimmed }),
    });
    if (id === deviceId) localStorage.setItem(STORAGE_KEYS.deviceName, trimmed);
    toast('Device renamed', 'ok');
    loadDevices();
  } catch (e) {
    toast(e.message, 'danger');
  }
}

async function revokeDevice(id, name) {
  const ok = await confirmModal({
    title: 'Sign Out Device?',
    message: `"${name}" will be disconnected right away and must sign in again.`,
    confirmText: 'Sign Out',
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/sync/devices/${encodeURIComponent(id)}`, { method: 'DELETE' });
    toast(`${name} signed out`, 'ok');
    loadDevices();
  } catch (e) {
    toast(e.message, 'danger');
  }
}

// ============================================================================
// OVERVIEW
// ============================================================================

async function loadOverview() {
  try {
    const d = await api('/api/overview');
    lastOverviewData = d;
    localStorage.setItem(STORAGE_KEYS.overviewCache, JSON.stringify(d));
    renderOverview(d);
  } catch (_) {}
}

function renderOverview(d) {
  if (!d) return;
  const t = d.telemetry || {};
  const s = d.storage || {};
  const sv = d.services || {};
  const sy = d.sync || {};
  const mem = t.memory || {};
  const bat = t.battery || {};
  const net = t.network || {};

  document.getElementById('heroMeta').textContent =
    `Synced across your devices · ${s.file_count || 0} files · ${s.photo_count || 0} photos`;
  const adminMeta = document.getElementById('adminHostMeta');
  if (adminMeta) {
    adminMeta.textContent = `${t.hostname || 'Alpha Cloud'} · Up ${fmtUptime(t.uptime_seconds)}${t.arch ? ` · ${t.arch}` : ''}`;
  }

  // Storage KPI (Admin) + Summary Strip (Overview)
  const storPct = s.total_bytes ? Math.round((s.used_bytes / s.total_bytes) * 100) : 0;
  document.getElementById('ovStorage').textContent = `${fmtBytes(s.free_bytes)}`;
  document.getElementById('ovStorPct').textContent = `${storPct}% used`;
  document.getElementById('ovCounts').textContent = `${fmtBytes(s.used_bytes)} of ${fmtBytes(s.total_bytes)} · ${s.file_count || 0} files`;
  setBar('ovStorBarWrap', 'ovStorBar', storPct, { warn: 75, danger: 90 });

  const sumStor = document.getElementById('ovSummaryStor');
  const sumStorSub = document.getElementById('ovSummaryStorSub');
  const sumPhotos = document.getElementById('ovSummaryPhotos');
  const sumMedia = document.getElementById('ovSummaryMedia');
  const sumMediaSub = document.getElementById('ovSummaryMediaSub');
  if (sumStor) sumStor.textContent = `${fmtBytes(s.free_bytes)} free`;
  if (sumStorSub) sumStorSub.textContent = `${fmtBytes(s.used_bytes)} / ${fmtBytes(s.total_bytes)}`;
  setBar('ovSummaryStorBarWrap', 'ovSummaryStorBar', storPct, { warn: 75, danger: 90 });
  if (sumPhotos) sumPhotos.textContent = String(s.photo_count || 0);
  if (sumMedia) sumMedia.textContent = `${s.media_count || 0} titles`;
  if (sumMediaSub) sumMediaSub.textContent = 'Movies, series & music';

  // Memory & CPU KPI (Admin only!)
  const memPct = mem.used_pct != null ? Math.round(mem.used_pct) : null;
  document.getElementById('ovRamVal').textContent = memPct != null ? `${memPct}%` : '--';
  document.getElementById('ovCpuBadge').textContent = t.cpu_pct != null ? `CPU ${Math.round(t.cpu_pct)}%` : 'CPU n/a';
  document.getElementById('ovMemDetail').textContent = mem.total_mb
    ? `${fmtBytes(mem.used_mb * 1048576)} of ${fmtBytes(mem.total_mb * 1048576)}`
    : 'Live host memory';
  setBar('ovRamBarWrap', 'ovRamBar', memPct ?? 0, { warn: 75, danger: 90 });

  // Battery & Thermal KPI
  document.getElementById('ovBattery').textContent = bat.percentage != null ? `${bat.percentage}%` : 'AC Power';
  document.getElementById('ovTemp').textContent = bat.temperature_c != null
    ? `${bat.temperature_c}°C · ${bat.status || t.thermal_state || 'normal'}`
    : 'No battery sensor';
  setBar('ovBatBarWrap', 'ovBatBar', bat.percentage ?? 100);

  const tp = document.getElementById('thermalPill');
  const thState = t.thermal_state || 'normal';
  tp.textContent = thState.charAt(0).toUpperCase() + thState.slice(1);
  tp.className = `badge ${thState === 'normal' ? 'ok' : (thState === 'warm' ? 'warn' : 'danger')}`;

  // Actionable Alerts (System Health + compact Overview line)
  const alerts = [];
  if (storPct >= 90) alerts.push({ level: 'danger', text: `Storage critically full (${storPct}% used) — free space or attach expansion storage.` });
  else if (storPct >= 78) alerts.push({ level: 'warn', text: `Storage getting full (${storPct}% used) — consider running duplicate cleanup.` });
  if (thState === 'hot' || thState === 'critical') alerts.push({ level: 'danger', text: `Host thermal state is ${thState} (${bat.temperature_c ?? '--'}°C) — transcoding paused.` });
  else if (thState === 'warm') alerts.push({ level: 'warn', text: `Host is warm (${bat.temperature_c ?? '--'}°C) — monitor sustained load.` });
  if ((sv.cameras_total || 0) > 0 && (sv.cameras_online || 0) < (sv.cameras_total || 0)) {
    alerts.push({ level: 'warn', text: `${(sv.cameras_total || 0) - (sv.cameras_online || 0)} camera(s) offline — check phone power & Wi-Fi.` });
  }

  const hBadge = document.getElementById('ovHealthBadge');
  const hTitle = document.getElementById('ovHealthTitle');
  const hSub = document.getElementById('ovHealthSub');
  const hIcon = document.getElementById('ovHealthIcon');
  const hasDanger = alerts.some((a) => a.level === 'danger');
  const hasWarn = alerts.some((a) => a.level === 'warn');
  if (hBadge && hTitle && hSub && hIcon) {
    if (hasDanger) {
      hBadge.className = 'badge danger'; hBadge.textContent = 'Alert';
      hIcon.className = 'item-icon danger';
      hTitle.textContent = 'Needs attention';
      hSub.textContent = alerts[0].text;
    } else if (hasWarn) {
      hBadge.className = 'badge warn'; hBadge.textContent = `${alerts.length}`;
      hIcon.className = 'item-icon warn';
      hTitle.textContent = 'System normal · notice';
      hSub.textContent = alerts[0].text;
    } else {
      hBadge.className = 'badge ok'; hBadge.textContent = 'OK';
      hIcon.className = 'item-icon ok';
      hTitle.textContent = 'System healthy';
      hSub.textContent = `${t.hostname || 'Host'} · Up ${fmtUptime(t.uptime_seconds)} · Diagnostics ›`;
    }
  }

  const alertsBox = document.getElementById('adminAlertsBox');
  if (alertsBox) {
    alertsBox.innerHTML = alerts.length
      ? alerts.map((a) => `<div class="alert-item ${a.level === 'danger' ? 'danger' : ''}">${iconSvg('alert', 'ic ic-sm')}<span class="grow">${esc(a.text)}</span></div>`).join('')
      : `<div class="alert-item ok">${iconSvg('check', 'ic ic-sm')}<span class="grow">All systems nominal — storage, thermals, and sync are healthy.</span></div>`;
  }

  // Sync homepage one-click Away Mode live record button
  refreshAwayModeButton();
  // Overview compact Camera & Sync card
  const ovQs = document.getElementById('ovQuickStatus');
  if (ovQs) {
    ovQs.innerHTML = `
      <div class="list-item list-item-clickable" onclick="switchTab('cctv')">
        <div class="item-icon ${sv.cameras_online ? 'ok' : 'warn'}">${iconSvg('video', 'ic ic-sm')}</div>
        <div class="grow">
          <div class="item-title">Cameras</div>
          <div class="item-meta">Live view &amp; motion events</div>
        </div>
        <span class="badge ${sv.cameras_online ? 'ok' : 'warn'}">${sv.cameras_online || 0} / ${sv.cameras_total || 0}</span>
      </div>
      <div class="list-item list-item-clickable" onclick="switchTab('apps')">
        <div class="item-icon brand">${iconSvg('app', 'ic ic-sm')}</div>
        <div class="grow">
          <div class="item-title">Hosted Apps</div>
          <div class="item-meta">Managed background apps</div>
        </div>
        <span class="badge">${sv.apps_running || 0} / ${sv.apps_total || 0}</span>
      </div>
    `;
  }

  // Expandable technical details
  const techEl = document.getElementById('ovTechDetails');
  if (techEl) {
    techEl.innerHTML = [
      `host: ${esc(t.hostname || '--')}`,
      `arch: ${esc(t.arch || '--')}`,
      `uptime: ${esc(fmtUptime(t.uptime_seconds))}`,
      `photos: ${s.photo_count || 0} indexed`,
      `seq: #${sy.seq ?? syncSeq}`,
    ].map((line) => `<div>${line}</div>`).join('');
  }

  // Update Settings host details & SSH hint
  const settingsHost = document.getElementById('settingsHostVal');
  if (settingsHost) settingsHost.textContent = `${t.hostname || 'alpha-cloud'} (${t.arch || '--'})`;
  const sshHint = document.getElementById('sshHintCmd');
  const primaryIp = net.tailscale_ip || net.lan_ip || location.hostname;
  if (sshHint) sshHint.textContent = `ssh ${currentUser?.username || 'user'}@${primaryIp}`;

  // Sidebar counts
  document.getElementById('navFileCount').textContent = String(s.file_count || 0);
  document.getElementById('navPhotoCount').textContent = String(s.photo_count || 0);
  document.getElementById('navCamCount').textContent = `${sv.cameras_online || 0}/${sv.cameras_total || 0}`;
  const navMed = document.getElementById('navMediaCount');
  const navVa = document.getElementById('navVaultCount');
  if (navMed) navMed.textContent = String(s.media_count || 0);
  if (navVa) navVa.textContent = String(s.vault_count || 0);

  if (sy.seq) recordSeq(sy.seq);

  // Services hairline list
  document.getElementById('ovServices').innerHTML = `
    <div class="list-item list-item-clickable" style="margin:0;padding:12px 20px;border-radius:0;" onclick="forceResync()">
      <div class="item-icon ok">${iconSvg('sync', 'ic ic-sm')}</div>
      <div class="grow">
        <div class="item-title">Sync Engine</div>
        <div class="item-meta">Real-time SSE · seq #${syncSeq}</div>
      </div>
      <span class="badge ok">Running</span>
    </div>
    <div class="list-item list-item-clickable" style="margin:0;padding:12px 20px;border-radius:0;" onclick="switchTab('apps')">
      <div class="item-icon brand">${iconSvg('app', 'ic ic-sm')}</div>
      <div class="grow">
        <div class="item-title">Hosted Apps</div>
        <div class="item-meta">Managed processes</div>
      </div>
      <span class="badge">${sv.apps_running || 0} / ${sv.apps_total || 0}</span>
    </div>
    <div class="list-item list-item-clickable" style="margin:0;padding:12px 20px;border-radius:0;" onclick="switchTab('cctv')">
      <div class="item-icon ${sv.cameras_online ? 'ok' : 'warn'}">${iconSvg('video', 'ic ic-sm')}</div>
      <div class="grow">
        <div class="item-title">Live Cameras</div>
        <div class="item-meta">Alpha Cam live feed, controls &amp; backups</div>
      </div>
      <span class="badge ${sv.cameras_online ? 'ok' : 'warn'}">${sv.cameras_online || 0} / ${sv.cameras_total || 0}</span>
    </div>
  `;

  // Network Access hairline list with permanent domain & human-friendly labels
  const ifaces = net.interfaces || [];
  const publicUrl = (net.public_url || '').replace(/\/+$/, '');
  const publicRow = publicUrl
    ? `<div class="list-item">
        <div class="item-icon ok">${iconSvg('server', 'ic ic-sm')}</div>
        <div class="grow">
          <div class="item-title">Permanent Domain (HTTPS)</div>
          <div class="item-meta mono truncate">${esc(publicUrl)}</div>
        </div>
        <button type="button" class="sm ghost" onclick="copyText('${escJs(publicUrl)}','URL copied')" aria-label="Copy permanent URL">${iconSvg('copy', 'ic ic-sm')}</button>
      </div>`
    : '';
  document.getElementById('ovNet').innerHTML = (publicRow + ifaces.map((i) => {
        const label = friendlyInterfaceName(i);
        const isTs = label === 'Tailscale VPN';
        const ipMatch = i.match(/([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
        const ipUrl = ipMatch ? `http://${ipMatch[1]}:${location.port || 8090}` : '';
        return `<div class="list-item">
          <div class="item-icon ${isTs ? 'info' : 'ok'}">${iconSvg('wifi', 'ic ic-sm')}</div>
          <div class="grow">
            <div class="item-title">${esc(label)}</div>
            <div class="item-meta mono truncate">${esc(i)}</div>
          </div>
          ${ipUrl ? `<button type="button" class="sm ghost" onclick="copyText('${escJs(ipUrl)}','URL copied')" aria-label="Copy ${esc(label)} URL">${iconSvg('copy', 'ic ic-sm')}</button>` : ''}
        </div>`;
      }).join(''))
    || '<div class="empty-state" style="padding:20px;"><span>No active network interfaces reported.</span></div>';
}

function copyPrimaryAddress() {
  const net = lastOverviewData?.telemetry?.network || {};
  const publicUrl = (net.public_url || '').replace(/\/+$/, '');
  if (publicUrl) {
    copyText(publicUrl, 'Server URL copied');
    return;
  }
  const host = net.tailscale_ip || net.lan_ip || location.hostname;
  const port = location.port ? `:${location.port}` : '';
  copyText(`${location.protocol}//${host}${port}`, 'Server URL copied');
}

async function loadOverviewContent() {
  if (!currentUser) return;
  // Recent Photos strip
  const photoStrip = document.getElementById('ovRecentPhotos');
  if (photoStrip) {
    try {
      const pd = await api('/api/photos/timeline?limit=6');
      const items = (pd.items || []).slice(0, 6);
      if (items.length) {
        currentPhotoItems = pd.items || [];
        photoStrip.innerHTML = items.map((p) => `
          <button type="button" class="ov-photo-thumb" onclick="openPhotoLightbox('${escJs(p.id)}')" aria-label="View ${esc(p.name)}">
            <img loading="lazy" src="/api/photos/${encodeURIComponent(p.id)}/thumb" alt="${esc(p.name)}" />
            ${p.is_video ? `<span class="photo-tag">${iconSvg('play', 'ic ic-xs')}</span>` : ''}
          </button>`).join('');
      } else {
        photoStrip.innerHTML = `<div class="card empty-state" style="grid-column:1/-1;padding:20px;"><span>No photos yet — upload or back up from Photos.</span></div>`;
      }
    } catch (_) {}
  }

  // Recent Files list
  const filesBox = document.getElementById('ovRecentFiles');
  if (filesBox) {
    try {
      const fd = await api('/api/files/recent');
      const items = (fd.items || []).filter((x) => !x.is_dir).slice(0, 5);
      if (items.length) {
        filesBox.innerHTML = items.map((f) => {
          const cat = fileCategory(f.mime_type, f.name);
          return `<div class="list-item list-item-clickable" onclick="openDrivePreviewById('${escJs(f.id)}')">
            <div class="shrink-0" style="width:32px;display:grid;place-items:center;">${fileLogoSvg(cat, f.name, 26)}</div>
            <div class="grow">
              <div class="item-title truncate">${esc(f.name)}</div>
              <div class="item-meta tnum truncate">${fmtBytes(f.size_bytes)} · ${esc(fmtRelTime(f.updated_at))}</div>
            </div>
            <span class="muted" style="font-size:16px;">›</span>
          </div>`;
        }).join('');
      } else {
        filesBox.innerHTML = `<div class="empty-state" style="padding:24px;"><span>No recent files yet — drop files anywhere in Files to upload.</span></div>`;
      }
    } catch (_) {}
  }

  // Continue Watching shelf
  const cwWrap = document.getElementById('ovContinueWrap');
  const cwShelf = document.getElementById('ovContinueShelf');
  if (cwWrap && cwShelf) {
    try {
      const md = await api('/api/media/home');
      mediaHomeData = md;
      musicTracks = md.music || [];
      const navMus = document.getElementById('navMusicCount');
      if (navMus) navMus.textContent = String(musicTracks.length);
      const cw = (md.continue_watching || []).slice(0, 6);
      if (cw.length) {
        cwWrap.classList.remove('hidden');
        cwShelf.innerHTML = cw.map((it) => {
          const pct = it.duration_s && it.position_s ? Math.min(100, Math.round((it.position_s / it.duration_s) * 100)) : 0;
          return `<button type="button" class="poster-card wide" onclick="openVideoPlayer('${escJs(it.id)}')">
            <div class="poster-art">
              ${it.has_poster ? `<img loading="lazy" src="/api/media/${encodeURIComponent(it.id)}/poster" alt="${esc(it.title)}" />` : iconSvg('play', 'ic ic-lg')}
              <span class="poster-play-hover"><span class="poster-play-circle">${iconSvg('play', 'ic ic-sm')}</span></span>
              ${pct > 1 ? `<div class="poster-progress"><span style="width:${pct}%"></span></div>` : ''}
            </div>
            <span class="poster-title">${esc(it.title)}</span>
            <span class="poster-sub tnum">${pct > 0 ? `${pct}% watched · ` : ''}${fmtDuration(it.duration_s) || 'Video'}</span>
          </button>`;
        }).join('');
      } else {
        cwWrap.classList.add('hidden');
      }
    } catch (_) {}
  }
}

// ============================================================================
// DRIVE / FILES
// ============================================================================

async function loadVolumeSelect() {
  try {
    const d = await api('/api/storage/volumes');
    const sel = document.getElementById('uploadVolSel');
    sel.innerHTML = '<option value="auto">Auto storage</option>';
    for (const v of d.volumes) {
      if (v.online && v.writable) {
        sel.innerHTML += `<option value="${esc(v.id)}">${esc(v.label)} (${fmtBytes(v.free_bytes)})</option>`;
      }
    }
  } catch (_) {}
}

function setDriveChip(id) {
  ['chipDriveAll', 'chipDriveRecent', 'chipDriveFav', 'chipDriveTrash'].forEach((c) => {
    const el = document.getElementById(c);
    if (el) el.classList.toggle('active', c === id);
  });
}

function renderBreadcrumb(path, labelOverride = null) {
  const bc = document.getElementById('filesBreadcrumb');
  if (labelOverride) {
    bc.innerHTML = `<button type="button" class="crumb-btn" onclick="browsePath('/')">Files</button><span class="crumb-sep">/</span><span class="crumb-btn current">${esc(labelOverride)}</span>`;
    return;
  }
  const clean = (path || '/').replace(/^\/+|\/+$/g, '');
  const parts = clean ? clean.split('/') : [];
  let html = `<button type="button" class="crumb-btn ${parts.length === 0 ? 'current' : ''}" onclick="browsePath('/')">Files</button>`;
  let acc = '';
  parts.forEach((p, idx) => {
    acc += '/' + p;
    const isLast = idx === parts.length - 1;
    html += `<span class="crumb-sep">/</span><button type="button" class="crumb-btn ${isLast ? 'current' : ''}" onclick="browsePath('${escJs(acc)}')">${esc(p)}</button>`;
  });
  bc.innerHTML = html;
}

async function refreshCurrentDriveView(opts = {}) {
  if (currentDriveMode === 'recent') return loadRecentFiles(opts);
  if (currentDriveMode === 'favorites') return loadFavFiles(opts);
  if (currentDriveMode === 'trash') return loadTrashFiles(opts);
  if (currentDriveMode === 'search') return searchFiles(opts);
  return browsePath(currentPath, opts);
}

async function browsePath(path, opts = {}) {
  const nextPath = path || '/';
  const changed = currentDriveMode !== 'browse' || currentPath !== nextPath;
  if (changed && window.V6UI && typeof window.V6UI.clearSelection === 'function') window.V6UI.clearSelection();
  if (fileSearchQueryActive || currentDriveMode === 'search') {
    clearTimeout(fileSearchTimer);
    if (fileSearchAbort) { try { fileSearchAbort.abort(); } catch (_) {} fileSearchAbort = null; }
    fileSearchQueryActive = '';
    const sinp = document.getElementById('fileSearchIn');
    if (sinp && sinp.value) sinp.value = '';
    toggleSearchClear('fileSearchIn', 'fileSearchClear');
    const sb = document.getElementById('filesSearchStatus');
    if (sb) sb.classList.add('hidden');
    setFilesSearchUi(false);
  }
  currentDriveMode = 'browse';
  currentPath = nextPath;
  if (!opts.fromHistory && changed && currentTab === 'files') pushNavHistory(false);
  setDriveChip('chipDriveAll');
  renderBreadcrumb(currentPath);
  const grid = document.getElementById('filesGridView');
  if (!currentDriveItems.length && grid) grid.innerHTML = `<div style="grid-column:1/-1;">${skeletonRowsHtml(4)}</div>`;
  try {
    const d = await api(`/api/files?path=${encodeURIComponent(currentPath)}`);
    currentDriveItems = d.items || [];
    renderFiles(currentDriveItems, false);
  } catch (e) {
    showDriveError(e.message);
  }
}

async function loadRecentFiles(opts = {}) {
  const changed = currentDriveMode !== 'recent';
  if (changed && window.V6UI && typeof window.V6UI.clearSelection === 'function') window.V6UI.clearSelection();
  currentDriveMode = 'recent';
  if (!opts.fromHistory && changed && currentTab === 'files') pushNavHistory(false);
  setDriveChip('chipDriveRecent');
  renderBreadcrumb('/', 'Recent');
  try {
    const d = await api('/api/files/recent');
    currentDriveItems = d.items || [];
    renderFiles(currentDriveItems, false);
  } catch (e) { showDriveError(e.message); }
}

async function loadFavFiles(opts = {}) {
  const changed = currentDriveMode !== 'favorites';
  if (changed && window.V6UI && typeof window.V6UI.clearSelection === 'function') window.V6UI.clearSelection();
  currentDriveMode = 'favorites';
  if (!opts.fromHistory && changed && currentTab === 'files') pushNavHistory(false);
  setDriveChip('chipDriveFav');
  renderBreadcrumb('/', 'Favorites');
  try {
    const d = await api('/api/files?favorites=true');
    currentDriveItems = d.items || [];
    renderFiles(currentDriveItems, false);
  } catch (e) { showDriveError(e.message); }
}

async function loadTrashFiles(opts = {}) {
  const changed = currentDriveMode !== 'trash';
  if (changed && window.V6UI && typeof window.V6UI.clearSelection === 'function') window.V6UI.clearSelection();
  currentDriveMode = 'trash';
  if (!opts.fromHistory && changed && currentTab === 'files') pushNavHistory(false);
  setDriveChip('chipDriveTrash');
  renderBreadcrumb('/', 'Trash');
  try {
    const d = await api('/api/files?trashed=true');
    currentDriveItems = d.items || [];
    renderFiles(currentDriveItems, true);
  } catch (e) { showDriveError(e.message); }
}

async function searchFiles(opts = {}) {
  const inp = document.getElementById('fileSearchIn');
  const q = (inp ? inp.value : '').trim();
  if (!q) return browsePath(currentPath, opts);
  currentDriveMode = 'search';
  fileSearchQueryActive = q;
  setFilesSearchUi(true);
  if (!opts.fromHistory && currentTab === 'files') pushNavHistory(false);
  renderBreadcrumb('/', `Search: ${q}`);

  if (fileSearchAbort) { try { fileSearchAbort.abort(); } catch (_) {} }
  const ac = new AbortController();
  fileSearchAbort = ac;
  const seq = ++fileSearchSeq;
  const sb = document.getElementById('filesSearchStatus');
  const sbt = document.getElementById('filesSearchStatusText');
  if (sb && sbt) {
    sb.classList.remove('hidden');
    sbt.textContent = `Searching “${q}”…`;
  }

  try {
    const t0 = performance.now();
    const d = await api(`/api/files?search=${encodeURIComponent(q)}`, { signal: ac.signal });
    if (seq !== fileSearchSeq) return; // Discard stale keystroke response
    const elapsed = Math.round(performance.now() - t0);
    currentDriveItems = d.items || [];
    if (sb && sbt) {
      sb.classList.remove('hidden');
      const cnt = currentDriveItems.length;
      sbt.textContent = cnt
        ? `${cnt} match${cnt === 1 ? '' : 'es'} for “${q}” · ${elapsed}ms`
        : `No files matching “${q}”`;
    }
    renderFiles(currentDriveItems, false);
  } catch (e) {
    if (e && e.name === 'AbortError') return;
    if (seq !== fileSearchSeq) return;
    showDriveError(e.message);
  }
}

async function oneClickIndexFiles() {
  const btn = document.getElementById('filesIndexBtn');
  if (btn && btn.disabled) return;
  if (btn) { btn.disabled = true; btn.classList.add('is-spinning'); }
  toast('Indexing all storage volumes…', 'sync', 2200);
  try {
    const r = await api('/api/storage/scan', { method: 'POST' });
    if (r.busy) {
      toast('Indexing is already running in the background', 'sync', 2500);
    } else {
      const ms = r.duration_ms != null ? ` in ${r.duration_ms}ms` : '';
      const sk = r.skipped ? `, ${r.skipped} unchanged` : '';
      const media = r.indexed ? `, ${r.indexed} media` : '';
      toast(`Indexed${ms}: +${r.added || 0} new${sk}${media}`, 'ok', 4200);
      if (currentTab === 'files') {
        if (currentDriveMode === 'search' && fileSearchQueryActive) searchFiles({ fromHistory: true, instant: true });
        else refreshCurrentDriveView({ fromHistory: true });
      }
      loadOverview();
    }
  } catch (e) {
    toast(e.message || 'Index failed', 'danger');
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('is-spinning'); }
  }
}

function showDriveError(msg) {
  const err = `<div class="empty-state" style="grid-column:1/-1;">
    <div class="empty-icon">${iconSvg('alert', 'ic ic-lg')}</div>
    <strong>Could not load files</strong>
    <span>${esc(msg)}</span>
    <button type="button" class="sm" onclick="refreshCurrentDriveView()">Retry</button>
  </div>`;
  document.getElementById('filesGridView').innerHTML = err;
  document.getElementById('filesMobileList').innerHTML = err;
}

// One-handed mobile-friendly action sheet for any file or folder!
function openFileActions(fileId) {
  const f = currentDriveItems.find((x) => x.id === fileId);
  if (!f) return;
  const inTrash = currentDriveMode === 'trash';
  rememberFocus();
  genericModalResolve = null;
  document.getElementById('genericModalTitle').textContent = f.name;
  const body = document.getElementById('genericModalBody');
  const dlUrl = `/api/files/${encodeURIComponent(f.id)}/content?download=true`;
  let buttons = '';

  if (inTrash) {
    buttons = `
      <button type="button" class="action-sheet-btn" onclick="closeGenericModal(); trashAction('${escJs(f.id)}', false)">${iconSvg('restore', 'ic ic-sm')} Restore file</button>
      <button type="button" class="action-sheet-btn danger" onclick="closeGenericModal(); purgeFile('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('trash', 'ic ic-sm')} Delete forever</button>
    `;
  } else if (f.is_dir) {
    buttons = `
      <button type="button" class="action-sheet-btn" onclick="closeGenericModal(); browsePath('${escJs(f.virtual_path)}')">${iconSvg('folder', 'ic ic-sm')} Open folder</button>
      <button type="button" class="action-sheet-btn danger" onclick="closeGenericModal(); purgeFile('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('trash', 'ic ic-sm')} Delete folder</button>
    `;
  } else {
    buttons = `
      <button type="button" class="action-sheet-btn" onclick="closeGenericModal(); openDrivePreview('${escJs(f.id)}')">${iconSvg('eye', 'ic ic-sm')} Preview</button>
      <a class="action-sheet-btn" href="${dlUrl}" onclick="closeGenericModal()">${iconSvg('download', 'ic ic-sm')} Download</a>
      <button type="button" class="action-sheet-btn" onclick="closeGenericModal(); favFile('${escJs(f.id)}', ${!f.is_favorite})">${iconSvg('star', 'ic ic-sm')} ${f.is_favorite ? 'Remove favorite' : 'Add to favorites'}</button>
      <button type="button" class="action-sheet-btn" onclick="closeGenericModal(); shareFile('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('share', 'ic ic-sm')} Create share link</button>
      <button type="button" class="action-sheet-btn" onclick="closeGenericModal(); renameFile('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('edit', 'ic ic-sm')} Rename</button>
      <button type="button" class="action-sheet-btn" onclick="closeGenericModal(); openVersionsSheet('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('sync', 'ic ic-sm')} Version history (v${f.version_num || 1})</button>
      <button type="button" class="action-sheet-btn" onclick="closeGenericModal(); openPermissionsSheet('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('lock', 'ic ic-sm')} Permissions (${esc(f.visibility || 'shared')})</button>
      <button type="button" class="action-sheet-btn" onclick="closeGenericModal(); verifyFile('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('shield', 'ic ic-sm')} Verify SHA-256</button>
      <button type="button" class="action-sheet-btn danger" onclick="closeGenericModal(); trashAction('${escJs(f.id)}', true)">${iconSvg('trash', 'ic ic-sm')} Move to trash</button>
    `;
  }
  body.innerHTML = `<div class="action-sheet-list">${buttons}</div>`;
  document.getElementById('genericModal').classList.remove('hidden');
  notifyOverlayOpen('genericModal');
}

function sortDriveItems(items) {
  const arr = (items || []).slice();
  const mode = driveSortMode || 'name_asc';
  arr.sort((a, b) => {
    if (!!a.is_dir !== !!b.is_dir) return a.is_dir ? -1 : 1;
    if (mode === 'date_desc') return (b.updated_at || 0) - (a.updated_at || 0);
    if (mode === 'size_desc') return (b.size_bytes || 0) - (a.size_bytes || 0);
    if (mode === 'type_asc') {
      const ta = fileCategory(a.mime_type, a.name);
      const tb = fileCategory(b.mime_type, b.name);
      return ta.localeCompare(tb) || a.name.localeCompare(b.name);
    }
    return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
  });
  return arr;
}

function setDriveSort(mode) {
  driveSortMode = mode || 'name_asc';
  renderFiles(currentDriveItems, currentDriveMode === 'trash');
}

function hideFileContextMenu() {
  const m = document.getElementById('fileCtxMenu');
  if (m) m.classList.add('hidden');
}

function openFileContextMenu(ev, fileId) {
  const f = currentDriveItems.find((x) => x.id === fileId);
  const menu = document.getElementById('fileCtxMenu');
  if (!f || !menu) return;
  ev.preventDefault();
  ev.stopPropagation();
  const inTrash = currentDriveMode === 'trash';
  const dlUrl = `/api/files/${encodeURIComponent(f.id)}/content?download=true`;
  let html = '';
  if (inTrash) {
    html = `
      <button type="button" class="ctx-item" onclick="hideFileContextMenu(); trashAction('${escJs(f.id)}',false)">${iconSvg('restore', 'ic ic-sm')} Restore</button>
      <div class="ctx-sep"></div>
      <button type="button" class="ctx-item danger" onclick="hideFileContextMenu(); purgeFile('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('trash', 'ic ic-sm')} Delete forever</button>`;
  } else if (f.is_dir) {
    html = `
      <button type="button" class="ctx-item" onclick="hideFileContextMenu(); browsePath('${escJs(f.virtual_path)}')">${iconSvg('folder', 'ic ic-sm')} Open folder</button>
      <div class="ctx-sep"></div>
      <button type="button" class="ctx-item danger" onclick="hideFileContextMenu(); purgeFile('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('trash', 'ic ic-sm')} Delete folder</button>`;
  } else {
    html = `
      <button type="button" class="ctx-item" onclick="hideFileContextMenu(); openDrivePreview('${escJs(f.id)}')">${iconSvg('eye', 'ic ic-sm')} Preview</button>
      <a class="ctx-item" href="${dlUrl}" onclick="hideFileContextMenu()">${iconSvg('download', 'ic ic-sm')} Download</a>
      <button type="button" class="ctx-item" onclick="hideFileContextMenu(); favFile('${escJs(f.id)}',${!f.is_favorite})">${iconSvg('star', 'ic ic-sm')} ${f.is_favorite ? 'Remove favorite' : 'Favorite'}</button>
      <button type="button" class="ctx-item" onclick="hideFileContextMenu(); shareFile('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('share', 'ic ic-sm')} Share link</button>
      <button type="button" class="ctx-item" onclick="hideFileContextMenu(); renameFile('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('edit', 'ic ic-sm')} Rename</button>
      <button type="button" class="ctx-item" onclick="hideFileContextMenu(); openVersionsSheet('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('sync', 'ic ic-sm')} Versions</button>
      <button type="button" class="ctx-item" onclick="hideFileContextMenu(); openPermissionsSheet('${escJs(f.id)}','${escJs(f.name)}')">${iconSvg('lock', 'ic ic-sm')} Permissions</button>
      <div class="ctx-sep"></div>
      <button type="button" class="ctx-item danger" onclick="hideFileContextMenu(); trashAction('${escJs(f.id)}',true)">${iconSvg('trash', 'ic ic-sm')} Move to Trash</button>`;
  }
  menu.innerHTML = html;
  menu.classList.remove('hidden');
  const mw = 220;
  const mh = 320;
  const x = Math.min(window.innerWidth - mw - 10, Math.max(8, ev.clientX));
  const y = Math.min(window.innerHeight - mh - 10, Math.max(8, ev.clientY));
  menu.style.left = `${x}px`;
  menu.style.top = `${y}px`;
}

document.addEventListener('click', (e) => {
  if (!e.target.closest('#fileCtxMenu')) hideFileContextMenu();
});

function renderFiles(items, inTrash) {
  items = sortDriveItems(items);
  const grid = document.getElementById('filesGridView');
  const body = document.getElementById('filesBody');
  const mobList = document.getElementById('filesMobileList');
  const emptyTrashBtn = document.getElementById('emptyTrashBtn');
  if (emptyTrashBtn) emptyTrashBtn.classList.toggle('hidden', !(inTrash && items.length > 0));
  grid.classList.toggle('hidden', prefs.drive_view === 'list');
  document.getElementById('filesListView').classList.toggle('hidden', prefs.drive_view !== 'list');

  if (!items.length) {
    const empty = `<div class="empty-state" style="grid-column:1/-1;">
      <div class="empty-icon">${iconSvg(inTrash ? 'trash' : 'folder', 'ic ic-lg')}</div>
      <strong>${inTrash ? 'Trash is empty' : 'No files here'}</strong>
      <span>${inTrash ? 'Items moved to trash remain here until purged.' : 'Drag & drop files anywhere or tap Upload to get started.'}</span>
    </div>`;
    grid.innerHTML = empty;
    body.innerHTML = `<tr><td colspan="5">${empty}</td></tr>`;
    mobList.innerHTML = empty;
    return;
  }

  const inSearch = currentDriveMode === 'search' && !!fileSearchQueryActive;
  const searchQ = inSearch ? fileSearchQueryActive : '';

  // Grid View — clean non-overlapping checkbox (top-left), star (bottom-left), More (top-right)
  grid.innerHTML = items.map((f) => {
    const cat = fileCategory(f.mime_type, f.name);
    const isThumbImg = !f.is_dir && cat === 'image';
    const sel = !!(window.V6UI && window.V6UI.selectedIds.has(f.id));
    const previewHtml = isThumbImg
      ? `<img loading="lazy" src="/api/photos/${encodeURIComponent(f.id)}/thumb" alt="${esc(f.name)}" onerror="this.onerror=null;this.src='/api/files/${encodeURIComponent(f.id)}/content';" />`
      : (f.is_dir ? folderLogoSvg(f.name, 64) : fileLogoSvg(cat, f.name, 48));
    const openAction = f.is_dir
      ? `browsePath('${escJs(f.virtual_path)}')`
      : `openDrivePreview('${escJs(f.id)}')`;
    const dropAttrs = f.is_dir && !inTrash
      ? `ondragover="onFolderDragOver(event, this, '${escJs(f.name)}')" ondragleave="onFolderDragLeave(event, this)" ondrop="onFolderDrop(event, this, '${escJs(f.virtual_path)}')"`
      : '';
    const subRight = inSearch
      ? esc(f.parent_path || '/')
      : esc(f.volume_online ? (f.volume_label || f.volume_id) : 'Offline');

    return `<div class="file-card ${sel ? 'selected' : ''}" role="button" tabindex="0" onclick="${openAction}" oncontextmenu="openFileContextMenu(event,'${escJs(f.id)}')" onkeydown="if(event.key==='Enter'){${openAction};}" ${dropAttrs}>
      <div class="file-card-preview">
        <input type="checkbox" class="drive-sel-chk file-card-sel" data-file-id="${esc(f.id)}" ${sel ? 'checked' : ''} aria-label="Select ${esc(f.name)}" onclick="event.stopPropagation(); V6UI.toggleSelect('${escJs(f.id)}', this.checked)" />
        ${previewHtml}
        ${f.is_favorite ? `<span class="file-card-fav" aria-label="Favorite">${iconSvg('star', 'ic ic-xs')}</span>` : ''}
        <button type="button" class="file-card-more" onclick="event.stopPropagation(); openFileActions('${escJs(f.id)}')" aria-label="More actions for ${esc(f.name)}">${iconSvg('more', 'ic ic-sm')}</button>
      </div>
      <div class="file-card-name" title="${esc(f.virtual_path || f.name)}">${inSearch ? highlightMatch(f.name, searchQ) : esc(f.name)}</div>
      <div class="file-card-meta">
        <span>${f.is_dir ? 'Folder' : fmtBytes(f.size_bytes)}</span>
        <span class="truncate" style="${!inSearch && !f.volume_online ? 'color:var(--danger-text);' : ''}">${subRight}</span>
      </div>
    </div>`;
  }).join('');

  // Desktop Table View
  body.innerHTML = items.map((f) => {
    const cat = fileCategory(f.mime_type, f.name);
    const dt = new Date(f.updated_at * 1000).toLocaleDateString();
    const volBadge = f.volume_online
      ? `<span class="badge">${esc(f.volume_label || f.volume_id)}</span>`
      : `<span class="badge danger">Offline</span>`;
    const openAction = f.is_dir ? `browsePath('${escJs(f.virtual_path)}')` : `openDrivePreview('${escJs(f.id)}')`;
    const dropAttrs = f.is_dir && !inTrash
      ? `ondragover="onFolderDragOver(event, this, '${escJs(f.name)}')" ondragleave="onFolderDragLeave(event, this)" ondrop="onFolderDrop(event, this, '${escJs(f.virtual_path)}')"`
      : '';
    const iconCell = f.is_dir ? folderLogoSvg(f.name, 30) : fileLogoSvg(cat, f.name, 24);
    const nameCell = `<div class="row-nowrap" style="gap:10px;cursor:pointer;" onclick="${openAction}">
      <input type="checkbox" class="drive-sel-chk" data-file-id="${esc(f.id)}" ${window.V6UI && window.V6UI.selectedIds.has(f.id) ? 'checked' : ''} aria-label="Select ${esc(f.name)}" style="width:18px;height:18px;accent-color:var(--brand);flex-shrink:0;" onclick="event.stopPropagation(); V6UI.toggleSelect('${escJs(f.id)}', this.checked)" />
      <span style="width:32px;display:grid;place-items:center;flex-shrink:0;">${iconCell}</span>
      <span style="display:flex;flex-direction:column;min-width:0;">
        <span style="font-weight:550;" class="truncate">${inSearch ? highlightMatch(f.name, searchQ) : esc(f.name)}</span>
        ${inSearch ? `<span class="muted truncate" style="font-size:11px;">${esc(f.parent_path || '/')}</span>` : ''}
      </span>
      ${f.is_favorite ? `<span style="color:#fbbf24;" aria-label="Favorite">★</span>` : ''}
      ${f.replicated_to ? '<span class="badge brand" title="Replicated">2×</span>' : ''}
    </div>`;
    const actions = inTrash
      ? `<button type="button" class="xs" onclick="trashAction('${escJs(f.id)}',false)">Restore</button>
         <button type="button" class="xs danger" onclick="purgeFile('${escJs(f.id)}','${escJs(f.name)}')">Delete</button>`
      : (f.is_dir
          ? `<button type="button" class="xs danger" onclick="purgeFile('${escJs(f.id)}','${escJs(f.name)}')">Delete</button>`
          : `<a class="btn xs ghost" href="/api/files/${esc(f.id)}/content?download=true" title="Download" aria-label="Download">${iconSvg('download', 'ic ic-sm')}</a>
             <button type="button" class="xs ghost" onclick="favFile('${escJs(f.id)}',${!f.is_favorite})" title="Favorite" aria-label="Toggle favorite">${iconSvg('star', 'ic ic-sm')}</button>
             <button type="button" class="xs ghost" onclick="shareFile('${escJs(f.id)}','${escJs(f.name)}')" title="Share" aria-label="Share">${iconSvg('share', 'ic ic-sm')}</button>
             <button type="button" class="xs ghost" style="color:var(--danger-text);" onclick="trashAction('${escJs(f.id)}',true)" title="Move to trash" aria-label="Move to trash">${iconSvg('trash', 'ic ic-sm')}</button>
             <button type="button" class="xs ghost" onclick="openFileActions('${escJs(f.id)}')" title="More actions" aria-label="More actions">${iconSvg('more', 'ic ic-sm')}</button>`);
    return `<tr oncontextmenu="openFileContextMenu(event,'${escJs(f.id)}')" ${dropAttrs}><td>${nameCell}</td><td>${volBadge}</td><td class="tnum">${f.is_dir ? '—' : fmtBytes(f.size_bytes)}</td><td class="muted tnum">${dt}</td><td style="text-align:right;"><div class="row-nowrap" style="justify-content:flex-end;gap:2px;">${actions}</div></td></tr>`;
  }).join('');

  // Mobile Stacked List View
  mobList.innerHTML = items.map((f) => {
    const cat = fileCategory(f.mime_type, f.name);
    const openAction = f.is_dir ? `browsePath('${escJs(f.virtual_path)}')` : `openDrivePreview('${escJs(f.id)}')`;
    const dropAttrs = f.is_dir && !inTrash
      ? `ondragover="onFolderDragOver(event, this, '${escJs(f.name)}')" ondragleave="onFolderDragLeave(event, this)" ondrop="onFolderDrop(event, this, '${escJs(f.virtual_path)}')"`
      : '';
    const iconCell = f.is_dir ? folderLogoSvg(f.name, 34) : fileLogoSvg(cat, f.name, 26);
    const metaRight = inSearch
      ? esc(f.parent_path || '/')
      : esc(f.volume_online ? (f.volume_label || f.volume_id) : 'Offline');
    return `<div class="list-item list-item-clickable" onclick="${openAction}" ${dropAttrs}>
      <input type="checkbox" class="drive-sel-chk" data-file-id="${esc(f.id)}" ${window.V6UI && window.V6UI.selectedIds.has(f.id) ? 'checked' : ''} aria-label="Select ${esc(f.name)}" style="width:20px;height:20px;accent-color:var(--brand);flex-shrink:0;" onclick="event.stopPropagation(); V6UI.toggleSelect('${escJs(f.id)}', this.checked)" />
      <div class="shrink-0" style="width:36px;display:grid;place-items:center;">${iconCell}</div>
      <div class="grow">
        <div class="item-title truncate">${inSearch ? highlightMatch(f.name, searchQ) : esc(f.name)}</div>
        <div class="item-meta truncate tnum">${f.is_dir ? 'Folder' : fmtBytes(f.size_bytes)} · ${metaRight}</div>
      </div>
      <button type="button" class="icon-btn sm ghost" onclick="event.stopPropagation(); openFileActions('${escJs(f.id)}')" aria-label="Actions for ${esc(f.name)}">${iconSvg('more', 'ic ic-sm')}</button>
    </div>`;
  }).join('');
}

async function openMkdirModal() {
  const res = await openFormModal({
    title: 'New Folder',
    fields: [{ name: 'name', label: 'Folder name', placeholder: 'e.g. Documents', required: true }],
    submitText: 'Create',
  });
  if (!res || !res.name.trim()) return;
  const full = (currentPath === '/' ? '' : currentPath) + '/' + res.name.trim();
  try {
    await api('/api/files/mkdir', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: full, volume_id: document.getElementById('uploadVolSel').value || 'auto' }),
    });
    toast(`Created "${res.name.trim()}"`, 'ok');
    browsePath(currentPath);
  } catch (e) {
    toast(e.message, 'danger');
  }
}

let uploadEngineInited = false;
let pendingRepickUploadId = null;

function initUploadEngineOnce() {
  if (uploadEngineInited || !window.AlphaUpload) return;
  uploadEngineInited = true;
  window.AlphaUpload.init({
    api,
    getCsrf: () => csrfToken,
    getDeviceId: () => deviceId,
    toast,
    onRender: renderUploadDockSnapshot,
    onBatchDone: () => {
      toast('Uploaded & synced', 'ok');
      if (currentTab === 'files') refreshCurrentDriveView({ fromHistory: true });
      if (currentTab === 'photos') { loadAlbums(); loadPhotos(); }
      if (currentTab === 'media') loadMediaHome();
      if (currentTab === 'music') loadMediaHome().then(() => renderMusicPage());
      loadOverview();
    },
  });
}

function toggleBgUploads() {
  if (!window.AlphaUpload) return;
  const snap = window.AlphaUpload.getSnapshot();
  window.AlphaUpload.setBgFetchEnabled(!snap.bgFetchEnabled);
  toast(!snap.bgFetchEnabled ? 'Background uploads enabled' : 'Foreground-only uploads', 'sync', 2200);
}

function promptRepickInterrupted(uploadId) {
  pendingRepickUploadId = uploadId;
  const el = document.getElementById('uploadRepickIn');
  if (el) el.click();
}

function handleInterruptedRepick(files) {
  if (!pendingRepickUploadId || !files || !files.length || !window.AlphaUpload) return;
  const uid = pendingRepickUploadId;
  pendingRepickUploadId = null;
  window.AlphaUpload.resumeInterrupted(uid, files[0]);
}

function quickUpload(fileList) {
  if (!fileList || !fileList.length) return;
  const visSel = document.getElementById('uploadVisSel');
  enqueueUploads(fileList, currentTab === 'files' ? currentPath : '/', 'auto', visSel ? visSel.value : 'shared');
}

function handleFileInput(fileList) {
  if (!fileList || !fileList.length) return;
  const vol = document.getElementById('uploadVolSel').value || 'auto';
  const visSel = document.getElementById('uploadVisSel');
  const entries = Array.from(fileList).map((file) => ({ file, relPath: file.name }));
  smartUploadEntries(entries, [], currentPath, {
    volumeId: vol,
    visibility: visSel ? visSel.value : 'shared',
    label: entries.length === 1 ? entries[0].file.name : `${entries.length} files`,
  });
}

function handleFolderInput(fileList) {
  if (!fileList || !fileList.length) return;
  const vol = document.getElementById('uploadVolSel').value || 'auto';
  const visSel = document.getElementById('uploadVisSel');
  const files = Array.from(fileList);
  const entries = files.map((file) => ({
    file,
    relPath: (file.webkitRelativePath || file.name).replace(/\\/g, '/').replace(/^\/+/, ''),
  }));
  const rootName = entries[0].relPath.includes('/') ? entries[0].relPath.split('/')[0] : 'Folder';
  smartUploadEntries(entries, [], currentPath, {
    volumeId: vol,
    visibility: visSel ? visSel.value : 'shared',
    label: rootName,
  });
}

function joinVirtualPath(base, rel) {
  const b = (base || '/').replace(/\/+$/, '');
  const r = String(rel || '').replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
  if (!r) return b || '/';
  return `${b}/${r}`.replace(/\/{2,}/g, '/');
}

function dirnameVirtual(vpath) {
  const norm = String(vpath || '/').replace(/\\/g, '/').replace(/\/+$/, '');
  const idx = norm.lastIndexOf('/');
  if (idx <= 0) return '/';
  return norm.slice(0, idx) || '/';
}

// Smart diff-powered folder/batch uploader:
// 1. Calls POST /api/files/check-existing (single B-Tree range scan on Rust backend)
// 2. Skips already-uploaded files with matching size (or content hash)
// 3. Batch-creates missing/empty subdirectories via POST /api/files/mkdir-batch
// 4. Enqueues only missing & updated files into AlphaUpload (fast multipart for tiny files, chunked resumable for large)
async function smartUploadEntries(entries, emptyDirs, basePath, opts = {}) {
  const list = (entries || []).filter((e) => e && e.file && e.relPath);
  if (!list.length && !(emptyDirs && emptyDirs.length)) return;

  initUploadEngineOnce();
  const targetBase = (basePath || '/').trim() || '/';
  const volumeId = opts.volumeId || 'auto';
  const visibility = opts.visibility || 'shared';
  const label = opts.label || 'Upload';

  const BATCH_SZ = 10000;
  let toUpload = [];
  let skippedExists = 0;
  let skippedBytes = 0;
  let changedCount = 0;
  let forbiddenCount = 0;

  if (list.length > 0) {
    toast(`Checking ${list.length.toLocaleString()} item${list.length === 1 ? '' : 's'} in ${label}…`, 'sync', 2500);
    try {
      for (let off = 0; off < list.length; off += BATCH_SZ) {
        const chunk = list.slice(off, off + BATCH_SZ);
        const payload = {
          base_path: targetBase,
          verify_disk: true,
          files: chunk.map((e) => ({
            rel_path: e.relPath,
            size: e.file.size || 0,
            mtime_ms: e.file.lastModified || null,
          })),
        };
        const res = await api('/api/files/check-existing', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const missSet = new Set(res.missing_indices || []);
        const chgSet = new Set(res.changed_indices || []);
        const forbSet = new Set(res.forbidden_indices || []);
        skippedExists += Number(res.exists_count || 0);
        skippedBytes += Number(res.skip_bytes || 0);
        changedCount += Number(res.changed_count || 0);
        forbiddenCount += Number(res.forbidden_count || 0);

        for (let i = 0; i < chunk.length; i++) {
          if (missSet.has(i) || chgSet.has(i)) {
            const fullVp = joinVirtualPath(targetBase, chunk[i].relPath);
            toUpload.push({
              file: chunk[i].file,
              dirPath: dirnameVirtual(fullVp),
              relPath: chunk[i].relPath,
              isUpdate: chgSet.has(i),
            });
          } else if (forbSet.has(i)) {
            // Skip silently here; summarized in toast
          }
        }
      }
    } catch (e) {
      // Fallback: if diff endpoint fails unexpectedly, proceed normally so uploads never break
      toUpload = list.map((it) => {
        const fullVp = joinVirtualPath(targetBase, it.relPath);
        return { file: it.file, dirPath: dirnameVirtual(fullVp), relPath: it.relPath, isUpdate: false };
      });
    }
  }

  // Batch-create all required directories (including empty folders!) in ONE SQLite transaction
  const dirSet = new Set();
  for (const d of (emptyDirs || [])) {
    if (d) dirSet.add(joinVirtualPath(targetBase, d));
  }
  for (const item of toUpload) {
    if (item.dirPath && item.dirPath !== '/') dirSet.add(item.dirPath);
  }
  let createdDirs = 0;
  if (dirSet.size > 0) {
    try {
      const dr = await api('/api/files/mkdir-batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ paths: Array.from(dirSet), volume_id: volumeId }),
      });
      createdDirs = Number(dr.created || 0);
    } catch (_) {}
  }

  if (!toUpload.length) {
    if (createdDirs > 0) {
      toast(`Created ${createdDirs} empty folder${createdDirs === 1 ? '' : 's'} · ${skippedExists} file${skippedExists === 1 ? '' : 's'} already exist (skipped)`, 'ok', 4200);
      if (currentTab === 'files') refreshCurrentDriveView({ fromHistory: true });
    } else if (forbiddenCount > 0 && skippedExists === 0) {
      toast(`Skipped ${forbiddenCount} file${forbiddenCount === 1 ? '' : 's'} (no write permission)`, 'warn', 4200);
    } else {
      toast(`${label}: all ${skippedExists.toLocaleString()} file${skippedExists === 1 ? '' : 's'} already uploaded — skipped (${fmtBytes(skippedBytes)} saved)`, 'ok', 4500);
    }
    return;
  }

  const parts = [`Uploading ${toUpload.length.toLocaleString()}`];
  if (changedCount > 0) parts.push(`${changedCount.toLocaleString()} updated`);
  if (skippedExists > 0) parts.push(`${skippedExists.toLocaleString()} skipped`);
  if (forbiddenCount > 0) parts.push(`${forbiddenCount.toLocaleString()} locked`);
  toast(`${label}: ${parts.join(' · ')}`, skippedExists > 0 ? 'sync' : 'ok', 4200);

  if (window.AlphaUpload && window.AlphaUpload.enqueueEntries) {
    window.AlphaUpload.enqueueEntries(toUpload, {
      volumeId,
      visibility,
      targetKind: 'drive',
      batchStats: {
        label,
        skipped: skippedExists,
        skippedBytes,
        updated: changedCount,
        forbidden: forbiddenCount,
        startedAt: Date.now(),
      },
    });
  } else {
    enqueueUploads(toUpload.map((x) => x.file), targetBase, volumeId, visibility);
  }
}

function enqueueUploads(fileList, dirPath, volumeId, visibility = 'shared') {
  initUploadEngineOnce();
  if (window.AlphaUpload) {
    window.AlphaUpload.enqueue(fileList, { dirPath, volumeId, visibility, targetKind: 'drive' });
    return;
  }
  for (const file of Array.from(fileList)) {
    uploadQueue.push({
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      file,
      dirPath,
      volumeId,
      pct: 0,
      status: 'queued',
      error: '',
    });
  }
  renderUploadDock();
  processUploadQueue();
}

function renderUploadDockSnapshot(snap) {
  const dock = document.getElementById('uploadDock');
  const body = document.getElementById('uploadDockBody');
  const title = document.getElementById('uploadDockTitle');
  const meta = document.getElementById('uploadDockMeta');
  const bgBtn = document.getElementById('uploadBgToggleBtn');
  if (!dock || !body) return;

  const list = snap.items || [];
  const inter = snap.interrupted || [];
  if (!list.length && !inter.length) {
    dock.classList.add('hidden');
    return;
  }
  dock.classList.remove('hidden');

  if (bgBtn) {
    bgBtn.classList.toggle('hidden', !snap.bgFetchSupported);
    bgBtn.textContent = snap.bgFetchEnabled ? 'BG: ON' : 'BG: OFF';
  }

  const busy = list.filter((u) => ['uploading', 'queued', 'finalizing', 'background', 'waiting_online'].includes(u.status)).length;
  if (busy) title.textContent = `Uploading ${busy} file${busy === 1 ? '' : 's'}…`;
  else if (inter.length) title.textContent = `${inter.length} interrupted upload${inter.length === 1 ? '' : 's'}`;
  else title.textContent = 'Uploads complete';

  // Overall folder/batch progress bar & skipped badge
  const sumWrap = document.getElementById('uploadDockSummary');
  const sumText = document.getElementById('uploadDockSummaryText');
  const skipBadge = document.getElementById('uploadDockSkipBadge');
  const overallFill = document.getElementById('uploadDockOverallFill');
  const bs = snap.batchStats;
  if (sumWrap && sumText && overallFill) {
    const showSummary = list.length > 1 || (bs && bs.skipped > 0);
    sumWrap.classList.toggle('hidden', !showSummary);
    if (showSummary) {
      const doneCnt = snap.doneCount || 0;
      const totCnt = snap.totalCount || list.length;
      const lbl = bs && bs.label ? `${bs.label}: ` : '';
      sumText.textContent = `${lbl}${doneCnt}/${totCnt} done · ${snap.overallPct || 0}%`;
      overallFill.style.width = `${snap.overallPct || 0}%`;
      if (skipBadge) {
        const sk = (bs && bs.skipped) || 0;
        skipBadge.classList.toggle('hidden', sk <= 0);
        skipBadge.textContent = `${sk.toLocaleString()} skipped`;
      }
    }
  }

  if (meta) {
    if (snap.activeCount > 0 && snap.speedBps > 0) {
      meta.textContent = `${window.AlphaUpload.fmtSpeed(snap.speedBps)}${snap.etaText ? ` · ${snap.etaText}` : ''}${snap.isTunnel ? ' · Tunnel (LAN faster)' : ''}`;
    } else if (inter.length && !busy) {
      meta.textContent = 'Resume where you left off';
    } else {
      meta.textContent = snap.isTunnel && busy ? 'Via tunnel — LAN URL is faster' : '';
    }
  }

  const interHtml = inter.map((r) => `
    <div class="upload-item interrupted">
      <div class="between" style="font-size:12px;gap:8px;">
        <span class="truncate grow" style="font-weight:600;">${esc(r.filename)}</span>
        <span class="mono tnum" style="color:var(--warn-text, #f59e0b);">${r.pct}%</span>
      </div>
      <div class="bar"><div style="width:${r.pct}%;background:#f59e0b;"></div></div>
      <div class="between" style="font-size:11px;">
        <span class="muted">${fmtBytes(r.receivedBytes)} / ${fmtBytes(r.totalSize)}</span>
        <div class="upload-item-actions">
          ${r.file
            ? `<button type="button" class="primary" onclick="AlphaUpload.resumeInterrupted('${escJs(r.uploadId)}')">Resume</button>`
            : `<button type="button" class="primary" onclick="promptRepickInterrupted('${escJs(r.uploadId)}')">Re-select</button>`}
          <button type="button" class="ghost" onclick="AlphaUpload.discardInterrupted('${escJs(r.uploadId)}')">Discard</button>
        </div>
      </div>
    </div>`).join('');

  const statusRank = { uploading: 0, finalizing: 0, error: 1, waiting_online: 1, paused: 2, background: 2, queued: 3, done: 4 };
  const sortedDock = list.slice().sort((a, b) => (statusRank[a.status] ?? 3) - (statusRank[b.status] ?? 3));
  const itemsHtml = sortedDock.slice(0, 8).map((u) => {
    const labelMap = {
      queued: 'Queued',
      uploading: `${u.pct}%`,
      finalizing: 'Saving…',
      background: `BG ${u.pct}%`,
      paused: 'Paused',
      waiting_online: 'Offline',
      done: 'Done',
      error: 'Failed',
    };
    const barCls = u.status === 'done' ? 'ok' : (u.status === 'error' ? 'danger' : '');
    const subParts = [fmtBytes(u.uploadedBytes || 0) + ' / ' + fmtBytes(u.totalSize || 0)];
    if (u.status === 'uploading' && u.speedBps > 0) subParts.push(window.AlphaUpload.fmtSpeed(u.speedBps));
    if (u.status === 'background') subParts.push('Runs even if closed');
    if (u.status === 'error' && u.error) subParts.push(u.error);
    return `
    <div class="upload-item">
      <div class="between" style="font-size:12px;gap:8px;">
        <span class="truncate grow" style="font-weight:550;">${esc(u.filename)}</span>
        <span class="mono muted tnum">${esc(labelMap[u.status] || `${u.pct}%`)}</span>
      </div>
      <div class="bar ${barCls}"><div style="width:${u.pct}%"></div></div>
      <div class="between" style="font-size:11px;gap:6px;">
        <span class="muted truncate">${esc(subParts.join(' · '))}</span>
        <div class="upload-item-actions">
          ${u.status === 'uploading' ? `<button type="button" onclick="AlphaUpload.pause('${escJs(u.localId)}')">Pause</button>` : ''}
          ${(u.status === 'paused' || u.status === 'waiting_online') ? `<button type="button" class="primary" onclick="AlphaUpload.resume('${escJs(u.localId)}')">Resume</button>` : ''}
          ${u.status === 'error' ? `<button type="button" class="primary" onclick="AlphaUpload.retry('${escJs(u.localId)}')">Retry</button>` : ''}
          ${u.status !== 'done' && u.status !== 'finalizing' ? `<button type="button" class="ghost" onclick="AlphaUpload.cancel('${escJs(u.localId)}')">Cancel</button>` : ''}
        </div>
      </div>
    </div>`;
  }).join('');

  body.innerHTML = interHtml + itemsHtml;
}

async function processUploadQueue() {
  if (uploadRunning) return;
  uploadRunning = true;
  let uploadedAny = false;
  while (true) {
    const next = uploadQueue.find((u) => u.status === 'queued');
    if (!next) break;
    next.status = 'uploading';
    renderUploadDock();
    try {
      await uploadSingleOrChunked(next.file, next.dirPath, next.volumeId, (pct) => {
        next.pct = pct;
        renderUploadDock();
      });
      next.pct = 100;
      next.status = 'done';
      uploadedAny = true;
    } catch (e) {
      next.status = 'error';
      next.error = e.message;
      toast(`Upload failed: ${next.file.name}`, 'danger');
    }
    renderUploadDock();
  }
  uploadRunning = false;
  if (uploadedAny) {
    toast('Uploaded & synced', 'ok');
    if (currentTab === 'files') refreshCurrentDriveView();
    if (currentTab === 'photos') { loadAlbums(); loadPhotos(); }
    loadOverview();
  }
}

function renderUploadDock() {
  const dock = document.getElementById('uploadDock');
  const body = document.getElementById('uploadDockBody');
  const title = document.getElementById('uploadDockTitle');
  if (!uploadQueue.length) { dock.classList.add('hidden'); return; }
  dock.classList.remove('hidden');
  const active = uploadQueue.filter((u) => u.status === 'uploading' || u.status === 'queued').length;
  title.textContent = active ? `Uploading ${active} file${active === 1 ? '' : 's'}…` : 'Uploads complete';
  body.innerHTML = uploadQueue.slice(-6).reverse().map((u) => `
    <div class="stack-sm">
      <div class="between" style="font-size:12px;">
        <span class="truncate grow" style="font-weight:550;">${esc(u.file.name)}</span>
        <span class="mono muted tnum">${u.status === 'error' ? 'Failed' : `${u.pct}%`}</span>
      </div>
      <div class="bar ${u.status === 'done' ? 'ok' : (u.status === 'error' ? 'danger' : '')}"><div style="width:${u.pct}%"></div></div>
    </div>`).join('');
}

function clearFinishedUploads() {
  if (window.AlphaUpload) window.AlphaUpload.clearFinished();
  uploadQueue = uploadQueue.filter((u) => u.status === 'uploading' || u.status === 'queued');
  if (!window.AlphaUpload) renderUploadDock();
}

async function uploadSingleOrChunked(file, dirPath, volumeId, onProgress = () => {}) {
  const CHUNK_THRESHOLD = 4 * 1024 * 1024;
  onProgress(5);
  if (file.size <= CHUNK_THRESHOLD) {
    const fd = new FormData();
    fd.append('dir_path', dirPath);
    fd.append('volume_id', volumeId);
    const visSel = document.getElementById('uploadVisSel');
    if (visSel && visSel.value) fd.append('visibility', visSel.value);
    fd.append('file', file);
    const rec = await api('/api/files/upload', { method: 'POST', body: fd });
    onProgress(100);
    return rec;
  }

  const init = await api('/api/files/upload/init', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      dir_path: dirPath,
      filename: file.name,
      total_size: file.size,
      chunk_size: CHUNK_THRESHOLD,
      volume_id: volumeId,
    }),
  });
  let offset = 0;
  while (offset < file.size) {
    const slice = file.slice(offset, offset + init.chunk_size);
    let tries = 0;
    while (true) {
      try {
        await api(`/api/files/upload/${init.upload_id}/chunk?offset=${offset}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/octet-stream' },
          body: slice,
        });
        break;
      } catch (e) {
        if (++tries >= 3) throw e;
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
    offset += slice.size;
    onProgress(Math.min(98, Math.round((offset / file.size) * 100)));
  }
  const rec = await api(`/api/files/upload/${init.upload_id}/complete`, { method: 'POST' });
  onProgress(100);
  return rec;
}

// Recursive drag-and-drop extraction (supports files, nested folders, >100 entries Chrome quirk)
function readAllDirEntries(dirReader) {
  return new Promise((resolve) => {
    const collected = [];
    const readBatch = () => {
      dirReader.readEntries(
        (batch) => {
          if (!batch || !batch.length) return resolve(collected);
          collected.push(...batch);
          readBatch();
        },
        () => resolve(collected)
      );
    };
    readBatch();
  });
}

async function walkFsEntry(entry, prefix, outFiles, outEmptyDirs) {
  if (!entry) return;
  if (entry.isFile) {
    await new Promise((resolve) => {
      entry.file(
        (file) => {
          const relPath = prefix ? `${prefix}/${file.name}` : file.name;
          outFiles.push({ file, relPath });
          resolve();
        },
        () => resolve()
      );
    });
  } else if (entry.isDirectory) {
    const dirRel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const reader = entry.createReader();
    const children = await readAllDirEntries(reader);
    if (!children.length) {
      outEmptyDirs.push(dirRel);
    } else {
      for (const child of children) {
        await walkFsEntry(child, dirRel, outFiles, outEmptyDirs);
      }
    }
  }
}

async function extractDroppedItems(dataTransfer) {
  const outFiles = [];
  const outEmptyDirs = [];
  let rootLabel = '';
  const items = dataTransfer && dataTransfer.items ? Array.from(dataTransfer.items) : [];
  const hasEntries = items.some((it) => typeof it.webkitGetAsEntry === 'function');
  if (hasEntries) {
    const entries = items
      .filter((it) => it.kind === 'file')
      .map((it) => it.webkitGetAsEntry())
      .filter(Boolean);
    if (entries.length === 1) rootLabel = entries[0].name;
    else if (entries.length > 1) rootLabel = `${entries.length} items`;
    for (const ent of entries) {
      await walkFsEntry(ent, '', outFiles, outEmptyDirs);
    }
  } else if (dataTransfer && dataTransfer.files && dataTransfer.files.length) {
    const files = Array.from(dataTransfer.files);
    rootLabel = files.length === 1 ? files[0].name : `${files.length} files`;
    for (const file of files) {
      outFiles.push({ file, relPath: (file.webkitRelativePath || file.name).replace(/\\/g, '/') });
    }
  }
  return { files: outFiles, emptyDirs: outEmptyDirs, label: rootLabel || 'Upload' };
}

function isFileDrag(e) {
  return !!(e && e.dataTransfer && Array.from(e.dataTransfer.types || []).includes('Files'));
}

function onFolderDragOver(e, el, folderName) {
  if (!isFileDrag(e)) return;
  e.preventDefault();
  e.stopPropagation();
  if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
  el.classList.add('drop-target');
  const overlay = document.getElementById('filesDropOverlay');
  if (overlay) overlay.classList.add('hidden');
  el.setAttribute('data-drop-hint', folderName || 'folder');
}

function onFolderDragLeave(e, el) {
  if (el.contains(e.relatedTarget)) return;
  el.classList.remove('drop-target');
}

async function onFolderDrop(e, el, targetVirtualPath) {
  el.classList.remove('drop-target');
  if (!isFileDrag(e)) return;
  e.preventDefault();
  e.stopPropagation();
  const overlay = document.getElementById('filesDropOverlay');
  if (overlay) overlay.classList.add('hidden');
  const extracted = await extractDroppedItems(e.dataTransfer);
  if (!extracted.files.length && !extracted.emptyDirs.length) return;
  const vol = document.getElementById('uploadVolSel').value || 'auto';
  const visSel = document.getElementById('uploadVisSel');
  smartUploadEntries(extracted.files, extracted.emptyDirs, targetVirtualPath || '/', {
    volumeId: vol,
    visibility: visSel ? visSel.value : 'shared',
    label: extracted.label,
  });
}

// Full-surface drag-and-drop overlay for Files tab
(function initFilesDropOverlay() {
  let dragDepth = 0;
  const overlay = document.getElementById('filesDropOverlay');
  const titleEl = document.getElementById('filesDropTitle');
  const subEl = document.getElementById('filesDropSub');
  const hideOverlay = () => {
    dragDepth = 0;
    if (overlay) overlay.classList.add('hidden');
    document.querySelectorAll('.drop-target').forEach((n) => n.classList.remove('drop-target'));
  };
  window.addEventListener('dragenter', (e) => {
    if (currentTab !== 'files' || !isFileDrag(e)) return;
    if (e.target && e.target.closest && e.target.closest('.drop-target')) return;
    dragDepth++;
    if (titleEl) {
      const dest = currentPath && currentPath !== '/' ? `to ${currentPath}` : 'to My Files';
      titleEl.textContent = `Drop files or folders ${dest}`;
    }
    if (subEl) subEl.textContent = 'Folders keep structure · Already-uploaded files are skipped automatically';
    if (overlay) overlay.classList.remove('hidden');
  });
  window.addEventListener('dragover', (e) => {
    if (currentTab !== 'files' || !isFileDrag(e)) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
  });
  window.addEventListener('dragleave', () => {
    if (dragDepth > 0) dragDepth--;
    if (dragDepth === 0 && overlay) overlay.classList.add('hidden');
  });
  window.addEventListener('dragend', hideOverlay);
  window.addEventListener('blur', hideOverlay);
  window.addEventListener('drop', async (e) => {
    const insideFilesTab = currentTab === 'files' && isFileDrag(e);
    hideOverlay();
    if (!insideFilesTab) return;
    e.preventDefault();
    const extracted = await extractDroppedItems(e.dataTransfer);
    if (!extracted.files.length && !extracted.emptyDirs.length) return;
    const vol = document.getElementById('uploadVolSel').value || 'auto';
    const visSel = document.getElementById('uploadVisSel');
    smartUploadEntries(extracted.files, extracted.emptyDirs, currentPath || '/', {
      volumeId: vol,
      visibility: visSel ? visSel.value : 'shared',
      label: extracted.label,
    });
  });
})();

async function favFile(id, val) {
  try {
    await api(`/api/files/${id}/favorite?favorite=${val}`, { method: 'POST' });
    toast(val ? 'Added to favorites' : 'Removed from favorites', 'ok', 1800);
    refreshCurrentDriveView();
  } catch (e) { toast(e.message, 'danger'); }
}

async function trashAction(id, val) {
  try {
    await api(`/api/files/${id}/trash?trashed=${val}`, { method: 'POST' });
    if (val) {
      toast('Moved to Trash', 'ok', 5000, {
        label: 'Undo',
        onClick: () => trashAction(id, false),
      });
    } else {
      toast('Restored from Trash', 'ok', 2200);
    }
    refreshCurrentDriveView();
  } catch (e) { toast(e.message, 'danger'); }
}

async function purgeFile(id, name) {
  const ok = await confirmModal({
    title: 'Delete Permanently?',
    message: `"${name}" will be removed from disk and cannot be recovered.`,
    confirmText: 'Delete Forever',
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/files/${encodeURIComponent(id)}`, { method: 'DELETE' });
    toast('Deleted permanently', 'ok');
    refreshCurrentDriveView();
    loadOverview();
  } catch (e) {
    if (String(e.message).toLowerCase().includes('not empty')) {
      const okRec = await confirmModal({
        title: 'Folder Is Not Empty',
        message: `"${name}" contains files or subfolders. Delete it and everything inside permanently?`,
        confirmText: 'Delete All Inside',
        danger: true,
      });
      if (!okRec) return;
      try {
        await api(`/api/files/${encodeURIComponent(id)}?recursive=true`, { method: 'DELETE' });
        toast('Folder and contents deleted', 'ok');
        refreshCurrentDriveView();
        loadOverview();
      } catch (e2) { toast(e2.message, 'danger'); }
      return;
    }
    toast(e.message, 'danger');
  }
}

async function emptyTrash() {
  const ok = await confirmModal({
    title: 'Empty Trash?',
    message: 'All files in Trash will be permanently deleted from disk. This cannot be undone.',
    confirmText: 'Empty Trash',
    danger: true,
  });
  if (!ok) return;
  try {
    const r = await api('/api/files/trash', { method: 'DELETE' });
    toast(`Deleted ${r.deleted || 0} item${r.deleted === 1 ? '' : 's'} permanently`, 'ok');
    refreshCurrentDriveView();
    loadOverview();
  } catch (e) { toast(e.message, 'danger'); }
}

async function renameFile(id, oldName) {
  const res = await openFormModal({
    title: 'Rename Item',
    fields: [{ name: 'name', label: 'New name', value: oldName, required: true }],
    submitText: 'Rename',
  });
  if (!res || !res.name.trim() || res.name.trim() === oldName) return;
  try {
    await api(`/api/files/${id}/rename-move`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ new_name: res.name.trim() }),
    });
    toast('Renamed', 'ok');
    refreshCurrentDriveView();
  } catch (e) { toast(e.message, 'danger'); }
}

async function shareFile(id, name) {
  const res = await openFormModal({
    title: `Share "${name}"`,
    fields: [
      { name: 'ttl', label: 'Expires after (hours)', type: 'number', value: 24, required: true },
      { name: 'maxdl', label: 'Max downloads (0 = unlimited)', type: 'number', value: 10 },
      { name: 'pw', label: 'Password (optional)', type: 'password', placeholder: 'Leave blank for link-only' },
    ],
    submitText: 'Create Link',
  });
  if (!res) return;
  try {
    const d = await api('/api/shares', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        file_id: id,
        ttl_hours: Math.max(1, parseInt(res.ttl, 10) || 24),
        max_downloads: Math.max(0, parseInt(res.maxdl, 10) || 0),
        password: res.pw || null,
      }),
    });
    const fullUrl = location.origin + d.url;
    infoModal({
      title: 'Share Link Ready',
      html: `<div class="muted" style="font-size:13px;">Expires in ${esc(res.ttl)} hours.</div>
        <div class="row-nowrap"><input class="full mono" readonly value="${esc(fullUrl)}" />
        <button type="button" class="primary sm" onclick="copyText('${escJs(fullUrl)}','Share link copied')">Copy</button></div>`,
    });
  } catch (e) { toast(e.message, 'danger'); }
}

async function verifyFile(id, name) {
  try {
    const r = await api(`/api/files/${id}/verify`);
    infoModal({
      title: r.ok ? `Verified — ${name}` : `Integrity Warning — ${name}`,
      html: r.ok
        ? `<span class="badge ok">SHA-256 Match</span><pre class="log-terminal" style="background:var(--bg-subtle);color:var(--text-sec);border:1px solid var(--border);border-radius:10px;min-height:auto;">${esc(r.actual_sha256)}</pre>`
        : `<span class="badge danger">Checksum Mismatch</span><div class="muted" style="font-size:13px;">${esc(r.reason || 'File contents do not match stored hash')}</div>`,
    });
  } catch (e) { toast(e.message, 'danger'); }
}

// ============================================================================
// PREVIEW / LIGHTBOX (Keyboard arrows + Touch swipe!)
// ============================================================================

function openDrivePreview(fileId) {
  const filesOnly = currentDriveItems.filter((x) => !x.is_dir);
  const idx = filesOnly.findIndex((x) => x.id === fileId);
  if (idx < 0) return openDrivePreviewById(fileId);
  lightboxSource = filesOnly;
  lightboxIndex = idx;
  renderLightboxItem();
}

async function openDrivePreviewById(fileId) {
  const local = currentDriveItems.find((x) => x.id === fileId && !x.is_dir);
  if (local) return openDrivePreview(fileId);
  try {
    const rec = await api(`/api/files/${encodeURIComponent(fileId)}/meta`);
    if (rec.is_dir) return browsePath(rec.virtual_path);
    lightboxSource = [rec];
    lightboxIndex = 0;
    renderLightboxItem();
  } catch (e) { toast(e.message, 'danger'); }
}

function openPhotoLightbox(fileId) {
  const idx = currentPhotoItems.findIndex((x) => x.id === fileId);
  lightboxSource = currentPhotoItems;
  lightboxIndex = idx >= 0 ? idx : 0;
  renderLightboxItem();
}

async function renderLightboxItem() {
  const item = lightboxSource[lightboxIndex];
  if (!item) return;
  const url = `/api/files/${encodeURIComponent(item.id)}/content`;
  const mime = item.mime_type || '';
  document.getElementById('previewTitle').textContent = item.name;
  const metaParts = [fmtBytes(item.size_bytes)];
  if (item.width && item.height) metaParts.push(`${item.width}×${item.height}`);
  if (item.camera_model) metaParts.push(item.camera_model);
  if (item.date_group) metaParts.push(item.date_group);
  document.getElementById('previewMeta').textContent = metaParts.filter(Boolean).join(' · ');

  document.getElementById('previewActions').innerHTML = `
    <a class="btn sm" href="${url}?download=true">${iconSvg('download', 'ic ic-sm')} <span>Download</span></a>
    <button type="button" class="sm" onclick="shareFile('${escJs(item.id)}','${escJs(item.name)}')">${iconSvg('share', 'ic ic-sm')}</button>
    ${currentAlbums.length ? `<button type="button" class="sm" onclick="promptAddToAlbum('${escJs(item.id)}')">+ Album</button>` : ''}
    ${currentTab === 'photos' && currentSelectedAlbum ? `<button type="button" class="sm" onclick="removeItemFromAlbum('${escJs(currentSelectedAlbum)}','${escJs(item.id)}')" title="Remove from album">Remove</button>` : ''}
    <button type="button" class="sm danger" onclick="deleteFromLightbox('${escJs(item.id)}','${escJs(item.name)}')" aria-label="Delete ${esc(item.name)}" title="Move to trash">${iconSvg('trash', 'ic ic-sm')}</button>
  `;

  const box = document.getElementById('previewContent');
  const hasPrev = lightboxIndex > 0;
  const hasNext = lightboxIndex < lightboxSource.length - 1;
  const navBtns = `
    ${hasPrev ? `<button type="button" class="lightbox-nav prev" onclick="stepLightbox(-1)" aria-label="Previous item">‹</button>` : ''}
    ${hasNext ? `<button type="button" class="lightbox-nav next" onclick="stepLightbox(1)" aria-label="Next item">›</button>` : ''}
  `;

  if (mime.startsWith('image/')) {
    box.innerHTML = `<div class="preview-media-wrap" id="lbSwipeWrap">${navBtns}<img src="${url}" alt="${esc(item.name)}" /></div>`;
    attachLightboxSwipe();
  } else if (mime.startsWith('video/')) {
    box.innerHTML = `<div class="preview-media-wrap">${navBtns}<video controls autoplay playsinline src="${url}"></video></div>`;
  } else if (mime.startsWith('audio/')) {
    box.innerHTML = `<audio controls src="${url}" style="width:100%"></audio>`;
  } else if (mime === 'application/pdf') {
    box.innerHTML = `<div class="preview-media-wrap"><iframe src="${url}" style="height:68dvh;border:none;"></iframe></div>`;
  } else if (mime.startsWith('text/') || mime.includes('json') || mime.includes('xml')) {
    box.innerHTML = `<pre>Loading preview…</pre>`;
    openModal('previewModal');
    const targetId = item.id;
    try {
      const res = await fetch(url, { credentials: 'same-origin' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const txt = await res.text();
      if (document.getElementById('previewModal').classList.contains('hidden')) return;
      if (lightboxSource[lightboxIndex] && lightboxSource[lightboxIndex].id !== targetId) return;
      box.innerHTML = `<pre>${esc(txt.slice(0, 80000))}</pre>`;
    } catch (e) {
      if (!document.getElementById('previewModal').classList.contains('hidden')) {
        box.innerHTML = `<pre>Unable to load preview (${esc(e.message || 'error')})</pre>`;
      }
    }
    return;
  } else {
    box.innerHTML = `<div class="empty-state">
      <div class="empty-icon">${iconSvg('file', 'ic ic-lg')}</div>
      <strong>No inline preview</strong>
      <span>${esc(mime || 'Binary file')}</span>
      <a class="btn primary" href="${url}?download=true">${iconSvg('download', 'ic ic-sm')} Download File</a>
    </div>`;
  }
  openModal('previewModal');
}

function attachLightboxSwipe() {
  const wrap = document.getElementById('lbSwipeWrap');
  if (!wrap) return;
  let startX = 0;
  wrap.addEventListener('touchstart', (e) => { startX = e.touches[0].clientX; }, { passive: true });
  wrap.addEventListener('touchend', (e) => {
    const dx = e.changedTouches[0].clientX - startX;
    if (Math.abs(dx) > 55) stepLightbox(dx < 0 ? 1 : -1);
  }, { passive: true });
}

function stepLightbox(delta) {
  const next = lightboxIndex + delta;
  if (next >= 0 && next < lightboxSource.length) {
    lightboxIndex = next;
    renderLightboxItem();
  }
}

function closePreview() {
  document.getElementById('previewContent').innerHTML = '';
  closeModal('previewModal');
  lightboxIndex = -1;
}

async function deleteFromLightbox(id, name) {
  closePreview();
  const ok = await confirmModal({
    title: 'Move to Trash?',
    message: `Move "${name}" to Drive Trash? You can restore or permanently delete it there.`,
    confirmText: 'Move to Trash',
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/files/${encodeURIComponent(id)}/trash?trashed=true`, { method: 'POST' });
    toast('Moved to trash', 'ok');
    if (currentTab === 'photos') { loadAlbums(); loadPhotos(); }
    else refreshCurrentDriveView();
    loadOverview();
  } catch (e) { toast(e.message, 'danger'); }
}

async function removeItemFromAlbum(albumId, fileId) {
  closePreview();
  try {
    await api(`/api/photos/albums/${encodeURIComponent(albumId)}/items/${encodeURIComponent(fileId)}`, { method: 'DELETE' });
    toast('Removed from album', 'ok');
    loadAlbums();
    loadPhotos();
  } catch (e) { toast(e.message, 'danger'); }
}

// ============================================================================
// PHOTOS
// ============================================================================

async function loadAlbums() {
  try {
    const d = await api('/api/photos/albums');
    currentAlbums = d.albums || [];
    const delBtn = document.getElementById('deleteAlbumBtn');
    if (delBtn) delBtn.classList.toggle('hidden', !currentSelectedAlbum);
    const box = document.getElementById('albumChips');
    box.innerHTML = `<button type="button" class="chip ${currentSelectedAlbum === '' ? 'active' : ''}" onclick="selectAlbum('')">All Media</button>`
      + currentAlbums.map((a) => `<button type="button" class="chip ${currentSelectedAlbum === a.id ? 'active' : ''}" onclick="selectAlbum('${escJs(a.id)}')">${esc(a.name)} <span class="muted tnum">(${a.item_count})</span></button>`).join('');
  } catch (_) {}
}

async function deleteSelectedAlbum() {
  const alb = currentAlbums.find((a) => a.id === currentSelectedAlbum);
  if (!alb) return;
  const ok = await confirmModal({
    title: 'Delete Album?',
    message: `Delete album "${alb.name}"? Your photos and videos will remain safe in Drive and Photos.`,
    confirmText: 'Delete Album',
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/photos/albums/${encodeURIComponent(alb.id)}`, { method: 'DELETE' });
    toast(`Deleted album "${alb.name}"`, 'ok');
    currentSelectedAlbum = '';
    loadAlbums();
    loadPhotos();
  } catch (e) { toast(e.message, 'danger'); }
}

function selectAlbum(id) {
  currentSelectedAlbum = id;
  loadAlbums();
  loadPhotos();
}

async function openNewAlbumModal() {
  const res = await openFormModal({
    title: 'New Album',
    fields: [
      { name: 'name', label: 'Album name', placeholder: 'e.g. Trips 2026', required: true },
      { name: 'desc', label: 'Description (optional)', placeholder: 'Memories from…' },
    ],
    submitText: 'Create',
  });
  if (!res || !res.name.trim()) return;
  try {
    await api('/api/photos/albums', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: res.name.trim(), description: res.desc || '' }),
    });
    toast(`Created album "${res.name.trim()}"`, 'ok');
    loadAlbums();
  } catch (e) { toast(e.message, 'danger'); }
}

async function promptAddToAlbum(fileId) {
  if (!currentAlbums.length) return toast('Create an album first', 'warn');
  const res = await openFormModal({
    title: 'Add to Album',
    fields: [{
      name: 'album_id',
      label: 'Album',
      type: 'select',
      value: currentAlbums[0].id,
      options: currentAlbums.map((a) => ({ value: a.id, label: a.name })),
    }],
    submitText: 'Add',
  });
  if (!res) return;
  try {
    await api(`/api/photos/albums/${encodeURIComponent(res.album_id)}/items`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ file_id: fileId }),
    });
    toast('Added to album', 'ok');
    loadAlbums();
  } catch (e) { toast(e.message, 'danger'); }
}

async function loadPhotos() {
  const box = document.getElementById('photosContainer');
  try {
    const q = document.getElementById('photoSearchIn').value.trim();
    const d = await api(`/api/photos/timeline?search=${encodeURIComponent(q)}&album_id=${encodeURIComponent(currentSelectedAlbum)}`);
    currentPhotoItems = d.items || [];
    if (!currentPhotoItems.length) {
      box.innerHTML = `<div class="empty-state">
        <div class="empty-icon">${iconSvg('image', 'ic ic-lg')}</div>
        <strong>No photos or videos yet</strong>
        <span>Tap Backup for hash-deduplicated uploads or scan storage to index existing media.</span>
      </div>`;
      return;
    }
    const groups = {};
    for (const it of currentPhotoItems) {
      (groups[it.date_group] = groups[it.date_group] || []).push(it);
    }
    const densCls = prefs.photo_density === 'compact' ? 'compact' : (prefs.photo_density === 'spacious' ? 'spacious' : '');
    box.innerHTML = Object.entries(groups).map(([day, list]) => `
      <div class="photo-group-hdr">
        <span class="photo-group-title">${esc(fmtDayHeading(day))}</span>
        <span class="muted tnum" style="font-size:12px;">${list.length}</span>
      </div>
      <div class="photo-grid ${densCls}">${list.map((p) => `
        <button type="button" class="photo-tile" onclick="openPhotoLightbox('${escJs(p.id)}')" aria-label="View ${esc(p.name)}">
          <img loading="lazy" src="/api/photos/${esc(p.id)}/thumb" alt="${esc(p.name)}" />
          ${p.is_video ? `<span class="photo-tag">${iconSvg('play', 'ic ic-xs')} VIDEO</span>` : ''}
          <div class="photo-tile-overlay"><span class="truncate">${esc(p.name)}</span></div>
        </button>`).join('')}
      </div>`).join('');
  } catch (e) {
    box.innerHTML = `<div class="empty-state">
      <div class="empty-icon">${iconSvg('alert', 'ic ic-lg')}</div>
      <strong>Could not load photos</strong>
      <span>${esc(e.message)}</span>
      <button type="button" class="sm" onclick="loadPhotos()">Retry</button>
    </div>`;
  }
}

async function sha256Hex(file) {
  if (!window.crypto || !window.crypto.subtle) return null;
  const buf = await file.arrayBuffer();
  const hashBuf = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(hashBuf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function backupPhotos(files) {
  const wrap = document.getElementById('backupStatusWrap');
  const statusEl = document.getElementById('backupStatus');
  const pctEl = document.getElementById('backupPct');
  const barEl = document.getElementById('backupBar');
  const arr = Array.from(files);
  if (!arr.length) return;
  wrap.classList.remove('hidden');
  barEl.style.width = '5%';
  pctEl.textContent = '5%';
  try {
    let pending = arr.map((f) => ({ file: f, sha: null }));
    // Only pre-hash files <= 32 MiB on client to avoid mobile browser OOM on huge videos
    if (window.crypto && window.crypto.subtle && window.isSecureContext) {
      statusEl.textContent = `Checking ${arr.length} item${arr.length === 1 ? '' : 's'} for duplicates…`;
      const small = [];
      const large = [];
      for (const f of arr) {
        if (f.size <= 32 * 1024 * 1024) small.push({ file: f, sha: await sha256Hex(f) });
        else large.push({ file: f, sha: null });
      }
      if (small.length) {
        const chk = await api('/api/photos/check-hashes', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ sha256_list: small.map((x) => x.sha).filter(Boolean) }),
        });
        const existing = new Set(chk.existing || []);
        const newSmall = small.filter((x) => !existing.has(x.sha));
        pending = newSmall.concat(large);
        statusEl.textContent = `${small.length - newSmall.length} already backed up · uploading ${pending.length} new`;
      } else {
        pending = large;
      }
    } else {
      statusEl.textContent = `Uploading ${pending.length} items…`;
    }
    if (window.AlphaUpload) {
      initUploadEngineOnce();
      const targetAlbum = currentSelectedAlbum;
      let done = 0;
      for (const item of pending) {
        const dt = new Date(item.file.lastModified || Date.now());
        const dir = `/Photos/${dt.getFullYear()}/${String(dt.getMonth() + 1).padStart(2, '0')}`;
        await window.AlphaUpload.enqueue([item.file], {
          dirPath: dir,
          volumeId: 'auto',
          visibility: 'shared',
          targetKind: 'drive',
          onComplete: async (res) => {
            const fid = res && res.file && res.file.id;
            if (targetAlbum && fid) {
              await api(`/api/photos/albums/${encodeURIComponent(targetAlbum)}/items`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ file_id: fid }),
              }).catch(() => {});
            }
            done++;
            const pct = Math.round((done / Math.max(1, pending.length)) * 100);
            barEl.style.width = `${pct}%`;
            pctEl.textContent = `${pct}%`;
            statusEl.textContent = `Backed up ${done} of ${pending.length}`;
            if (done >= pending.length) {
              toast(`Backed up ${pending.length} new items`, 'ok');
              loadAlbums();
              loadPhotos();
              loadOverview();
              setTimeout(() => wrap.classList.add('hidden'), 2600);
            }
          },
        });
      }
      if (!pending.length) {
        barEl.style.width = '100%';
        pctEl.textContent = '100%';
        toast('All photos already backed up', 'ok');
        setTimeout(() => wrap.classList.add('hidden'), 2000);
      }
      return;
    }
    let done = 0;
    for (const item of pending) {
      const dt = new Date(item.file.lastModified || Date.now());
      const dir = `/Photos/${dt.getFullYear()}/${String(dt.getMonth() + 1).padStart(2, '0')}`;
      const rec = await uploadSingleOrChunked(item.file, dir, 'auto');
      if (currentSelectedAlbum && rec && rec.id) {
        await api(`/api/photos/albums/${encodeURIComponent(currentSelectedAlbum)}/items`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ file_id: rec.id }),
        }).catch(() => {});
      }
      done++;
      const pct = Math.round((done / Math.max(1, pending.length)) * 100);
      barEl.style.width = `${pct}%`;
      pctEl.textContent = `${pct}%`;
      statusEl.textContent = `Backed up ${done} of ${pending.length}`;
    }
    barEl.style.width = '100%';
    pctEl.textContent = '100%';
    toast(pending.length ? `Backed up ${pending.length} new items` : 'All photos already backed up', 'ok');
    loadAlbums();
    loadPhotos();
    loadOverview();
    setTimeout(() => wrap.classList.add('hidden'), 2600);
  } catch (e) {
    statusEl.textContent = `Backup failed: ${e.message}`;
    toast(`Backup failed: ${e.message}`, 'danger');
  }
}

// ============================================================================
// LIVE CAM / CCTV (LIVE VIEW, CONTROLS, EVENTS, REMOTE CLIPS & BACKUPS)
// ============================================================================

async function loadCameras(refresh = true) {
  const status = document.getElementById('camBackupStatus');
  const actions = document.getElementById('camBackupActions');
  const hint = document.getElementById('camSetupHint');
  const mainPanel = document.getElementById('camMainPanel');
  const telemCard = document.getElementById('camTelemetryCard');
  const ctrlCard = document.getElementById('camControlsCard');
  const evCard = document.getElementById('camEventsCard');
  const remoteCard = document.getElementById('camRemoteRecsCard');
  const isAdmin = currentUser?.role === 'admin';
  actions?.classList.toggle('hidden', !isAdmin);
  ctrlCard?.classList.toggle('hidden', !isAdmin);
  if (!currentUser) {
    actions?.classList.add('hidden');
    mainPanel?.classList.add('hidden');
    telemCard?.classList.add('hidden');
    ctrlCard?.classList.add('hidden');
    evCard?.classList.add('hidden');
    remoteCard?.classList.add('hidden');
    hint?.classList.add('hidden');
    document.getElementById('camRecsBox').replaceChildren();
    document.getElementById('camOnlineBadge').textContent = 'AUTH';
    document.getElementById('camOnlineBadge').className = 'badge warn';
    if (status) status.textContent = 'Sign in to view Alpha Cam live feed and recordings.';
    return;
  }
  try {
    const qs = refresh ? '?refresh=true' : '';
    const { cameras } = await api(`/api/cctv/cameras${qs}`);
    cameraBackupSources = cameras || [];
    const select = document.getElementById('camSelect');
    select.innerHTML = cameraBackupSources.map((c) => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('');
    const nextId = cameraBackupSources.find((c) => c.id === currentCamId)?.id || cameraBackupSources[0]?.id || '';
    const hasCam = !!nextId;
    hint?.classList.toggle('hidden', hasCam);
    mainPanel?.classList.toggle('hidden', !hasCam);
    telemCard?.classList.toggle('hidden', !hasCam);
    ctrlCard?.classList.toggle('hidden', !hasCam);
    evCard?.classList.toggle('hidden', !hasCam);
    remoteCard?.classList.toggle('hidden', !hasCam);
    actions?.classList.toggle('hidden', !hasCam);
    if (!hasCam) {
      document.getElementById('camOnlineBadge').textContent = 'NONE';
      document.getElementById('camOnlineBadge').className = 'badge';
      document.getElementById('camRecsBox').replaceChildren();
      return;
    }
    const camChanged = nextId !== currentCamId;
    currentCamId = nextId;
    select.value = currentCamId;
    const cam = cameraBackupSources.find((c) => c.id === currentCamId);
    renderCameraState(cam);
    if (camChanged) stopLiveCctv(false);
    loadCamEvents();
    loadRemoteCamRecordings();
    loadCamRecordings();
    if (cctvTimer) clearInterval(cctvTimer);
    cctvTimer = setInterval(async () => {
      if (currentTab !== 'cctv' || !currentCamId || document.hidden) return;
      try {
        const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/status`);
        const src = cameraBackupSources.find((c) => c.id === currentCamId);
        if (src) {
          src.online = res.online ? 1 : 0;
          if (res.status) src.status = res.status;
          renderCameraState(src);
        }
      } catch (_) {}
    }, 3500);
  } catch (e) {
    if (status) status.textContent = e.message;
  }
}

function selectCamera(id) {
  if (id === currentCamId) return;
  stopLiveCctv(false);
  currentCamId = id;
  const cam = cameraBackupSources.find((c) => c.id === id);
  if (cam) renderCameraState(cam);
  loadCamEvents();
  loadRemoteCamRecordings();
  loadCamRecordings();
}

function refreshAllCameraData() {
  loadCameras(true);
}

function renderCameraState(cam) {
  if (!cam) return;
  const st = cam.status || {};
  lastCamStatus = st;
  const isOnline = cam.online === 1;
  const isLive = isOnline && !!st.streaming;

  document.getElementById('camCredentialsButton').disabled = !cam.configured;
  document.getElementById('camRetentionButton').disabled = !cam.configured;
  document.getElementById('camPairButton').disabled = !cam.configured || !cam.has_credentials;
  document.getElementById('camBackupButton').disabled = !cam.configured || !cam.has_credentials;

  const badge = document.getElementById('camOnlineBadge');
  badge.textContent = !cam.configured ? 'DISABLED' : isOnline ? (isLive ? 'LIVE' : (st.cameraState || 'ONLINE')) : (cam.has_credentials ? 'OFFLINE' : 'NEEDS AUTH');
  badge.className = `badge ${isOnline ? (isLive ? 'ok' : 'warn') : 'danger'}`;

  const tamperBadge = document.getElementById('camTamperBadge');
  if (tamperBadge) {
    tamperBadge.classList.toggle('hidden', !st.tamperAlert);
    if (st.tamperAlert) tamperBadge.textContent = `TAMPER: ${st.tamperAlert}`;
  }

  const hudLive = document.getElementById('cctvHudLive');
  if (hudLive) {
    hudLive.className = `hud-pill ${isLive ? 'live' : ''}`;
    hudLive.innerHTML = `<span class="status-dot"></span> ${isLive ? 'LIVE' : (isOnline ? 'STANDBY' : 'OFFLINE')}`;
  }
  const hudStats = document.getElementById('cctvHudStats');
  if (hudStats) {
    hudStats.textContent = isOnline ? `${st.width || '?'}×${st.height || '?'} · ${st.liveFps || 0}fps · ${Number(st.digitalZoom || 1).toFixed(1)}×` : '--';
  }
  const isRecNow = !!cam.live_recording || !!st.cloudLiveRecording || !!st.manualRecording;
  const recDur = st.cloudLiveDurationSec ?? st.recordingDurationSec ?? 0;
  const recHud = document.getElementById('cctvRecHud');
  if (recHud) {
    recHud.classList.toggle('hidden', !isRecNow);
    const mm = String(Math.floor(recDur / 60)).padStart(2, '0');
    const ss = String(recDur % 60).padStart(2, '0');
    recHud.textContent = `● REC ${mm}:${ss}`;
  }
  const recBtn = document.getElementById('cctvRecordBtn');
  if (recBtn) {
    recBtn.dataset.recording = isRecNow ? '1' : '';
    recBtn.textContent = isRecNow ? '■ Stop Rec' : '● Record';
    recBtn.style.background = isRecNow ? 'var(--danger)' : '';
    recBtn.style.color = isRecNow ? '#fff' : 'var(--danger-text)';
  }
  const delSel = document.getElementById('camDeliverySel');
  const effDel = st.recordingDelivery || cam.delivery_mode || 'save_and_upload';
  if (delSel && document.activeElement !== delSel) delSel.value = effDel;
  const telem = document.getElementById('camTelemetry');
  if (telem) {
    const qNote = st.pendingUploads > 0 ? ` · Q:${st.pendingUploads}` : '';
    const spsNote = isLive && st.spsPpsReady === false ? ' · NO SPS/PPS!' : '';
    telem.textContent = isOnline
      ? `${st.cameraName || cam.name} · ${st.liveBitrateKbps || 0} kbps · Bat ${st.batteryPct ?? '--'}% · ${st.batteryTempC ?? '--'}°C${qNote}${spsNote}`
      : (!cam.configured ? 'Source disabled in config' : !cam.has_credentials ? 'Save camera credentials to connect' : 'Camera offline');
  }

  const deg = Number(st.rotationDegrees || 0);
  const rot = `rotate(${deg}deg)`;
  const img = document.getElementById('cctvImg');
  const vid = document.getElementById('cctvRtcVideo');
  const ply = document.getElementById('camPlayerVideo');
  if (img) img.style.transform = rot;
  if (vid) vid.style.transform = rot;
  if (ply) ply.style.transform = rot;
  const rotBtn = document.getElementById('cctvRotateBtn');
  if (rotBtn) rotBtn.textContent = `↻ Rotate ${deg}°`;

  const setText = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  setText('camKpiFps', isOnline ? `${st.liveFps || 0} fps / ${st.liveBitrateKbps || 0} kbps (drop ${st.droppedFrames || 0})` : '--');
  setText('camKpiRtc', isOnline ? `${st.webrtcClients || 0} clients · ${st.webrtcRttMs || 0} ms · ${st.webrtcLossPct || 0}% loss` : '--');
  setText('camKpiBat', isOnline ? `${st.batteryPct ?? '--'}%${st.charging ? ' ⚡' : ''} · ${st.batteryTempC ?? '--'}°C [${st.thermalState || '--'}]` : '--');
  setText('camKpiRam', isOnline ? `${st.appCpuPct ?? '--'}% CPU · ${st.appRamMb ?? '--'} MB app` : '--');
  const aiLabels = Array.isArray(st.aiDetections) && st.aiDetections.length
    ? st.aiDetections.map((d) => `${d.label} (${Math.round((d.confidence || 0) * 100)}%)`).join(', ')
    : (st.motionDetected ? 'MOTION' : (st.edgeAiEnabled ? (st.edgeAiStatus || 'Monitoring') : 'Clear'));
  setText('camKpiAi', isOnline ? aiLabels : '--');
  setText('camKpiStor', isOnline ? `Int ${st.internalFreeMb ?? '--'} MB${st.sdAvailable ? ` · SD ${st.sdFreeMb ?? '--'} MB` : ''}` : '--');

  document.getElementById('cctvTorchBtn')?.classList.toggle('cctv-btn-active', !!st.torchEnabled);
  document.getElementById('cctvNightBtn')?.classList.toggle('cctv-btn-active', !!st.nightMode);

  const profSel = document.getElementById('camProfileSel');
  if (profSel && st.profile && document.activeElement !== profSel) profSel.value = st.profile;
  const rotSel = document.getElementById('camRotSel');
  if (rotSel && st.rotationDegrees !== undefined && document.activeElement !== rotSel) rotSel.value = String(st.rotationDegrees);
  const zoomRng = document.getElementById('camZoomRng');
  if (zoomRng && st.digitalZoom !== undefined && document.activeElement !== zoomRng) {
    zoomRng.value = String(st.digitalZoom);
    setText('camZoomVal', `${Number(st.digitalZoom).toFixed(1)}×`);
  }
  const expRng = document.getElementById('camExpRng');
  if (expRng && st.exposureComp !== undefined && document.activeElement !== expRng) {
    expRng.value = String(st.exposureComp);
    setText('camExpVal', String(st.exposureComp));
  }
  const brIn = document.getElementById('camBitrateIn');
  if (brIn && st.targetBitrateKbps && document.activeElement !== brIn) brIn.value = String(st.targetBitrateKbps);
  const wIn = document.getElementById('camWidthIn');
  if (wIn && st.width && document.activeElement !== wIn) wIn.value = String(st.width);
  const hIn = document.getElementById('camHeightIn');
  if (hIn && st.height && document.activeElement !== hIn) hIn.value = String(st.height);
  const fpsIn = document.getElementById('camFpsIn');
  if (fpsIn && st.targetFps && document.activeElement !== fpsIn) fpsIn.value = String(st.targetFps);
  const rtspEl = document.getElementById('camRtspLine');
  const rtspUrl = st.rtspUrl || cam.rtsp_url || '';
  if (rtspEl) rtspEl.textContent = rtspUrl ? `RTSP: ${rtspUrl}` : '';
  const qIn = document.getElementById('camQualityIn');
  if (qIn && st.mjpegQuality && document.activeElement !== qIn) qIn.value = String(st.mjpegQuality);
  const setChk = (id, val) => { const el = document.getElementById(id); if (el && document.activeElement !== el) el.checked = !!val; };
  setChk('camAdaptiveChk', st.adaptiveBitrate);
  setChk('camMotionChk', st.motionEnabled);
  setChk('camTamperChk', st.tamperEnabled);
  const sensRng = document.getElementById('camSensRng');
  if (sensRng && st.motionSensitivity !== undefined && document.activeElement !== sensRng) {
    sensRng.value = String(st.motionSensitivity);
    setText('camSensVal', String(st.motionSensitivity));
  }
  setChk('camEdgeAiChk', st.edgeAiEnabled);
  setChk('camAudioChk', st.audioEnabled);
  setChk('camTwoWayChk', st.twoWayAudioEnabled);
  const recSel = document.getElementById('camRecModeSel');
  if (recSel && st.recordingMode && document.activeElement !== recSel) recSel.value = st.recordingMode;

  const status = document.getElementById('camBackupStatus');
  if (status && !status.dataset.busy) {
    status.textContent = !cam.configured
      ? 'This source is disabled. Existing backups remain available.'
      : !cam.has_credentials ? 'Save the camera credentials to connect and enable backups.' : '';
  }
}

function setProtoBadge(label, cls = 'badge ok') {
  const b = document.getElementById('camProtoBadge');
  if (!b) return;
  if (!label) { b.classList.add('hidden'); return; }
  b.classList.remove('hidden');
  b.className = cls;
  b.textContent = label;
}

async function startLiveCctv() {
  if (!currentCamId) return;
  const btn = document.getElementById('cctvStartBtn');
  if (btn) btn.disabled = true;
  try {
    if (!lastCamStatus || !lastCamStatus.streaming) {
      await api(`/api/cctv/${encodeURIComponent(currentCamId)}/control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'start' }),
      }).catch(() => {});
      await new Promise((r) => setTimeout(r, 800));
    }
    if (cctvUseWebRtc && window.RTCPeerConnection) {
      try {
        await startCctvWebRtc();
        return;
      } catch (_) {
        toast('WebRTC unavailable — falling back to MJPEG', 'warn');
      }
    }
    startCctvMjpeg();
  } finally {
    if (btn) btn.disabled = false;
  }
}

function startCctvMjpeg() {
  stopCctvWebRtc();
  const img = document.getElementById('cctvImg');
  const vid = document.getElementById('cctvRtcVideo');
  const ph = document.getElementById('cctvPlaceholder');
  if (vid) { vid.classList.add('hidden'); vid.srcObject = null; }
  if (img) {
    img.classList.remove('hidden');
    img.src = `/api/cctv/${encodeURIComponent(currentCamId)}/stream?t=${Date.now()}`;
  }
  if (ph) ph.classList.add('hidden');
  setProtoBadge('MJPEG', 'badge warn');
}

async function startCctvWebRtc() {
  stopCctvWebRtc();
  const camId = currentCamId;
  const img = document.getElementById('cctvImg');
  const vid = document.getElementById('cctvRtcVideo');
  const ph = document.getElementById('cctvPlaceholder');
  if (img) { img.classList.add('hidden'); img.removeAttribute('src'); }
  if (vid) vid.classList.remove('hidden');
  if (ph) ph.classList.add('hidden');
  setProtoBadge('WebRTC…', 'badge warn');

  const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
  cctvPc = pc;
  const pendingIce = [];
  let sessionReady = false;
  const sendIce = (c) => {
    if (!c || !c.candidate) return;
    api(`/api/cctv/${encodeURIComponent(camId)}/webrtc/ice`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sessionId: cctvRtcSessionId,
        candidate: c.candidate,
        sdpMid: c.sdpMid || '',
        sdpMLineIndex: c.sdpMLineIndex || 0,
      }),
    }).catch(() => {});
  };
  pc.onicecandidate = (ev) => {
    if (cctvPc !== pc || !ev.candidate) return;
    if (sessionReady && cctvRtcSessionId) sendIce(ev.candidate);
    else pendingIce.push(ev.candidate);
  };
  pc.addTransceiver('video', { direction: 'recvonly' });
  pc.addTransceiver('audio', { direction: 'recvonly' });
  pc.ontrack = (ev) => {
    if (vid && vid.srcObject !== ev.streams[0]) {
      vid.srcObject = ev.streams[0];
      vid.play().catch(() => {});
    }
  };
  pc.oniceconnectionstatechange = () => {
    if (cctvPc !== pc) return;
    setProtoBadge(`WebRTC: ${pc.iceConnectionState}`, pc.iceConnectionState === 'connected' ? 'badge ok' : 'badge warn');
    if (pc.iceConnectionState === 'failed' || pc.iceConnectionState === 'disconnected') {
      startCctvMjpeg();
    }
  };
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  const ans = await api(`/api/cctv/${encodeURIComponent(camId)}/webrtc/offer`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sdp: offer.sdp, type: offer.type }),
  });
  if (cctvPc !== pc) {
    if (ans.sessionId) {
      api(`/api/cctv/${encodeURIComponent(camId)}/webrtc/session?id=${encodeURIComponent(ans.sessionId)}`, { method: 'DELETE' }).catch(() => {});
    }
    return;
  }
  cctvRtcSessionId = ans.sessionId || null;
  await pc.setRemoteDescription({ type: ans.type, sdp: ans.sdp });
  sessionReady = true;
  while (pendingIce.length) sendIce(pendingIce.shift());
  for (const c of (ans.candidates || [])) {
    await pc.addIceCandidate(c).catch(() => {});
  }
}

function stopCctvWebRtc() {
  if (cctvRtcSessionId && currentCamId) {
    const sid = cctvRtcSessionId;
    const camId = currentCamId;
    api(`/api/cctv/${encodeURIComponent(camId)}/webrtc/session?id=${encodeURIComponent(sid)}`, { method: 'DELETE' }).catch(() => {});
  }
  cctvRtcSessionId = null;
  if (cctvPc) {
    try { cctvPc.close(); } catch (_) {}
    cctvPc = null;
  }
}

function stopLiveCctv(stopCamera = false) {
  stopCctvTalk();
  stopCctvWebRtc();
  const img = document.getElementById('cctvImg');
  const vid = document.getElementById('cctvRtcVideo');
  const ph = document.getElementById('cctvPlaceholder');
  if (img) { img.removeAttribute('src'); img.classList.add('hidden'); }
  if (vid) { vid.srcObject = null; vid.classList.add('hidden'); }
  if (ph) ph.classList.remove('hidden');
  setProtoBadge('');
  if (stopCamera && currentCamId) camControl('stop');
}

function toggleCctvAudio() {
  const vid = document.getElementById('cctvRtcVideo');
  const btn = document.getElementById('cctvMuteBtn');
  if (!vid) return;
  vid.muted = !vid.muted;
  if (btn) btn.textContent = vid.muted ? 'Unmute' : 'Mute';
}

function stopCctvTalk() {
  if (cctvTalkProc) { try { cctvTalkProc.disconnect(); } catch (_) {} cctvTalkProc = null; }
  if (cctvTalkStream) { try { cctvTalkStream.getTracks().forEach((t) => t.stop()); } catch (_) {} cctvTalkStream = null; }
  if (cctvTalkCtx) { try { cctvTalkCtx.close(); } catch (_) {} cctvTalkCtx = null; }
  if (cctvTalkWs) { try { cctvTalkWs.close(); } catch (_) {} cctvTalkWs = null; }
  const btn = document.getElementById('cctvTalkBtn');
  if (btn) { btn.textContent = 'Talk'; btn.classList.remove('cctv-btn-active'); }
}

async function toggleCctvTalk() {
  if (cctvTalkWs) {
    stopCctvTalk();
    return;
  }
  if (!currentCamId) return;
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    toast('Microphone requires HTTPS (tailscale serve) or localhost', 'warn');
    return;
  }
  const btn = document.getElementById('cctvTalkBtn');
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    cctvTalkStream = stream;
    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    const ws = new WebSocket(`${proto}${location.host}/api/cctv/${encodeURIComponent(currentCamId)}/talk`);
    ws.binaryType = 'arraybuffer';
    cctvTalkWs = ws;
    ws.onopen = () => {
      if (btn) { btn.textContent = 'Talking…'; btn.classList.add('cctv-btn-active'); }
    };
    ws.onerror = () => { toast('Two-way talk connection failed', 'danger'); stopCctvTalk(); };
    ws.onclose = () => { stopCctvTalk(); };
    const ctx = new (window.AudioContext || window.webkitAudioContext)({ sampleRate: 16000 });
    cctvTalkCtx = ctx;
    const src = ctx.createMediaStreamSource(stream);
    const proc = ctx.createScriptProcessor(1024, 1, 1);
    cctvTalkProc = proc;
    proc.onaudioprocess = (e) => {
      if (!cctvTalkWs || cctvTalkWs.readyState !== 1) return;
      const f32 = e.inputBuffer.getChannelData(0);
      const pcm = new Int16Array(f32.length);
      for (let i = 0; i < f32.length; i++) {
        const s = Math.max(-1, Math.min(1, f32[i]));
        pcm[i] = s < 0 ? s * 0x8000 : s * 0x7FFF;
      }
      cctvTalkWs.send(pcm.buffer);
    };
    src.connect(proc);
    proc.connect(ctx.destination);
  } catch (e) {
    stopCctvTalk();
    toast(`Mic unavailable: ${e.message || e}`, 'danger');
  }
}

function applyCamCustomRes() {
  const width = parseInt(document.getElementById('camWidthIn')?.value || '', 10);
  const height = parseInt(document.getElementById('camHeightIn')?.value || '', 10);
  const fps = parseInt(document.getElementById('camFpsIn')?.value || '', 10);
  const payload = {};
  if (!Number.isNaN(width) && !Number.isNaN(height)) {
    payload.width = Math.min(1920, Math.max(176, width));
    payload.height = Math.min(1080, Math.max(144, height));
  }
  if (!Number.isNaN(fps)) payload.fps = Math.min(30, Math.max(1, fps));
  if (Object.keys(payload).length) {
    camControl('set_params', payload);
    toast('Resolution/FPS updated', 'ok');
  }
}

function copyCamRtspUrl() {
  const cam = cameraBackupSources.find((c) => c.id === currentCamId);
  const url = (lastCamStatus && lastCamStatus.rtspUrl) || cam?.rtsp_url || '';
  if (!url) { toast('No RTSP URL available', 'warn'); return; }
  navigator.clipboard?.writeText(url).then(() => toast('RTSP URL copied', 'ok')).catch(() => toast(url, 'ok'));
}

async function openCamZonesModal() {
  if (!currentCamId) return;
  const current = JSON.stringify((lastCamStatus && lastCamStatus.roiZones) || [], null, 2);
  const res = await openFormModal({
    title: 'Motion ROI Zones (JSON Array)',
    fields: [
      { name: 'zones', label: 'Zones JSON (e.g. [{"x1":0,"y1":0,"x2":1,"y2":1}])', value: current, required: true },
    ],
    submitText: 'Save Zones',
  });
  if (!res) return;
  try {
    const parsed = JSON.parse(res.zones);
    if (!Array.isArray(parsed)) throw new Error('Must be a JSON array');
    await camControl('set_zones', { zones: parsed });
    toast('ROI zones updated', 'ok');
  } catch (e) {
    toast(`Invalid zones JSON: ${e.message}`, 'danger');
  }
}

async function openCamSyncUrlModal() {
  if (!currentCamId) return;
  const res = await openFormModal({
    title: 'Phone Auto-Sync URL',
    fields: [
      { name: 'url', label: 'NVR Sync URL (optional)', value: '' },
    ],
    submitText: 'Save',
  });
  if (!res) return;
  await camControl('set_recording', { mode: (lastCamStatus && lastCamStatus.recordingMode) || 'off', nvrSyncUrl: res.url || '' });
  toast('Phone sync URL updated', 'ok');
}

function toggleCctvTransport() {
  cctvUseWebRtc = !cctvUseWebRtc;
  const btn = document.getElementById('cctvModeBtn');
  if (btn) btn.textContent = cctvUseWebRtc ? 'Mode: WebRTC' : 'Mode: MJPEG';
  const img = document.getElementById('cctvImg');
  if (cctvPc || (img && img.getAttribute('src'))) {
    startLiveCctv();
  }
}

function snapCctv() {
  if (!currentCamId) return;
  stopCctvWebRtc();
  const img = document.getElementById('cctvImg');
  const vid = document.getElementById('cctvRtcVideo');
  const ph = document.getElementById('cctvPlaceholder');
  if (vid) { vid.srcObject = null; vid.classList.add('hidden'); }
  if (img) {
    img.classList.remove('hidden');
    img.src = `/api/cctv/${encodeURIComponent(currentCamId)}/snapshot?t=${Date.now()}`;
  }
  if (ph) ph.classList.add('hidden');
  setProtoBadge('SNAPSHOT', 'badge');
}

function toggleCctvFullscreen() {
  const stage = document.getElementById('cctvStage');
  if (!stage) return;
  if (!document.fullscreenElement && stage.requestFullscreen) stage.requestFullscreen().catch(() => {});
  else if (document.exitFullscreen) document.exitFullscreen().catch(() => {});
}

async function camControl(action, extra = {}) {
  if (!currentCamId) return;
  try {
    const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/control`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, ...extra }),
    });
    const src = cameraBackupSources.find((c) => c.id === currentCamId);
    if (src && (res.cameraState || res.streaming !== undefined)) {
      src.online = 1;
      src.status = res;
      renderCameraState(src);
    }
  } catch (e) { toast(e.message, 'danger'); }
}

function applyCamEncodeParams() {
  const br = parseInt(document.getElementById('camBitrateIn')?.value || '', 10);
  const q = parseInt(document.getElementById('camQualityIn')?.value || '', 10);
  const payload = {};
  if (!Number.isNaN(br)) payload.bitrateKbps = Math.min(4000, Math.max(100, br));
  if (!Number.isNaN(q)) payload.mjpegQuality = Math.min(95, Math.max(20, q));
  if (Object.keys(payload).length) {
    camControl('set_params', payload);
    toast('Encoding settings updated', 'ok');
  }
}

function saveCamMotion() {
  camControl('set_motion', {
    enabled: !!document.getElementById('camMotionChk')?.checked,
    sensitivity: parseInt(document.getElementById('camSensRng')?.value || '50', 10),
    tamperEnabled: !!document.getElementById('camTamperChk')?.checked,
  });
}

function saveCamAudio() {
  camControl('set_audio', {
    enabled: !!document.getElementById('camAudioChk')?.checked,
    twoWayEnabled: !!document.getElementById('camTwoWayChk')?.checked,
  });
}

async function openCamWebRtcModal() {
  if (!currentCamId) return;
  const st = lastCamStatus || {};
  const res = await openFormModal({
    title: 'Alpha Cam WebRTC Settings',
    fields: [
      { name: 'enabled', label: 'Enable WebRTC', type: 'checkbox', value: st.webrtcEnabled !== false },
      { name: 'stunUrl', label: 'STUN URL', value: 'stun:stun.l.google.com:19302' },
      { name: 'turnUrl', label: 'TURN URL (optional)', value: '' },
      { name: 'turnUser', label: 'TURN Username (optional)', value: '' },
      { name: 'turnPass', label: 'TURN Password (optional)', type: 'password', value: '' },
    ],
    submitText: 'Apply',
  });
  if (!res) return;
  await camControl('set_webrtc', {
    enabled: !!res.enabled,
    stunUrl: res.stunUrl || '',
    turnUrl: res.turnUrl || '',
    turnUser: res.turnUser || '',
    turnPass: res.turnPass || '',
  });
  toast('WebRTC settings updated', 'ok');
}

async function createCamPairingPin() {
  if (!currentCamId) return;
  try {
    const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/pair/create`, { method: 'POST' });
    toast(`Pairing PIN: ${res.pin} (valid 2 min)`, 'ok');
  } catch (e) { toast(e.message, 'danger'); }
}

async function openCamCredsModal() {
  if (!currentCamId) return;
  const res = await openFormModal({
    title: 'Camera Authentication',
    fields: [
      { name: 'username', label: 'Username', value: cameraBackupSources.find((camera) => camera.id === currentCamId)?.username || 'homecam', required: true },
      { name: 'password', label: 'Password', type: 'password', required: true },
    ],
    submitText: 'Save & Connect',
  });
  if (!res) return;
  try {
    const result = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/credentials`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: res.username, password: res.password }),
    });
    toast(result.online ? 'Camera connected' : 'Credentials saved (camera currently offline)', result.online ? 'ok' : 'warn');
    loadCameras(true);
  } catch (e) { toast(e.message, 'danger'); }
}

async function openRetentionModal() {
  if (!currentCamId) return;
  const cam = cameraBackupSources.find((c) => c.id === currentCamId);
  const res = await openFormModal({
    title: 'Recording Compression, Archive & Retention',
    fields: [
      { name: 'auto_compress', label: 'Auto-compress unseen videos (H.264, keeps playable)', type: 'checkbox', value: cam?.auto_compress_enabled !== false },
      { name: 'compress_days', label: 'Compress if unseen for (days)', type: 'number', value: cam?.compress_after_days ?? 7, required: true },
      { name: 'auto_archive', label: 'Auto-zip unseen videos monthly (still playable on click)', type: 'checkbox', value: cam?.auto_archive_enabled !== false },
      { name: 'archive_days', label: 'Zip-archive if unseen for (days)', type: 'number', value: cam?.archive_after_days ?? 30, required: true },
      { name: 'auto', label: 'Auto-delete expired recordings', type: 'checkbox', value: !!cam?.auto_delete_expired },
      { name: 'days', label: 'Auto-delete after (days, 180 = 6 months)', type: 'number', value: cam?.auto_delete_days || cam?.retention_days || 180, required: true },
    ],
    submitText: 'Save Policy',
  });
  if (!res) return;
  try {
    const delDays = Math.max(1, parseInt(res.days, 10) || 180);
    await api(`/api/cctv/${encodeURIComponent(currentCamId)}/retention`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        retention_days: delDays,
        auto_delete_days: delDays,
        auto_delete_expired: !!res.auto,
        compress_after_days: Math.max(1, parseInt(res.compress_days, 10) || 7),
        archive_after_days: Math.max(1, parseInt(res.archive_days, 10) || 30),
        auto_compress_enabled: !!res.auto_compress,
        auto_archive_enabled: !!res.auto_archive,
      }),
    });
    toast('Compression & retention policy saved', 'ok');
    loadCameras(false);
  } catch (e) { toast(e.message, 'danger'); }
}

async function runCamLifecycleNow() {
  if (!currentCamId) return;
  toast('Running compression, ZIP archive & cleanup…', 'info');
  try {
    const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/lifecycle/run`, { method: 'POST' });
    toast(`Done: ${res.compressed || 0} compressed · ${res.archived || 0} zipped · ${res.deleted || 0} deleted`, 'ok');
    loadCamRecordings();
    loadOverview();
  } catch (e) { toast(e.message, 'danger'); }
}

// ============================================================================
// HOMEPAGE ONE-CLICK "GOING OUT / HOME" LIVE RECORD BUTTON
// ============================================================================
let awayModeBusy = false;
async function refreshAwayModeButton() {
  const btn = document.getElementById('ovAwayBtn');
  const lbl = document.getElementById('ovAwayBtnLabel');
  if (!btn || !lbl || !currentUser) return;
  try {
    const { cameras } = await api('/api/cctv/cameras');
    const list = cameras || [];
    if (!list.length) { btn.classList.add('hidden'); return; }
    btn.classList.remove('hidden');
    const recCam = list.find((c) => c.live_recording || c.status?.cloudLiveRecording || c.status?.manualRecording);
    if (recCam) {
      btn.dataset.recording = '1';
      btn.dataset.camId = recCam.id;
      btn.style.background = 'var(--danger)';
      btn.style.color = '#fff';
      btn.style.borderColor = 'var(--danger)';
      lbl.textContent = 'Home · Stop Rec';
    } else {
      btn.dataset.recording = '';
      btn.dataset.camId = list[0].id;
      btn.style.background = '';
      btn.style.color = 'var(--danger-text)';
      btn.style.borderColor = 'var(--danger)';
      lbl.textContent = 'Going Out · Live Rec';
    }
  } catch (_) {}
}

async function toggleHomeAwayRecord() {
  if (awayModeBusy) return;
  const btn = document.getElementById('ovAwayBtn');
  const lbl = document.getElementById('ovAwayBtnLabel');
  if (!btn || !lbl) return;
  awayModeBusy = true;
  btn.disabled = true;
  try {
    let camId = btn.dataset.camId;
    if (!camId) {
      const { cameras } = await api('/api/cctv/cameras');
      camId = cameras?.[0]?.id;
    }
    if (!camId) { toast('No Alpha Cam configured', 'warn'); return; }
    if (btn.dataset.recording === '1') {
      lbl.textContent = 'Stopping…';
      await api(`/api/cctv/${encodeURIComponent(camId)}/record/stop`, { method: 'POST' });
      toast('Recording stopped & saved to Alpha Cloud', 'ok');
    } else {
      lbl.textContent = 'Starting…';
      const res = await api(`/api/cctv/${encodeURIComponent(camId)}/record/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ delivery: 'live_stream' }),
      });
      if (res.fallback_reason) toast(res.fallback_reason, 'warn');
      else toast('Away Mode active — recording live to Alpha Cloud', 'ok');
    }
    await refreshAwayModeButton();
    if (currentTab === 'cctv') { loadCameras(true); loadCamRecordings(); }
  } catch (e) {
    toast(e.message, 'danger');
  } finally {
    awayModeBusy = false;
    btn.disabled = false;
  }
}

async function syncCamRecordings() {
  if (!currentCamId) return;
  const source = currentCamId;
  const status = document.getElementById('camBackupStatus');
  const button = document.getElementById('camBackupButton');
  button.disabled = true;
  status.dataset.busy = '1';
  status.textContent = 'Copying recordings from Alpha Cam…';
  try {
    const result = await api(`/api/cctv/${encodeURIComponent(source)}/sync`, { method: 'POST' });
    if (source === currentCamId) {
      status.textContent = result.synced || result.purged
        ? `Backed up ${result.synced || 0} recording${result.synced === 1 ? '' : 's'}${result.purged ? ` (${result.purged} expired purged)` : ''}.`
        : 'No new recordings to back up.';
    }
  } catch (e) {
    if (source === currentCamId) status.textContent = e.message;
  } finally {
    delete status.dataset.busy;
    const selected = cameraBackupSources.find((camera) => camera.id === currentCamId);
    button.disabled = !selected?.configured || !selected.has_credentials;
    loadCamRecordings();
  }
}

function setCamEventFilter(mode) {
  camEventFilter = mode || 'all';
  document.querySelectorAll('#camEventFilterBar .chip').forEach((c) => {
    c.classList.toggle('active', c.dataset.evf === camEventFilter);
  });
  renderCamEvents();
}

let camEventsSelected = new Set();

function getFilteredCamEvents() {
  return (lastCamEventsCache || []).filter((ev) => {
    const t = String(ev.type || '').toLowerCase();
    if (camEventFilter === 'all') return true;
    if (camEventFilter === 'motion') return t.includes('motion');
    if (camEventFilter === 'tamper') return t.includes('tamper');
    if (camEventFilter === 'ai') return !t.includes('motion') && !t.includes('tamper');
    return true;
  }).slice(0, 24);
}

function updateCamEventsBatchUi() {
  const isAdmin = currentUser?.role === 'admin';
  const hasAny = (lastCamEventsCache || []).length > 0;
  document.getElementById('camEventsSelAllWrap')?.classList.toggle('hidden', !isAdmin || !hasAny);
  document.getElementById('camEventsClearAllBtn')?.classList.toggle('hidden', !isAdmin || !hasAny);
  const delBtn = document.getElementById('camEventsBatchDelBtn');
  if (delBtn) {
    const n = camEventsSelected.size;
    delBtn.classList.toggle('hidden', !isAdmin || n === 0);
    delBtn.textContent = `Delete (${n})`;
  }
}

function toggleCamEventSelect(id, checked) {
  const num = Number(id);
  if (checked) camEventsSelected.add(num);
  else camEventsSelected.delete(num);
  updateCamEventsBatchUi();
}

function toggleSelectAllCamEvents(checked) {
  const visible = getFilteredCamEvents();
  if (checked) visible.forEach((ev) => camEventsSelected.add(Number(ev.id)));
  else visible.forEach((ev) => camEventsSelected.delete(Number(ev.id)));
  renderCamEvents();
}

async function batchDeleteCamEvents() {
  if (!currentCamId || !camEventsSelected.size) return;
  const ids = Array.from(camEventsSelected);
  const ok = await confirmModal({
    title: `Delete ${ids.length} Event${ids.length === 1 ? '' : 's'}?`,
    message: `Permanently delete ${ids.length} selected motion/AI event${ids.length === 1 ? '' : 's'} and snapshot image${ids.length === 1 ? '' : 's'} from Alpha Cam?`,
    confirmText: 'Delete Selected',
    danger: true,
  });
  if (!ok) return;
  try {
    const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/events/batch-delete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    });
    toast(`Deleted ${res.deleted || 0} event(s)`, 'ok');
    loadCamEvents();
  } catch (e) { toast(e.message, 'danger'); }
}

async function clearAllCamEvents() {
  if (!currentCamId) return;
  const ok = await confirmModal({
    title: 'Clear All Events & Images?',
    message: 'Permanently delete all motion & AI events and snapshot images stored on Alpha Cam?',
    confirmText: 'Clear All',
    danger: true,
  });
  if (!ok) return;
  try {
    const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/events?all=true`, { method: 'DELETE' });
    toast(`Cleared ${res.deleted || 0} event(s)`, 'ok');
    loadCamEvents();
  } catch (e) { toast(e.message, 'danger'); }
}

function cycleCamRotation() {
  if (!currentCamId) return;
  const cur = Number(lastCamStatus?.rotationDegrees || 0);
  const next = (cur + 90) % 360;
  if (lastCamStatus) lastCamStatus.rotationDegrees = next;
  const src = cameraBackupSources.find((c) => c.id === currentCamId);
  if (src?.status) src.status.rotationDegrees = next;
  const rot = `rotate(${next}deg)`;
  ['cctvImg', 'cctvRtcVideo', 'camPlayerVideo'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.style.transform = rot;
  });
  const btn = document.getElementById('cctvRotateBtn');
  if (btn) btn.textContent = `↻ Rotate ${next}°`;
  const sel = document.getElementById('camRotSel');
  if (sel) sel.value = String(next);
  camControl('set_params', { rotationDegrees: next });
  toast(`Camera rotated to ${next}°`, 'ok');
}

function renderCamEvents() {
  const box = document.getElementById('camEventsBox');
  if (!box || !currentCamId) { if (box) box.innerHTML = ''; updateCamEventsBatchUi(); return; }
  const source = currentCamId;
  const isAdmin = currentUser?.role === 'admin';
  const evs = getFilteredCamEvents();
  box.innerHTML = evs.map((ev) => {
    const snapUrl = ev.snapshotFile
      ? `/api/cctv/${encodeURIComponent(source)}/events/snapshot?name=${encodeURIComponent(ev.snapshotFile)}`
      : '';
    const eid = Number(ev.id);
    const chk = isAdmin
      ? `<label style="position:absolute;top:6px;left:6px;z-index:2;background:rgba(0,0,0,0.62);border-radius:6px;padding:3px 5px;display:flex;align-items:center;cursor:pointer;"><input type="checkbox" ${camEventsSelected.has(eid) ? 'checked' : ''} onchange="toggleCamEventSelect(${eid},this.checked)" aria-label="Select event ${eid}" /></label>`
      : '';
    return `
      <div class="cctv-ev-card" style="position:relative;">
        ${chk}
        ${snapUrl ? `<a href="${esc(snapUrl)}" target="_blank" rel="noopener"><img src="${esc(snapUrl)}" alt="${esc(ev.type)}" loading="lazy" /></a>` : ''}
        <div class="cctv-ev-body">
          <div class="item-title">${esc((ev.type || 'event').toUpperCase())}</div>
          <div class="item-meta truncate">${esc(ev.detail || ev.labels || '')}</div>
          <div class="muted mono tnum" style="font-size:11.5px;margin-top:4px;">${new Date(ev.tsMs).toLocaleString()}</div>
        </div>
      </div>`;
  }).join('') || '<div class="empty-state" style="padding:24px;grid-column:1/-1;"><span>No matching motion or AI events.</span></div>';
  updateCamEventsBatchUi();
}

async function toggleCctvRecord() {
  if (!currentCamId) return;
  const btn = document.getElementById('cctvRecordBtn');
  const isRec = btn?.dataset.recording === '1';
  const delivery = document.getElementById('camDeliverySel')?.value || 'save_and_upload';
  if (btn) btn.disabled = true;
  try {
    if (isRec) {
      const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/record/stop`, { method: 'POST' });
      toast(res.delivery === 'live_stream' ? 'Live recording saved to Alpha Cloud' : 'Recording stopped — uploading to Alpha Cloud', 'ok');
      setTimeout(() => { loadRemoteCamRecordings(); loadCamRecordings(); }, 1500);
    } else {
      const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/record/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ delivery }),
      });
      if (res.fallback_reason) toast(res.fallback_reason, 'warn');
      else toast(`Recording started (${res.delivery === 'live_stream' ? 'Live Stream' : 'Save + Upload'})`, 'ok');
    }
    loadCameras(true);
  } catch (e) {
    toast(e.message, 'danger');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function setCamDeliveryMode(mode) {
  if (!currentCamId) return;
  try {
    await api(`/api/cctv/${encodeURIComponent(currentCamId)}/delivery`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ delivery: mode }),
    });
    toast(`Recording delivery: ${mode === 'live_stream' ? 'Live Stream to Cloud' : 'Save + Upload on Stop'}`, 'ok');
  } catch (e) {
    toast(e.message, 'danger');
  }
}

async function openAddCameraModal() {
  const res = await openFormModal({
    title: 'Add / Update Alpha Cam',
    fields: [
      { name: 'id', label: 'Camera ID (letters/numbers/-/_)', value: 'm01-core', required: true },
      { name: 'name', label: 'Display Name', value: 'Galaxy M01 Core', required: true },
      { name: 'base_url', label: 'Phone HTTP URL', value: 'http://192.168.29.121:8080', required: true },
      { name: 'rtsp_url', label: 'RTSP URL (optional)', value: 'rtsp://192.168.29.121:8554/stream' },
      { name: 'username', label: 'Username', value: 'homecam', required: true },
      { name: 'password', label: 'Password', type: 'password' },
    ],
    submitText: 'Save Camera',
  });
  if (!res) return;
  try {
    await api('/api/cctv/cameras', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: res.id,
        name: res.name,
        base_url: res.base_url,
        rtsp_url: res.rtsp_url || '',
        username: res.username,
        password: res.password || '',
      }),
    });
    toast('Camera saved', 'ok');
    currentCamId = res.id;
    loadCameras(true);
  } catch (e) {
    toast(e.message, 'danger');
  }
}

async function linkCamCloudUpload() {
  if (!currentCamId) return;
  try {
    const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/ingest-token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cloud_url: location.origin }),
    });
    toast(res.pushed_to_camera ? 'Auto-upload linked to Alpha Cam!' : 'Token created — camera offline, retry when online', res.pushed_to_camera ? 'ok' : 'warn');
  } catch (e) {
    toast(e.message, 'danger');
  }
}

function playCamClip(url, title, meta = '') {
  const modal = document.getElementById('camPlayerModal');
  const vid = document.getElementById('camPlayerVideo');
  const ttl = document.getElementById('camPlayerTitle');
  const metaEl = document.getElementById('camPlayerMeta');
  const errEl = document.getElementById('camPlayerError');
  if (!modal || !vid) { window.open(url, '_blank', 'noopener'); return; }
  if (ttl) ttl.textContent = title || 'Recording';
  if (metaEl) metaEl.textContent = meta || '';
  if (errEl) { errEl.classList.add('hidden'); errEl.textContent = ''; }
  vid.onerror = () => {
    if (errEl) {
      errEl.classList.remove('hidden');
      errEl.textContent = 'Browser could not decode this MP4 (missing H.264 SPS/PPS header or unsupported codec).';
    }
  };
  vid.src = url;
  vid.style.transform = `rotate(${Number(lastCamStatus?.rotationDegrees || 0)}deg)`;
  modal.classList.remove('hidden');
  vid.play().catch(() => {});
}

function closeCamPlayer() {
  const modal = document.getElementById('camPlayerModal');
  const vid = document.getElementById('camPlayerVideo');
  if (vid) { vid.pause(); vid.removeAttribute('src'); vid.load(); }
  if (modal) modal.classList.add('hidden');
}

async function loadCamEvents() {
  const box = document.getElementById('camEventsBox');
  if (!box || !currentCamId) { if (box) box.innerHTML = ''; return; }
  const source = currentCamId;
  try {
    const d = await api(`/api/cctv/${encodeURIComponent(source)}/events`);
    if (source !== currentCamId) return;
    lastCamEventsCache = d.events || [];
    camEventsSelected.clear();
    const selAll = document.getElementById('camEventsSelectAll');
    if (selAll) selAll.checked = false;
    renderCamEvents();
  } catch (e) {
    if (source !== currentCamId) return;
    box.innerHTML = `<div class="empty-state" style="padding:24px;grid-column:1/-1;"><span>${esc(e.message)}</span></div>`;
  }
}

let remoteRecsCache = [];
let remoteRecsShown = 10;
let remoteRecsSelected = new Set();
let archRecsCache = [];
let archRecsShown = 10;
let archRecsSelected = new Set();

function updateRemoteBatchUi() {
  const isAdmin = currentUser?.role === 'admin';
  document.getElementById('camRemoteSelectBar')?.classList.toggle('hidden', !isAdmin || !remoteRecsCache.length);
  const btn = document.getElementById('camRemoteBatchDelBtn');
  if (btn) {
    const n = remoteRecsSelected.size;
    btn.classList.toggle('hidden', !isAdmin || n === 0);
    btn.textContent = `Delete (${n})`;
  }
}

function toggleRemoteRecSelect(file, checked) {
  if (checked) remoteRecsSelected.add(file);
  else remoteRecsSelected.delete(file);
  updateRemoteBatchUi();
}

function toggleSelectAllRemoteRecs(checked) {
  const visible = remoteRecsCache.slice(0, remoteRecsShown);
  if (checked) visible.forEach((r) => remoteRecsSelected.add(r.file));
  else visible.forEach((r) => remoteRecsSelected.delete(r.file));
  renderRemoteCamRecordings();
}

function loadMoreRemoteRecs() {
  remoteRecsShown += 20;
  renderRemoteCamRecordings();
}

function renderRemoteCamRecordings() {
  const box = document.getElementById('camRemoteRecsBox');
  const badge = document.getElementById('camRemoteCountBadge');
  const moreWrap = document.getElementById('camRemoteMoreWrap');
  const moreBtn = document.getElementById('camRemoteMoreBtn');
  if (!box || !currentCamId) return;
  const source = currentCamId;
  const isAdmin = currentUser?.role === 'admin';
  if (badge) badge.textContent = String(remoteRecsCache.length);
  const slice = remoteRecsCache.slice(0, remoteRecsShown);
  box.innerHTML = slice.map((r) => {
    const dlUrl = `/api/cctv/${encodeURIComponent(source)}/remote-recordings/download?file=${encodeURIComponent(r.file)}`;
    const meta = `${fmtBytes(r.sizeBytes || 0)}${r.lastModifiedMs ? ` · ${new Date(r.lastModifiedMs).toLocaleString()}` : ''}`;
    const chk = isAdmin ? `<input type="checkbox" ${remoteRecsSelected.has(r.file) ? 'checked' : ''} onchange="toggleRemoteRecSelect('${escJs(r.file)}',this.checked)" aria-label="Select ${esc(r.file)}" />` : '';
    return `
      <div class="list-item">
        ${chk}
        <div class="grow truncate">
          <div class="item-title mono truncate" style="font-size:12px;">${esc(r.file)}</div>
          <div class="item-meta tnum">${esc(meta)}</div>
        </div>
        <div class="row-nowrap shrink-0" style="gap:6px;">
          <button type="button" class="btn sm primary" onclick="playCamClip('${escJs(dlUrl)}','${escJs(r.file)}','${escJs(meta)}')">Play</button>
          <a class="btn sm ghost" href="${esc(dlUrl)}" download>DL</a>
          ${isAdmin ? `<button type="button" class="icon-btn sm ghost" style="color:var(--danger-text);" onclick="deleteRemoteCamRecording('${escJs(r.file)}')" aria-label="Delete phone recording" title="Delete from phone">${iconSvg('trash', 'ic ic-sm')}</button>` : ''}
        </div>
      </div>`;
  }).join('') || '<div class="empty-state" style="padding:24px;"><span>No recordings on phone.</span></div>';
  const rem = remoteRecsCache.length - slice.length;
  moreWrap?.classList.toggle('hidden', rem <= 0);
  if (moreBtn && rem > 0) moreBtn.textContent = `Load more (${rem} remaining)`;
  updateRemoteBatchUi();
}

async function loadRemoteCamRecordings() {
  const box = document.getElementById('camRemoteRecsBox');
  if (!box || !currentCamId) { if (box) box.innerHTML = ''; return; }
  const source = currentCamId;
  try {
    const d = await api(`/api/cctv/${encodeURIComponent(source)}/remote-recordings`);
    if (source !== currentCamId) return;
    remoteRecsCache = d.recordings || [];
    remoteRecsShown = 10;
    remoteRecsSelected.clear();
    const selAll = document.getElementById('camRemoteSelectAll');
    if (selAll) selAll.checked = false;
    renderRemoteCamRecordings();
  } catch (e) {
    if (source !== currentCamId) return;
    box.innerHTML = `<div class="empty-state" style="padding:24px;"><span>${esc(e.message)}</span></div>`;
  }
}

async function batchDeleteRemoteRecs() {
  if (!currentCamId || !remoteRecsSelected.size) return;
  const files = Array.from(remoteRecsSelected);
  const ok = await confirmModal({
    title: `Delete ${files.length} Phone Recordings?`,
    message: `Permanently delete ${files.length} selected clip${files.length === 1 ? '' : 's'} from Alpha Cam phone storage?`,
    confirmText: 'Delete Selected',
    danger: true,
  });
  if (!ok) return;
  try {
    const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/remote-recordings/batch-delete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ files }),
    });
    toast(`Deleted ${res.deleted || 0} phone recording(s)`, 'ok');
    loadRemoteCamRecordings();
  } catch (e) { toast(e.message, 'danger'); }
}

async function deleteRemoteCamRecording(file) {
  if (!currentCamId) return;
  const ok = await confirmModal({
    title: 'Delete Phone Recording?',
    message: `Permanently delete "${file}" from Alpha Cam phone storage?`,
    confirmText: 'Delete',
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/cctv/${encodeURIComponent(currentCamId)}/remote-recordings?file=${encodeURIComponent(file)}`, { method: 'DELETE' });
    toast('Phone recording deleted', 'ok');
    loadRemoteCamRecordings();
  } catch (e) { toast(e.message, 'danger'); }
}

function getFilteredArchRecs() {
  const showBroken = !!document.getElementById('camShowBrokenChk')?.checked;
  return showBroken ? archRecsCache : archRecsCache.filter((r) => r.valid_video !== false);
}

function updateArchBatchUi() {
  const isAdmin = currentUser?.role === 'admin';
  const filtered = getFilteredArchRecs();
  document.getElementById('camArchSelectBar')?.classList.toggle('hidden', !isAdmin || !filtered.length);
  const btn = document.getElementById('camArchBatchDelBtn');
  if (btn) {
    const n = archRecsSelected.size;
    btn.classList.toggle('hidden', !isAdmin || n === 0);
    btn.textContent = `Delete (${n})`;
  }
  const brkBtn = document.getElementById('camDelBrokenBtn');
  const brokenCount = archRecsCache.filter((r) => r.valid_video === false).length;
  if (brkBtn) {
    brkBtn.classList.toggle('hidden', !isAdmin || brokenCount === 0);
    brkBtn.textContent = `Del Broken (${brokenCount})`;
  }
}

function toggleArchRecSelect(id, checked) {
  if (checked) archRecsSelected.add(id);
  else archRecsSelected.delete(id);
  updateArchBatchUi();
}

function toggleSelectAllArchRecs(checked) {
  const visible = getFilteredArchRecs().slice(0, archRecsShown);
  if (checked) visible.forEach((r) => archRecsSelected.add(r.id));
  else visible.forEach((r) => archRecsSelected.delete(r.id));
  renderCamRecordings(false);
}

function loadMoreArchRecs() {
  archRecsShown += 20;
  renderCamRecordings(false);
}

function renderCamRecordings(resetPage = false) {
  const box = document.getElementById('camRecsBox');
  const badge = document.getElementById('camArchCountBadge');
  const moreWrap = document.getElementById('camArchMoreWrap');
  const moreBtn = document.getElementById('camArchMoreBtn');
  if (!box || !currentCamId) return;
  if (resetPage) archRecsShown = 10;
  const source = currentCamId;
  const isAdmin = currentUser?.role === 'admin';
  const allFiltered = getFilteredArchRecs();
  const brokenCount = archRecsCache.filter((r) => r.valid_video === false).length;
  const showBroken = !!document.getElementById('camShowBrokenChk')?.checked;
  if (badge) badge.textContent = String(allFiltered.length);
  const slice = allFiltered.slice(0, archRecsShown);
  const note = (!showBroken && brokenCount > 0)
    ? `<div class="muted" style="padding:8px 14px;font-size:11.5px;border-top:1px solid var(--divider);">${brokenCount} broken legacy clip${brokenCount === 1 ? '' : 's'} hidden (missing SPS/PPS). Check "Show broken" or click "Del Broken".</div>`
    : '';
  box.innerHTML = (slice.map((r) => {
    const playUrl = `/api/cctv/${encodeURIComponent(source)}/recordings/${encodeURIComponent(r.id)}/play`;
    const tierLabel = r.storage_tier === 'archived' ? 'ZIP' : (r.storage_tier === 'compressed' ? 'CMP' : '');
    const tierBadge = tierLabel ? ` <span class="badge ok" style="font-size:9.5px;padding:1px 5px;">${tierLabel}</span>` : '';
    const warnBadge = r.valid_video === false ? ' <span class="badge danger" style="font-size:10px;padding:1px 6px;">BROKEN</span>' : '';
    const srcBadge = r.source_kind ? ` · ${r.source_kind}` : '';
    const meta = `${fmtBytes(r.size_bytes)}${srcBadge}${r.codec_info ? ` · ${r.codec_info}` : ''}`;
    const chk = isAdmin ? `<input type="checkbox" ${archRecsSelected.has(r.id) ? 'checked' : ''} onchange="toggleArchRecSelect('${escJs(r.id)}',this.checked)" aria-label="Select ${esc(r.remote_filename)}" />` : '';
    return `
      <div class="list-item">
        ${chk}
        <div class="grow truncate">
          <div class="item-title mono truncate" style="font-size:12px;">${esc(r.remote_filename)}${tierBadge}${warnBadge}</div>
          <div class="item-meta tnum">${esc(meta)}</div>
        </div>
        <div class="row-nowrap shrink-0" style="gap:6px;">
          <button type="button" class="btn sm primary" onclick="playCamClip('${escJs(playUrl)}','${escJs(r.remote_filename)}','${escJs(meta)}')">Play</button>
          <a class="btn sm ghost" href="${esc(playUrl)}?download=true">DL</a>
          ${isAdmin ? `<button type="button" class="icon-btn sm ghost" style="color:var(--danger-text);" onclick="deleteCamRecording('${escJs(r.id)}','${escJs(r.remote_filename)}')" aria-label="Delete recording" title="Delete recording">${iconSvg('trash', 'ic ic-sm')}</button>` : ''}
        </div>
      </div>`;
  }).join('') || '<div class="empty-state" style="padding:24px;"><span>No playable archived recordings yet. Click ● Record to capture one.</span></div>') + note;
  const rem = allFiltered.length - slice.length;
  moreWrap?.classList.toggle('hidden', rem <= 0);
  if (moreBtn && rem > 0) moreBtn.textContent = `Load more (${rem} remaining)`;
  updateArchBatchUi();
}

async function loadCamRecordings() {
  const box = document.getElementById('camRecsBox');
  if (!currentCamId) { if (box) box.innerHTML = ''; return; }
  try {
    const source = currentCamId;
    const d = await api(`/api/cctv/${encodeURIComponent(source)}/recordings`);
    if (source !== currentCamId) return;
    archRecsCache = d.recordings || [];
    archRecsShown = 10;
    archRecsSelected.clear();
    const selAll = document.getElementById('camArchSelectAll');
    if (selAll) selAll.checked = false;
    renderCamRecordings(false);
  } catch (_) {}
}

async function batchDeleteArchRecs() {
  if (!currentCamId || !archRecsSelected.size) return;
  const ids = Array.from(archRecsSelected);
  const ok = await confirmModal({
    title: `Delete ${ids.length} Archived Recordings?`,
    message: `Permanently delete ${ids.length} selected clip${ids.length === 1 ? '' : 's'} from Alpha Cloud?`,
    confirmText: 'Delete Selected',
    danger: true,
  });
  if (!ok) return;
  try {
    const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/recordings/batch-delete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    });
    toast(`Deleted ${res.deleted || 0} archived recording(s)`, 'ok');
    loadCamRecordings();
    loadOverview();
  } catch (e) { toast(e.message, 'danger'); }
}

async function deleteAllBrokenRecs() {
  if (!currentCamId) return;
  const n = archRecsCache.filter((r) => r.valid_video === false).length;
  if (!n) return;
  const ok = await confirmModal({
    title: `Delete All ${n} Broken Legacy Clips?`,
    message: `Permanently remove all ${n} corrupted pre-fix recordings missing SPS/PPS headers to free storage?`,
    confirmText: 'Delete All Broken',
    danger: true,
  });
  if (!ok) return;
  try {
    const res = await api(`/api/cctv/${encodeURIComponent(currentCamId)}/recordings/batch-delete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ all_broken: true }),
    });
    toast(`Deleted ${res.deleted || 0} broken legacy clip(s)`, 'ok');
    loadCamRecordings();
    loadOverview();
  } catch (e) { toast(e.message, 'danger'); }
}

async function deleteCamRecording(recId, name) {
  if (!currentCamId) return;
  const ok = await confirmModal({
    title: 'Delete Recording?',
    message: `Delete archived clip "${name}" permanently?`,
    confirmText: 'Delete',
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/cctv/${encodeURIComponent(currentCamId)}/recordings/${encodeURIComponent(recId)}`, { method: 'DELETE' });
    toast('Recording deleted', 'ok');
    loadCamRecordings();
    loadOverview();
  } catch (e) { toast(e.message, 'danger'); }
}

// ============================================================================
// STORAGE
// ============================================================================

async function loadStorage() {
  try {
    const d = await api('/api/storage/volumes');
    const vols = d.volumes || [];
    const online = vols.filter((v) => v.online);
    const totalOnline = online.reduce((a, v) => a + (v.total_bytes || 0), 0);
    const usedOnline = online.reduce((a, v) => a + Math.max(0, (v.total_bytes || 0) - (v.free_bytes || 0)), 0);
    const freeOnline = Math.max(0, totalOnline - usedOnline);
    document.getElementById('storagePoolSummary').textContent =
      `${fmtBytes(usedOnline)} used · ${fmtBytes(freeOnline)} free across ${online.length} online volume${online.length === 1 ? '' : 's'}`;

    const colors = ['#3b82f6', '#22c55e', '#a78bfa', '#f59e0b', '#38bdf8'];
    const bar = document.getElementById('storageStackedBar');
    const legend = document.getElementById('storageLegend');
    if (totalOnline > 0) {
      bar.innerHTML = online.map((v, i) => {
        const used = Math.max(0, v.total_bytes - v.free_bytes);
        const pct = Math.max(1.5, (used / totalOnline) * 100);
        return `<div class="stacked-seg" style="width:${pct}%;background:${colors[i % colors.length]};" title="${esc(v.label)}: ${fmtBytes(used)} used"></div>`;
      }).join('');
      legend.innerHTML = online.map((v, i) =>
        `<span class="row-nowrap tnum" style="gap:6px;"><span style="width:8px;height:8px;border-radius:50%;background:${colors[i % colors.length]};"></span>${esc(v.label)} · ${fmtBytes(v.free_bytes)} free</span>`
      ).join('');
    } else {
      bar.innerHTML = '';
      legend.innerHTML = '';
    }

    document.getElementById('volumesGrid').innerHTML = vols.map((v, i) => {
      const used = Math.max(0, v.total_bytes - v.free_bytes);
      const pct = v.total_bytes ? Math.round((used / v.total_bytes) * 100) : 0;
      const barCls = pct >= 90 ? 'danger' : (pct >= 75 ? 'warn' : 'ok');
      return `<div class="card">
        <div class="card-hdr" style="margin-bottom:10px;">
          <div class="row-nowrap" style="gap:10px;min-width:0;">
            <div class="item-icon" style="background:${colors[i % colors.length]}1a;color:${colors[i % colors.length]};">${iconSvg('server', 'ic ic-sm')}</div>
            <div style="min-width:0;">
              <div class="item-title truncate">${esc(v.label)}</div>
              <div class="item-meta mono">${esc(v.fs_type)} · priority ${v.priority}</div>
            </div>
          </div>
          <span class="badge ${v.online ? 'ok' : 'danger'}">${v.online ? (v.writable ? 'Read/Write' : 'Read-Only') : 'Offline'}</span>
        </div>
        <div class="bar ${barCls}" style="margin-bottom:8px;"><div style="width:${pct}%"></div></div>
        <div class="between tnum" style="font-size:12.5px;">
          <span class="muted">${fmtBytes(used)} of ${fmtBytes(v.total_bytes)} (${pct}%)</span>
          <strong>${fmtBytes(v.free_bytes)} free</strong>
        </div>
        <details class="disclosure">
          <summary><svg class="ic ic-xs chev" viewBox="0 0 24 24"><polyline points="9 18 15 12 9 6"/></svg>Mount path</summary>
          <div class="disclosure-body mono muted" style="font-size:11.5px;word-break:break-all;">${esc(v.path)}</div>
        </details>
      </div>`;
    }).join('');
  } catch (e) {
    toast(e.message, 'danger');
  }
}

async function scanStorage() {
  const btn = document.getElementById('scanStorageBtn');
  if (btn) btn.disabled = true;
  toast('Scanning storage volumes…', 'sync', 2200);
  try {
    const r = await api('/api/storage/scan', { method: 'POST' });
    const ms = r.duration_ms != null ? ` in ${r.duration_ms}ms` : '';
    const sk = r.skipped ? `, ${r.skipped} unchanged` : '';
    toast(`Scan complete${ms}: +${r.added || 0} files${sk}, ${r.indexed || 0} media indexed`, 'ok');
    loadStorage();
    loadOverview();
  } catch (e) {
    toast(e.message, 'danger');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function loadDuplicates() {
  try {
    const d = await api('/api/files/duplicates');
    const card = document.getElementById('dupsCard');
    card.classList.remove('hidden');
    const groups = d.groups || [];
    document.getElementById('dupsBody').innerHTML = groups.map((g) => `
      <div class="list-item" style="flex-direction:column;align-items:stretch;gap:6px;">
        <div class="between">
          <strong>${g.count} identical copies (${fmtBytes(g.total_bytes)})</strong>
          <span class="mono muted">${esc(g.sha256.slice(0, 14))}…</span>
        </div>
        ${g.files.map((f) => `<div class="between" style="gap:8px;">
          <span class="mono text-sec truncate" style="font-size:11.5px;min-width:0;flex:1;">${esc(f.virtual_path)} <span class="badge">${esc(f.volume_id)}</span></span>
          <button type="button" class="icon-btn sm ghost" style="color:var(--danger-text);" onclick="deleteDuplicateFile('${escJs(f.id)}','${escJs(f.virtual_path)}')" aria-label="Delete duplicate" title="Delete this copy">${iconSvg('trash', 'ic ic-sm')}</button>
        </div>`).join('')}
      </div>`).join('') || '<div class="empty-state" style="padding:24px;"><span>No duplicate files detected.</span></div>';
  } catch (e) { toast(e.message, 'danger'); }
}

async function deleteDuplicateFile(id, vpath) {
  const ok = await confirmModal({
    title: 'Delete Duplicate Copy?',
    message: `Permanently delete "${vpath}" from disk? Other copies stay untouched.`,
    confirmText: 'Delete Copy',
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/files/${encodeURIComponent(id)}`, { method: 'DELETE' });
    toast('Duplicate removed', 'ok');
    loadDuplicates();
    loadStorage();
    loadOverview();
  } catch (e) { toast(e.message, 'danger'); }
}

// ============================================================================
// APPS & LOGS (Terminal Console)
// ============================================================================

async function loadApps() {
  try {
    const d = await api('/api/apps');
    const body = document.getElementById('appsBody');
    const mob = document.getElementById('appsMobileList');
    const apps = d.apps || [];
    if (!apps.length) {
      const empty = `<div class="empty-state">
        <div class="empty-icon">${iconSvg('app', 'ic ic-lg')}</div>
        <strong>No hosted apps</strong>
        <span>Register a Python, Node.js, or static app to manage it behind Alpha Cloud auth.</span>
      </div>`;
      body.innerHTML = `<tr><td colspan="6">${empty}</td></tr>`;
      mob.innerHTML = empty;
      return;
    }

    body.innerHTML = apps.map((a) => `
      <tr>
        <td><strong>${esc(a.name)}</strong></td>
        <td><span class="badge">${esc(a.runtime)}</span></td>
        <td class="mono tnum">${a.port}</td>
        <td><span class="badge ${a.status === 'running' ? 'ok' : 'warn'}">${esc(a.status)}</span></td>
        <td class="mono tnum">${a.rss_mb != null ? `${a.rss_mb} MB` : '—'}</td>
        <td style="text-align:right;">
          <div class="row-nowrap" style="justify-content:flex-end;gap:4px;">
            <button type="button" class="xs" onclick="appAction('${escJs(a.id)}','${a.status === 'running' ? 'stop' : 'start'}')">${a.status === 'running' ? 'Stop' : 'Start'}</button>
            <button type="button" class="xs" onclick="appAction('${escJs(a.id)}','restart')">Restart</button>
            <button type="button" class="xs" onclick="viewAppLogs('${escJs(a.id)}','${escJs(a.name)}')">Logs</button>
            <a class="btn xs primary" href="/hosted/${esc(a.id)}/" target="_blank" rel="noopener">Open</a>
            <button type="button" class="xs ghost" style="color:var(--danger-text);" onclick="deleteApp('${escJs(a.id)}','${escJs(a.name)}')" aria-label="Remove ${esc(a.name)}">${iconSvg('trash', 'ic ic-sm')}</button>
          </div>
        </td>
      </tr>`).join('');

    mob.innerHTML = apps.map((a) => `
      <div class="list-item" style="flex-direction:column;align-items:stretch;gap:10px;">
        <div class="between">
          <div class="grow">
            <div class="item-title">${esc(a.name)}</div>
            <div class="item-meta mono tnum">${esc(a.runtime)} · :${a.port}${a.rss_mb != null ? ` · ${a.rss_mb} MB` : ''}</div>
          </div>
          <span class="badge ${a.status === 'running' ? 'ok' : 'warn'}">${esc(a.status)}</span>
        </div>
        <div class="row" style="gap:6px;">
          <button type="button" class="sm grow" onclick="appAction('${escJs(a.id)}','${a.status === 'running' ? 'stop' : 'start'}')">${a.status === 'running' ? 'Stop' : 'Start'}</button>
          <button type="button" class="sm grow" onclick="viewAppLogs('${escJs(a.id)}','${escJs(a.name)}')">Logs</button>
          <a class="btn sm primary grow" href="/hosted/${esc(a.id)}/" target="_blank" rel="noopener">Open</a>
          <button type="button" class="icon-btn sm ghost" style="color:var(--danger-text);" onclick="deleteApp('${escJs(a.id)}','${escJs(a.name)}')" aria-label="Remove">${iconSvg('trash', 'ic ic-sm')}</button>
        </div>
      </div>`).join('');
  } catch (e) { toast(e.message, 'danger'); }
}

async function submitRegisterApp() {
  try {
    await api('/api/apps', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: document.getElementById('appNameIn').value.trim(),
        runtime: document.getElementById('appRuntimeIn').value,
        port: parseInt(document.getElementById('appPortIn').value, 10),
        command: document.getElementById('appCmdIn').value.trim(),
        cwd: document.getElementById('appCwdIn').value.trim() || null,
        max_mem_mb: parseInt(document.getElementById('appMemIn').value, 10) || 256,
        health_path: document.getElementById('appHealthIn').value.trim() || '/',
        autostart: !!document.getElementById('appAutostartIn').checked,
      }),
    });
    closeModal('registerAppModal');
    toast('App registered', 'ok');
    loadApps();
  } catch (e) { toast(e.message, 'danger'); }
}

async function appAction(id, act) {
  try {
    await api(`/api/apps/${id}/${act}`, { method: 'POST' });
    toast(`App ${act} requested`, 'ok', 2000);
    loadApps();
  } catch (e) { toast(e.message, 'danger'); }
}

async function deleteApp(id, name) {
  const ok = await confirmModal({
    title: 'Remove App?',
    message: `Remove "${name}" from Alpha Cloud supervisor?`,
    confirmText: 'Remove',
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/apps/${id}`, { method: 'DELETE' });
    if (activeLogAppId === id) {
      activeLogAppId = null;
      document.getElementById('appLogTitle').textContent = 'Console — select an app to inspect logs';
      document.getElementById('appLogPre').textContent = 'App removed.';
    }
    toast('App removed', 'ok');
    loadApps();
  } catch (e) { toast(e.message, 'danger'); }
}

async function viewAppLogs(id, name) {
  activeLogAppId = id;
  activeLogAppName = name;
  document.getElementById('appLogTitle').textContent = `Logs — ${name}`;
  document.getElementById('appLogPre').textContent = 'Loading logs…';
  try {
    const d = await api(`/api/apps/${id}/logs`);
    document.getElementById('appLogPre').textContent = d.logs || '(no output yet)';
    document.getElementById('appLogCard').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  } catch (e) {
    document.getElementById('appLogPre').textContent = `Error: ${e.message}`;
  }
}

function refreshActiveAppLog() {
  if (activeLogAppId) viewAppLogs(activeLogAppId, activeLogAppName);
  else toast('Select an app first to view logs', 'warn', 2000);
}

function toggleLogWrap() {
  const pre = document.getElementById('appLogPre');
  const nowrap = pre.classList.toggle('nowrap');
  document.getElementById('termWrapBtn').textContent = nowrap ? 'Unwrapped' : 'Wrap';
}

// ============================================================================
// SECURITY (Admin-gated posture, users & searchable audit logs)
// ============================================================================

const SECURITY_LABELS = {
  engine: 'Engine',
  auth_enforced: 'Authentication enforced',
  password_hashing: 'Password hashing',
  csrf_protection: 'CSRF protection',
  path_traversal_jail: 'Path traversal protection',
  rate_limit_login_per_min: 'Login rate limit / min',
  active_sessions: 'Active sessions',
  failed_logins_recorded: 'Failed logins recorded',
  config_path: 'Config path',
};

async function loadSecurity() {
  const locked = document.getElementById('securityLockedCard');
  const content = document.getElementById('securityContent');
  if (currentUser && currentUser.role !== 'admin') {
    locked.classList.remove('hidden');
    content.classList.add('hidden');
    return;
  }
  locked.classList.add('hidden');
  content.classList.remove('hidden');
  try {
    const [u, s, a] = await Promise.all([
      api('/api/admin/users'),
      api('/api/admin/security-summary'),
      api('/api/admin/audit-logs?limit=80'),
    ]);

    const users = u.users || [];
    document.getElementById('usersBody').innerHTML = users.map((x) => {
      const isMe = currentUser && x.id === currentUser.id;
      return `<tr>
        <td><strong>${esc(x.username)}</strong>${isMe ? ' <span class="badge brand">You</span>' : ''}</td>
        <td><span class="badge ${x.role === 'admin' ? 'brand' : ''}">${esc(x.role)}</span></td>
        <td class="muted tnum">${x.last_login_at ? new Date(x.last_login_at * 1000).toLocaleString() : 'Never'}</td>
        <td style="text-align:right;">${!isMe ? `<button type="button" class="icon-btn sm ghost" style="color:var(--danger-text);" onclick="deleteUser(${Number(x.id)},'${escJs(x.username)}')" aria-label="Delete ${esc(x.username)}" title="Delete user">${iconSvg('trash', 'ic ic-sm')}</button>` : ''}</td>
      </tr>`;
    }).join('');
    document.getElementById('usersMobileList').innerHTML = users.map((x) => {
      const isMe = currentUser && x.id === currentUser.id;
      return `<div class="list-item">
        <div class="grow">
          <div class="item-title">${esc(x.username)}${isMe ? ' <span class="badge brand">You</span>' : ''}</div>
          <div class="item-meta tnum">Last login: ${x.last_login_at ? new Date(x.last_login_at * 1000).toLocaleString() : 'Never'}</div>
        </div>
        <div class="row-nowrap shrink-0" style="gap:6px;">
          <span class="badge ${x.role === 'admin' ? 'brand' : ''}">${esc(x.role)}</span>
          ${!isMe ? `<button type="button" class="icon-btn sm ghost" style="color:var(--danger-text);" onclick="deleteUser(${Number(x.id)},'${escJs(x.username)}')" aria-label="Delete ${esc(x.username)}">${iconSvg('trash', 'ic ic-sm')}</button>` : ''}
        </div>
      </div>`;
    }).join('');

    document.getElementById('secSummaryBox').innerHTML = Object.entries(s).map(([k, v]) => {
      const valHtml = typeof v === 'boolean'
        ? `<span class="badge ${v ? 'ok' : 'danger'}">${v ? 'Enabled' : 'Disabled'}</span>`
        : `<span class="mono text-sec truncate" style="max-width:210px;font-size:12px;" title="${esc(v)}">${esc(v)}</span>`;
      return `<div class="list-item">
        <span class="text-sec" style="font-size:13px;">${esc(SECURITY_LABELS[k] || k)}</span>
        ${valHtml}
      </div>`;
    }).join('');

    auditLogsCache = a.logs || [];
    renderAuditLogs();
  } catch (e) {
    if (String(e.message).toLowerCase().includes('admin')) {
      locked.classList.remove('hidden');
      content.classList.add('hidden');
    } else {
      toast(e.message, 'danger');
    }
  }
}

function renderAuditLogs() {
  const q = (document.getElementById('auditSearchIn')?.value || '').trim().toLowerCase();
  const st = document.getElementById('auditStatusSel')?.value || '';
  const filtered = auditLogsCache.filter((l) => {
    if (st && l.status !== st) return false;
    if (!q) return true;
    return [l.actor, l.action, l.target, l.ip, l.status].some((v) => String(v || '').toLowerCase().includes(q));
  });

  const empty = '<div class="empty-state" style="padding:24px;"><span>No matching audit log entries.</span></div>';
  document.getElementById('auditBody').innerHTML = filtered.length ? filtered.map((l) => `
    <tr>
      <td class="mono muted tnum">${new Date(l.ts * 1000).toLocaleTimeString()}</td>
      <td><strong>${esc(l.actor)}</strong></td>
      <td>${esc(l.action)}</td>
      <td class="mono truncate" style="max-width:220px;">${esc(l.target || '—')}</td>
      <td><span class="badge ${l.status === 'ok' ? 'ok' : 'warn'}">${esc(l.status)}</span></td>
      <td class="mono muted">${esc(l.ip || '—')}</td>
    </tr>`).join('') : `<tr><td colspan="6">${empty}</td></tr>`;

  document.getElementById('auditMobileList').innerHTML = filtered.length ? filtered.map((l) => `
    <div class="list-item">
      <div class="grow">
        <div class="item-title truncate">${esc(l.actor)} · ${esc(l.action)}</div>
        <div class="item-meta mono truncate">${new Date(l.ts * 1000).toLocaleTimeString()}${l.ip ? ` · ${esc(l.ip)}` : ''}${l.target ? ` · ${esc(l.target)}` : ''}</div>
      </div>
      <span class="badge ${l.status === 'ok' ? 'ok' : 'warn'}">${esc(l.status)}</span>
    </div>`).join('') : empty;
}

async function openNewUserModal() {
  const res = await openFormModal({
    title: 'Add User',
    fields: [
      { name: 'username', label: 'Username', placeholder: 'e.g. family', required: true },
      { name: 'password', label: 'Password (min 8 chars)', type: 'password', required: true },
      { name: 'role', label: 'Role', type: 'select', value: 'user', options: [{ value: 'user', label: 'User' }, { value: 'admin', label: 'Administrator' }] },
    ],
    submitText: 'Create User',
  });
  if (!res) return;
  try {
    await api('/api/admin/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: res.username.trim(), password: res.password, role: res.role }),
    });
    toast(`Created user "${res.username.trim()}"`, 'ok');
    loadSecurity();
  } catch (e) { toast(e.message, 'danger'); }
}

async function deleteUser(uid, username) {
  const ok = await confirmModal({
    title: 'Delete User?',
    message: `Delete account "${username}" and revoke all of their active sessions and devices?`,
    confirmText: 'Delete User',
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/admin/users/${Number(uid)}`, { method: 'DELETE' });
    toast(`Deleted user "${username}"`, 'ok');
    loadSecurity();
    loadDevices();
  } catch (e) { toast(e.message, 'danger'); }
}

async function clearAuditLogs() {
  const ok = await confirmModal({
    title: 'Clear Audit Logs?',
    message: 'All historical audit log entries will be deleted permanently.',
    confirmText: 'Clear Logs',
    danger: true,
  });
  if (!ok) return;
  try {
    const r = await api('/api/admin/audit-logs', { method: 'DELETE' });
    toast(`Cleared ${r.deleted || 0} log entr${r.deleted === 1 ? 'y' : 'ies'}`, 'ok');
    loadSecurity();
  } catch (e) { toast(e.message, 'danger'); }
}

// ============================================================================
// COMMAND PALETTE (Ctrl+K / Cmd+K)
// ============================================================================

const CMD_ACTIONS = [
  { label: 'Library — Overview', hint: 'G H', icon: 'server', run: () => switchTab('overview') },
  { label: 'Files — Browse & Manage', hint: 'G F', icon: 'folder', run: () => switchTab('files') },
  { label: 'Photos & Videos', hint: 'G P', icon: 'image', run: () => switchTab('photos') },
  { label: 'Movies & Series', hint: 'G M', icon: 'play', run: () => switchTab('media') },
  { label: 'Music — Tracks & Playlists', hint: 'G U', icon: 'audio', run: () => switchTab('music') },
  { label: 'Camera — Live View', hint: 'G C', icon: 'video', run: () => switchTab('cctv') },
  { label: 'Devices', hint: 'G D', icon: 'desktop', run: () => switchTab('devices') },
  { label: 'System Health & Diagnostics', hint: 'G A', icon: 'sync', run: () => switchTab('admin') },
  { label: 'Storage Volumes', hint: 'Admin', icon: 'server', run: () => switchTab('storage') },
  { label: 'Apps & Logs', hint: 'Admin', icon: 'app', run: () => switchTab('apps') },
  { label: 'WhatsApp Backup Vault', hint: 'Admin', icon: 'lock', run: () => switchTab('whatsapp') },
  { label: 'Security & Audit Logs', hint: 'Admin', icon: 'shield', run: () => switchTab('security') },
  { label: 'Settings', hint: 'G S', icon: 'settings', run: () => switchTab('settings') },
  { label: 'Sync All Devices Now', hint: 'SSE', icon: 'sync', run: () => forceResync() },
  { label: 'Open Sync Drawer', hint: 'Quick', icon: 'sync', run: () => openSyncDrawer() },
  { label: 'New Folder in Files', hint: 'Files', icon: 'folder', run: () => { switchTab('files'); openMkdirModal(); } },
  { label: 'New Photo Album', hint: 'Photos', icon: 'image', run: () => { switchTab('photos'); openNewAlbumModal(); } },
  { label: 'New Music Playlist', hint: 'Music', icon: 'audio', run: () => { switchTab('music'); if (window.V6UI) window.V6UI.createPlaylistPrompt(); } },
  { label: 'Scan & Index Storage', hint: 'Index', icon: 'sync', run: () => scanStorage() },
  { label: 'Switch Theme (AMOLED / Slate / White)', hint: 'Theme', icon: 'moon', run: () => cycleTheme() },
  { label: 'Keyboard Shortcuts', hint: '?', icon: 'settings', run: () => openShortcutsModal() },
  { label: 'Copy Server URL', hint: 'Share', icon: 'copy', run: () => copyPrimaryAddress() },
];

function openShortcutsModal() {
  const rows = [
    ['Ctrl / ⌘ + K', 'Open Command Palette'],
    ['/', 'Focus search on current screen'],
    ['?', 'Show keyboard shortcuts'],
    ['G then H / F / P', 'Jump to Library / Files / Photos'],
    ['G then M / U / C', 'Jump to Movies / Music / Camera'],
    ['G then D / A / S', 'Jump to Devices / Health / Settings'],
    ['Esc', 'Close active menu, modal, or player'],
    ['← / → (Player/Photos)', 'Seek ±10s or previous/next photo'],
    ['Space / M / F (Player)', 'Play-Pause / Mute / Fullscreen'],
  ];
  infoModal({
    title: 'Keyboard Shortcuts',
    html: `<div class="list-clean">${rows.map(([k, desc]) => `
      <div class="list-item">
        <span class="text-sec" style="font-size:13px;">${esc(desc)}</span>
        <span class="kbd">${esc(k)}</span>
      </div>`).join('')}</div>`,
  });
}

function openCmdPalette() {
  rememberFocus();
  cmdSelectedIdx = 0;
  document.getElementById('cmdBackdrop').classList.remove('hidden');
  notifyOverlayOpen('cmdPalette');
  const inp = document.getElementById('cmdInput');
  inp.value = '';
  renderCmdItems();
  setTimeout(() => inp.focus(), 20);
}

function closeCmdPalette() {
  document.getElementById('cmdBackdrop').classList.add('hidden');
  notifyOverlayClose('cmdPalette');
  restoreFocus();
}

function renderCmdItems() {
  const q = document.getElementById('cmdInput').value.trim().toLowerCase();
  cmdFiltered = CMD_ACTIONS.filter((a) => !q || a.label.toLowerCase().includes(q) || a.hint.toLowerCase().includes(q));
  if (cmdSelectedIdx >= cmdFiltered.length) cmdSelectedIdx = 0;
  document.getElementById('cmdList').innerHTML = cmdFiltered.map((a, i) => `
    <button type="button" class="cmd-item ${i === cmdSelectedIdx ? 'selected' : ''}" role="option" aria-selected="${i === cmdSelectedIdx}" onclick="runCmdIdx(${i})">
      ${iconSvg(a.icon, 'ic ic-sm')}
      <span>${esc(a.label)}</span>
      <span class="cmd-hint">${esc(a.hint)}</span>
    </button>`).join('') || '<div class="muted" style="padding:18px;text-align:center;">No matching commands</div>';
}

function runCmdIdx(i) {
  const act = cmdFiltered[i];
  closeCmdPalette();
  if (act) act.run();
}

function handleCmdKey(e) {
  if (e.key === 'ArrowDown') { e.preventDefault(); cmdSelectedIdx = Math.min(cmdFiltered.length - 1, cmdSelectedIdx + 1); renderCmdItems(); }
  else if (e.key === 'ArrowUp') { e.preventDefault(); cmdSelectedIdx = Math.max(0, cmdSelectedIdx - 1); renderCmdItems(); }
  else if (e.key === 'Enter') { e.preventDefault(); runCmdIdx(cmdSelectedIdx); }
  else if (e.key === 'Escape') { closeCmdPalette(); }
}

let gChordUntil = 0;

document.addEventListener('keydown', (e) => {
  const tag = (document.activeElement && document.activeElement.tagName) || '';
  const typing = ['INPUT', 'TEXTAREA', 'SELECT'].includes(tag);

  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    if (!currentUser) return;
    e.preventDefault();
    openCmdPalette();
    return;
  }
  if (e.key === 'Escape') {
    hideFileContextMenu();
    if (!document.getElementById('cmdBackdrop').classList.contains('hidden')) closeCmdPalette();
    else if (!document.getElementById('syncDrawerBackdrop').classList.contains('hidden')) closeSyncDrawer();
    else if (!document.getElementById('genericModal').classList.contains('hidden')) closeGenericModal(null);
    else if (!document.getElementById('previewModal').classList.contains('hidden')) closePreview();
    else if (!document.getElementById('registerAppModal').classList.contains('hidden')) closeModal('registerAppModal');
    else if (!document.getElementById('videoPlayerModal').classList.contains('hidden')) closeVideoPlayer();
    else if (document.getElementById('sidebar').classList.contains('open')) closeSidebar();
    return;
  }
  if (!typing && currentUser && !e.metaKey && !e.ctrlKey && !e.altKey) {
    const k = e.key.toLowerCase();
    if (e.key === '?') { e.preventDefault(); openShortcutsModal(); return; }
    if (e.key === '/') {
      const searchMap = { files: 'fileSearchIn', photos: 'photoSearchIn', music: 'musicSearchIn', security: 'auditSearchIn' };
      const targetId = searchMap[currentTab];
      const inp = targetId && document.getElementById(targetId);
      e.preventDefault();
      if (inp) inp.focus();
      else openCmdPalette();
      return;
    }
    if (Date.now() < gChordUntil) {
      gChordUntil = 0;
      const jump = { h: 'overview', f: 'files', p: 'photos', m: 'media', u: 'music', c: 'cctv', d: 'devices', a: 'admin', s: 'settings' };
      if (jump[k]) { e.preventDefault(); switchTab(jump[k]); return; }
    }
    if (k === 'g') { gChordUntil = Date.now() + 900; return; }
  }
  const modalClosed = document.getElementById('genericModal').classList.contains('hidden');
  if (!typing && modalClosed && !document.getElementById('previewModal').classList.contains('hidden')) {
    if (e.key === 'ArrowRight') stepLightbox(1);
    else if (e.key === 'ArrowLeft') stepLightbox(-1);
  }
  if (!typing && modalClosed && !document.getElementById('videoPlayerModal').classList.contains('hidden')) {
    const v = document.getElementById('vpVideo');
    if (e.key === ' ') { e.preventDefault(); v.paused ? v.play() : v.pause(); }
    else if (e.key === 'ArrowRight') vpSeekRel(10);
    else if (e.key === 'ArrowLeft') vpSeekRel(-10);
    else if (e.key === 'ArrowUp') { e.preventDefault(); v.volume = Math.min(1, v.volume + 0.1); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); v.volume = Math.max(0, v.volume - 0.1); }
    else if (e.key.toLowerCase() === 'm') v.muted = !v.muted;
    else if (e.key.toLowerCase() === 'f') vpFullscreen();
    else if (e.key.toLowerCase() === 'p') vpTogglePip();
    else if (e.key.toLowerCase() === 'i') vpToggleDiagnostics();
    else if (e.key.toLowerCase() === 'c') vpCycleSubtitles();
  }
});

// ============================================================================
// v4: DRIVE VERSIONS, PERMISSIONS & INTEGRITY SCAN
// ============================================================================

async function openVersionsSheet(fileId, name) {
  try {
    const d = await api(`/api/files/${encodeURIComponent(fileId)}/versions`);
    const vers = d.versions || [];
    const html = vers.length
      ? `<div class="list-clean">${vers.map((v) => `
          <div class="list-item">
            <div class="grow">
              <div class="item-title">Version ${v.version_num}</div>
              <div class="item-meta tnum">${fmtBytes(v.size_bytes)} · ${new Date(v.created_at * 1000).toLocaleString()}</div>
            </div>
            <div class="row-nowrap">
              <button type="button" class="xs primary" onclick="restoreFileVersion('${escJs(fileId)}','${escJs(v.id)}')">Restore</button>
              <button type="button" class="xs danger" onclick="deleteFileVersion('${escJs(fileId)}','${escJs(v.id)}','${escJs(name)}')">Delete</button>
            </div>
          </div>`).join('')}</div>`
      : `<div class="empty-state" style="padding:24px;"><span>No previous versions saved yet. Overwriting this file will preserve up to 5 prior versions automatically.</span></div>`;
    infoModal({ title: `Versions — ${name}`, html });
  } catch (e) { toast(e.message, 'danger'); }
}

async function restoreFileVersion(fileId, versionId) {
  try {
    await api(`/api/files/${encodeURIComponent(fileId)}/versions/${encodeURIComponent(versionId)}/restore`, { method: 'POST' });
    closeGenericModal();
    toast('Version restored', 'ok');
    refreshCurrentDriveView();
  } catch (e) { toast(e.message, 'danger'); }
}

async function deleteFileVersion(fileId, versionId, name) {
  try {
    await api(`/api/files/${encodeURIComponent(fileId)}/versions/${encodeURIComponent(versionId)}`, { method: 'DELETE' });
    toast('Version deleted', 'ok');
    openVersionsSheet(fileId, name);
  } catch (e) { toast(e.message, 'danger'); }
}

async function openPermissionsSheet(fileId, name) {
  try {
    const d = await api(`/api/files/${encodeURIComponent(fileId)}/permissions`);
    let users = [];
    if (currentUser && currentUser.role === 'admin') {
      const ur = await api('/api/admin/users').catch(() => ({ users: [] }));
      users = (ur.users || []).filter((u) => u.id !== currentUser.id);
    }
    const grantsHtml = (d.grants || []).map((g) => `
      <div class="list-item">
        <div class="grow"><strong>${esc(g.username)}</strong> <span class="badge">${esc(g.level)}</span></div>
        <button type="button" class="xs danger" onclick="revokeFilePerm('${escJs(fileId)}',${Number(g.user_id)},'${escJs(name)}')">Revoke</button>
      </div>`).join('') || '<div class="muted" style="font-size:12.5px;padding:6px 0;">No explicit per-user overrides.</div>';

    const addGrantHtml = users.length ? `
      <div class="row" style="margin-top:8px;">
        <select id="permUserSel" class="grow">${users.map((u) => `<option value="${Number(u.id)}">${esc(u.username)}</option>`).join('')}</select>
        <select id="permLvlSel"><option value="read">Read</option><option value="write">Write</option></select>
        <button type="button" class="sm primary" onclick="grantFilePerm('${escJs(fileId)}','${escJs(name)}')">Grant</button>
      </div>` : '';

    infoModal({
      title: `Permissions — ${name}`,
      html: `<div class="stack">
        <div class="between">
          <div>
            <strong style="font-size:13px;">Visibility</strong>
            <div class="muted" style="font-size:12px;">Shared lets all Alpha Cloud users access this file</div>
          </div>
          <select id="permVisSel" onchange="updateFileVis('${escJs(fileId)}',this.value,'${escJs(name)}')">
            <option value="shared" ${d.visibility === 'shared' ? 'selected' : ''}>Shared</option>
            <option value="private" ${d.visibility === 'private' ? 'selected' : ''}>Private</option>
          </select>
        </div>
        <div class="list-clean">${grantsHtml}</div>
        ${addGrantHtml}
      </div>`,
    });
  } catch (e) { toast(e.message, 'danger'); }
}

async function updateFileVis(fileId, vis, name) {
  try {
    await api(`/api/files/${encodeURIComponent(fileId)}/visibility`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ visibility: vis }),
    });
    toast(`Visibility set to ${vis}`, 'ok');
    refreshCurrentDriveView();
    openPermissionsSheet(fileId, name);
  } catch (e) { toast(e.message, 'danger'); }
}

async function grantFilePerm(fileId, name) {
  const uid = Number(document.getElementById('permUserSel')?.value || 0);
  const lvl = document.getElementById('permLvlSel')?.value || 'read';
  if (!uid) return;
  try {
    await api(`/api/files/${encodeURIComponent(fileId)}/permissions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user_id: uid, level: lvl }),
    });
    toast('Permission granted', 'ok');
    openPermissionsSheet(fileId, name);
  } catch (e) { toast(e.message, 'danger'); }
}

async function revokeFilePerm(fileId, uid, name) {
  try {
    await api(`/api/files/${encodeURIComponent(fileId)}/permissions/${uid}`, { method: 'DELETE' });
    toast('Permission revoked', 'ok');
    openPermissionsSheet(fileId, name);
  } catch (e) { toast(e.message, 'danger'); }
}

async function startIntegrityScan() {
  try {
    await api('/api/storage/integrity-scan', { method: 'POST' });
    toast('Integrity scan started (view progress in Settings)', 'sync', 3200);
  } catch (e) { toast(e.message, 'danger'); }
}

// ============================================================================
// v4: NETFLIX-STYLE MEDIA HUB, VIDEO PLAYER, SUBTITLES, MUSIC & CAST
// ============================================================================

let mediaHomeData = null;
let cinemaCategory = 'all';
let vpCurrent = null;
let vpProgressTimer = null;
let vpDiagTimer = null;
let vpActiveMode = 'direct';
let musicTracks = [];
let musicIdx = -1;

function detectClientCodecs() {
  const v = document.createElement('video');
  const test = (m) => { const r = v.canPlayType(m); return r === 'probably' ? 'yes' : r === 'maybe' ? 'maybe' : 'no'; };
  return {
    h264: test('video/mp4; codecs="avc1.42E01E, mp4a.40.2"'),
    hevc: test('video/mp4; codecs="hvc1.1.6.L93.B0"'),
    vp9: test('video/webm; codecs="vp9, opus"'),
    av1: test('video/mp4; codecs="av01.0.05M.08"'),
    mkv: test('video/x-matroska'),
    ac3: test('audio/mp4; codecs="ac-3"'),
    eac3: test('audio/mp4; codecs="ec-3"'),
    hlsNative: test('application/vnd.apple.mpegurl'),
    hlsJs: !!(window.Hls && window.Hls.isSupported()),
  };
}

function setCinemaCategory(cat) {
  cinemaCategory = cat || 'all';
  document.querySelectorAll('#cinemaCatBar .chip').forEach((c) => c.classList.toggle('active', c.dataset.cat === cinemaCategory));
  renderCinemaView();
}

async function openParentalModal() {
  const cur = mediaHomeData?.parental_max_rating || '';
  const res = await openFormModal({
    title: 'Parental Content Filter',
    note: 'Hide titles rated above this ceiling for your account. Unrated personal videos stay visible.',
    fields: [{
      name: 'max_rating',
      label: 'Maximum content rating',
      type: 'select',
      value: cur,
      options: [
        { value: '', label: 'Allow All Ratings' },
        { value: 'G', label: 'G / TV-G (Everyone)' },
        { value: 'PG', label: 'PG / TV-PG' },
        { value: 'PG-13', label: 'PG-13 / TV-14' },
        { value: 'R', label: 'R / TV-MA' },
      ],
    }],
    submitText: 'Apply',
  });
  if (!res) return;
  try {
    await api('/api/auth/parental', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ max_content_rating: res.max_rating }),
    });
    toast(res.max_rating ? `Filter set to ${res.max_rating} and below` : 'Parental filter cleared', 'ok');
    loadMediaHome();
  } catch (e) { toast(e.message, 'danger'); }
}

function fmtDuration(s) {
  if (!s || Number.isNaN(s)) return '';
  const tot = Math.floor(s);
  const h = Math.floor(tot / 3600);
  const m = Math.floor((tot % 3600) / 60);
  const sec = tot % 60;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}:${String(sec).padStart(2, '0')}`;
}

async function loadMediaHome() {
  try {
    const d = await api('/api/media/home');
    mediaHomeData = d;
    musicTracks = d.music || [];
    const navMus = document.getElementById('navMusicCount');
    if (navMus) navMus.textContent = String(musicTracks.length);
    const pBtn = document.getElementById('mediaParentalBtn');
    if (pBtn) pBtn.textContent = d.parental_max_rating ? `Rating: ≤ ${d.parental_max_rating}` : 'Rating: All';
    if (currentTab === 'music') renderMusicPage();
    renderCinemaView();
  } catch (e) { toast(e.message, 'danger'); }
}

function renderCinemaView() {
  const d = mediaHomeData;
  const hero = document.getElementById('mediaHero');
  const shelves = document.getElementById('mediaShelves');
  const empty = document.getElementById('mediaEmpty');
  if (!d || !hero || !shelves || !empty) return;

  const totalVideo = (d.movies?.length || 0) + (d.series?.length || 0) + (d.documentaries?.length || 0) + (d.anime?.length || 0) + (d.personal?.length || 0);
  if (!totalVideo) {
    hero.classList.add('hidden');
    shelves.innerHTML = '';
    empty.classList.remove('hidden');
    return;
  }
  empty.classList.add('hidden');

  if (d.spotlight && cinemaCategory === 'all') {
    const sp = d.spotlight;
    const pct = sp.duration_s ? Math.min(100, Math.round(((sp.position_s || 0) / sp.duration_s) * 100)) : 0;
    const playLbl = pct > 2 && !sp.completed ? `Resume (${fmtDuration(sp.position_s)})` : 'Play';
    const artUrl = sp.has_backdrop ? `/api/media/${encodeURIComponent(sp.id)}/backdrop` : (sp.has_poster ? `/api/media/${encodeURIComponent(sp.id)}/poster` : '');
    const playMode = sp.direct_play_ok ? 'Direct Play' : (sp.remux_ok ? 'Remux Ready' : 'HLS');
    const chips = [sp.year, sp.content_rating || null, sp.hdr_format || null, sp.duration_s ? fmtDuration(sp.duration_s) : null, sp.video_codec?.toUpperCase(), playMode].filter(Boolean);
    hero.innerHTML = `
      ${artUrl ? `<img class="media-hero-bg" src="${artUrl}" alt="" />` : ''}
      <div class="media-hero-scrim"></div>
      <div class="media-hero-body">
        <div class="media-hero-eyebrow">${sp.kind === 'episode' ? 'Featured Series' : 'Featured in Cinema'}</div>
        <div class="row" style="gap:6px;">${chips.map((c) => `<span class="badge ${c === 'HDR10' || c === 'HLG' ? 'hdr' : ''}">${esc(c)}</span>`).join('')}</div>
        <h1 class="media-hero-title">${esc(sp.show_title ? `${sp.show_title} — S${sp.season_num || 1}E${sp.episode_num || 1}` : sp.title)}</h1>
        ${sp.overview ? `<p class="media-hero-overview">${esc(sp.overview)}</p>` : ''}
        <div class="row" style="margin-top:6px;">
          <button type="button" class="primary lg" onclick="openVideoPlayer('${escJs(sp.id)}')">${iconSvg('play', 'ic ic-sm')} <span>${playLbl}</span></button>
          ${sp.has_trailer ? `<button type="button" class="lg" onclick="openTrailerModal('${escJs(sp.id)}','${escJs(sp.title)}')">Trailer</button>` : ''}
          <button type="button" class="lg" onclick="openMediaDetailModal('${escJs(sp.id)}')">Details</button>
          <button type="button" class="lg" onclick="quickToggleWatchlist('${escJs(sp.id)}', ${!sp.in_watchlist})">${sp.in_watchlist ? '✓ Watchlist' : '+ Watchlist'}</button>
        </div>
      </div>`;
    hero.classList.remove('hidden');
  } else {
    hero.classList.add('hidden');
  }

  const posterCard = (it, wide = false) => {
    const pct = it.duration_s && it.position_s ? Math.min(100, Math.round((it.position_s / it.duration_s) * 100)) : 0;
    const sub = it.kind === 'episode'
      ? `S${it.season_num || 1}E${it.episode_num || 1} · ${it.title}`
      : [it.year, it.duration_s ? fmtDuration(it.duration_s) : null, it.user_rating ? `★ ${it.user_rating}` : null].filter(Boolean).join(' · ');
    const badge = it.hdr_format ? it.hdr_format : (!it.direct_play_ok ? (it.remux_ok ? 'REMUX' : 'HLS') : (it.height >= 1080 ? 'HD' : ''));
    return `<button type="button" class="poster-card ${wide ? 'wide' : ''}" onclick="openMediaDetailModal('${escJs(it.id)}')">
      <div class="poster-art">
        ${it.has_poster ? `<img loading="lazy" src="/api/media/${encodeURIComponent(it.id)}/poster" alt="${esc(it.title)}" />` : iconSvg('play', 'ic ic-lg')}
        <span class="poster-play-hover"><span class="poster-play-circle">${iconSvg('play', 'ic ic-sm')}</span></span>
        ${badge ? `<span class="poster-badge">${esc(badge)}</span>` : ''}
        ${pct > 1 ? `<div class="poster-progress"><span style="width:${pct}%"></span></div>` : ''}
      </div>
      <span class="poster-title">${esc(it.kind === 'episode' ? (it.show_title || it.title) : it.title)}</span>
      <span class="poster-sub">${esc(sub || 'Video')}</span>
    </button>`;
  };

  const shelf = (title, items, wide = false, showCount = true) => {
    if (!items || !items.length) return '';
    return `<div class="media-shelf-hdr"><h3 class="media-shelf-title">${esc(title)}</h3>${showCount ? `<span class="muted tnum" style="font-size:12px;">${items.length}</span>` : ''}</div>
      <div class="media-shelf">${items.map((x) => posterCard(x, wide)).join('')}</div>`;
  };

  const seriesShelf = (list) => {
    if (!list || !list.length) return '';
    return `<div class="media-shelf-hdr"><h3 class="media-shelf-title">Series</h3><span class="muted tnum" style="font-size:12px;">${list.length}</span></div>
      <div class="media-shelf">${list.map((s) => `
        <button type="button" class="poster-card" onclick="openSeriesSheet('${escJs(s.show_title)}')">
          <div class="poster-art">
            ${s.has_poster ? `<img loading="lazy" src="/api/media/${encodeURIComponent(s.rep_id)}/poster" alt="${esc(s.show_title)}" />` : iconSvg('video', 'ic ic-lg')}
            <span class="poster-play-hover"><span class="poster-play-circle">${iconSvg('play', 'ic ic-sm')}</span></span>
            <span class="poster-badge">${s.season_count}S · ${s.episode_count}E</span>
          </div>
          <span class="poster-title">${esc(s.show_title)}</span>
          <span class="poster-sub">${s.episode_count} episode${s.episode_count === 1 ? '' : 's'}</span>
        </button>`).join('')}</div>`;
  };

  if (cinemaCategory === 'movie') { shelves.innerHTML = shelf('Movies', d.movies) || '<div class="card empty-state"><span>No movies indexed yet.</span></div>'; return; }
  if (cinemaCategory === 'series') { shelves.innerHTML = seriesShelf(d.series) || '<div class="card empty-state"><span>No series indexed yet.</span></div>'; return; }
  if (cinemaCategory === 'documentary') { shelves.innerHTML = shelf('Documentaries', d.documentaries) || '<div class="card empty-state"><span>No documentaries found. Place files in /Documentaries/ or set a title\'s category.</span></div>'; return; }
  if (cinemaCategory === 'anime') { shelves.innerHTML = shelf('Anime', d.anime) || '<div class="card empty-state"><span>No anime found. Place files in /Anime/ or set a title\'s category.</span></div>'; return; }
  if (cinemaCategory === 'personal') { shelves.innerHTML = shelf('Personal Videos', d.personal) || '<div class="card empty-state"><span>No personal videos found. Place files in /Personal/ or /Videos/.</span></div>'; return; }
  if (cinemaCategory === 'watchlist') { shelves.innerHTML = shelf('My Watchlist', d.watchlist) || '<div class="card empty-state"><span>Your watchlist is empty.</span></div>'; return; }

  const parts = [
    shelf('Continue Watching', d.continue_watching, true, false),
    shelf('Recommended For You', d.recommended, false, false),
    shelf('Trending in Your Library', d.trending, false, false),
    shelf('My Watchlist', d.watchlist, false, true),
    shelf('Recently Added', d.recently_added, false, false),
    shelf('Movies', d.movies),
    seriesShelf(d.series),
    shelf('Documentaries', d.documentaries),
    shelf('Anime', d.anime),
    shelf('Personal Videos', d.personal),
  ].filter(Boolean);
  shelves.innerHTML = parts.join('');
}

function openTrailerModal(mediaId, title) {
  const url = `/api/media/${encodeURIComponent(mediaId)}/trailer`;
  infoModal({
    title: `Trailer — ${title}`,
    html: `<div class="player-wrap"><video controls autoplay playsinline src="${url}" style="width:100%;height:100%;"></video></div>`,
  });
}

async function setMediaRating(mediaId, stars) {
  try {
    await api(`/api/media/${encodeURIComponent(mediaId)}/rating`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rating: stars }),
    });
    toast(stars ? `Rated ${stars} / 5` : 'Rating cleared', 'ok', 1800);
    await loadMediaHome();
    openMediaDetailModal(mediaId);
  } catch (e) { toast(e.message, 'danger'); }
}

async function openMediaDetailModal(mediaId) {
  try {
    const d = await api(`/api/media/${encodeURIComponent(mediaId)}`);
    const codecs = detectClientCodecs();
    const playBadge = d.direct_play_ok ? 'Direct Play' : (d.remux_ok ? 'Remux Ready' : 'HLS Needed');
    const chips = [d.year, d.content_rating || null, d.hdr_format || null, d.duration_s ? fmtDuration(d.duration_s) : null, d.width && d.height ? `${d.width}×${d.height}` : null, d.video_codec?.toUpperCase(), d.audio_codec?.toUpperCase(), playBadge].filter(Boolean);
    const pct = d.duration_s && d.position_s ? Math.min(100, Math.round((d.position_s / d.duration_s) * 100)) : 0;
    const curRating = d.user_rating || 0;
    const starsHtml = [1, 2, 3, 4, 5].map((n) => `<button type="button" class="star-btn ${n <= curRating ? 'lit' : ''}" onclick="setMediaRating('${escJs(d.id)}', ${n === curRating ? 0 : n})" aria-label="Rate ${n} stars">★</button>`).join('');
    const audioList = (d.audio_tracks || []).map((a) => `${esc(a.label || a.lang)} (${esc(a.codec)}${a.surround ? ' · surround' : ''})`).join(', ');
    const chaptersHtml = (d.chapters || []).length ? `<div style="margin-top:8px;"><div class="muted" style="font-size:11.5px;font-weight:600;margin-bottom:4px;">Chapters</div><div class="vp-chapters">${d.chapters.map((c) => `<button type="button" class="chip" onclick="closeGenericModal(); openVideoPlayer('${escJs(d.id)}', ${Number(c.start_s) || 0})">${esc(c.title)} · ${fmtDuration(c.start_s)}</button>`).join('')}</div></div>` : '';
    const genresHtml = (d.genres || []).length ? `<div class="row" style="gap:5px;margin-top:4px;">${d.genres.map((g) => `<span class="badge brand">${esc(g)}</span>`).join('')}</div>` : '';
    const compatNote = (d.container === 'mkv' || d.video_codec === 'hevc' && codecs.hevc === 'no')
      ? `<div class="callout info" style="margin-top:8px;padding:8px 10px;font-size:12px;"><span>This browser reports limited native support for ${esc(d.container?.toUpperCase() || '')}/${esc(d.video_codec?.toUpperCase() || '')}. Use <strong>Remux HLS</strong> or <strong>HLS 720p</strong> inside the player if needed.</span></div>`
      : '';
    infoModal({
      title: d.show_title ? `${d.show_title} — S${d.season_num || 1}E${d.episode_num || 1} · ${d.title}` : d.title,
      html: `<div class="media-detail-split">
        <div class="media-detail-poster">
          ${d.has_poster ? `<img src="/api/media/${encodeURIComponent(d.id)}/poster" alt="${esc(d.title)}" />` : `<div style="height:100%;display:grid;place-items:center;color:var(--muted);">${iconSvg('play', 'ic ic-xl')}</div>`}
        </div>
        <div class="stack-sm">
          <div class="row" style="gap:6px;">${chips.map((c) => `<span class="badge ${c === 'HDR10' || c === 'HLG' ? 'hdr' : ''}">${esc(c)}</span>`).join('')}</div>
          ${genresHtml}
          <div class="row" style="gap:6px;margin-top:4px;">
            <span class="muted" style="font-size:12px;">Your rating:</span>
            <span class="star-row">${starsHtml}</span>
          </div>
          ${d.overview ? `<p style="margin:4px 0;font-size:13.5px;color:var(--text-sec);line-height:1.55;">${esc(d.overview)}</p>` : '<p class="muted" style="font-size:13px;">No overview available yet.</p>'}
          ${audioList ? `<div class="muted" style="font-size:12px;">Audio: ${audioList}</div>` : ''}
          ${compatNote}
          <div class="row" style="margin-top:8px;">
            <button type="button" class="primary" onclick="closeGenericModal(); openVideoPlayer('${escJs(d.id)}')">${iconSvg('play', 'ic ic-sm')} <span>${pct > 2 && !d.completed ? 'Resume' : 'Play'}</span></button>
            ${d.has_trailer ? `<button type="button" onclick="openTrailerModal('${escJs(d.id)}','${escJs(d.title)}')">Trailer</button>` : ''}
            <button type="button" onclick="quickToggleWatchlist('${escJs(d.id)}', ${!d.in_watchlist}); closeGenericModal();">${d.in_watchlist ? '✓ Watchlist' : '+ Watchlist'}</button>
            <a class="btn sm" href="/api/media/${encodeURIComponent(d.id)}/stream?download=true" download>Download</a>
          </div>
          ${chaptersHtml}
        </div>
      </div>`,
    });
  } catch (e) { toast(e.message, 'danger'); }
}

function vpFullscreen() {
  const stage = document.getElementById('vpStage') || document.getElementById('vpVideo');
  if (!stage) return;
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  else if (stage.requestFullscreen) stage.requestFullscreen().catch(() => {});
}

async function vpTogglePip() {
  const v = document.getElementById('vpVideo');
  if (!v || !document.pictureInPictureEnabled) return;
  try {
    if (document.pictureInPictureElement) await document.exitPictureInPicture();
    else await v.requestPictureInPicture();
  } catch (e) { toast(e.message || 'PiP unavailable', 'warn'); }
}

function vpDoubleTapSeek(delta) {
  vpSeekRel(delta);
  const pill = document.getElementById('vpSeekFeedback');
  if (!pill) return;
  pill.textContent = delta < 0 ? `${delta}s` : `+${delta}s`;
  pill.className = `vp-seek-pill ${delta < 0 ? 'left' : 'right'}`;
  clearTimeout(vpDoubleTapSeek._t);
  vpDoubleTapSeek._t = setTimeout(() => pill.classList.add('hidden'), 650);
}

function vpCycleSubtitles() {
  const sel = document.getElementById('vpSubSel');
  if (!sel || sel.options.length <= 1) return;
  sel.selectedIndex = (sel.selectedIndex + 1) % sel.options.length;
  vpSelectSubtitle(sel.value);
  toast(`Subtitles: ${sel.options[sel.selectedIndex].text}`, 'ok', 1500);
}

function vpSelectAudio(idxStr) {
  const idx = Number(idxStr);
  if (vpHlsInstance && vpHlsInstance.audioTracks && vpHlsInstance.audioTracks.length > idx) {
    vpHlsInstance.audioTrack = idx;
    toast('Switched audio track', 'ok', 1600);
    return;
  }
  const v = document.getElementById('vpVideo');
  if (v && v.audioTracks && v.audioTracks.length > idx) {
    for (let i = 0; i < v.audioTracks.length; i++) v.audioTracks[i].enabled = (i === idx);
    toast('Switched audio track', 'ok', 1600);
  } else {
    toast('Switching embedded audio tracks requires HLS or browser audioTracks support', 'warn', 2800);
  }
}

function vpSkipMarker() {
  const v = document.getElementById('vpVideo');
  if (!vpCurrent || !v) return;
  const t = v.currentTime;
  if (vpCurrent.intro_start_s != null && vpCurrent.intro_end_s != null && t >= vpCurrent.intro_start_s && t < vpCurrent.intro_end_s) {
    v.currentTime = vpCurrent.intro_end_s;
    toast('Skipped intro', 'ok', 1400);
  } else if (vpCurrent.credits_start_s != null && t >= vpCurrent.credits_start_s && vpCurrent.next_episode) {
    openVideoPlayer(vpCurrent.next_episode.id);
  }
}

function vpUpdateSkipOverlay() {
  const btn = document.getElementById('vpSkipBtn');
  const v = document.getElementById('vpVideo');
  if (!btn || !vpCurrent || !v) return;
  const t = v.currentTime;
  if (vpCurrent.intro_start_s != null && vpCurrent.intro_end_s != null && t >= vpCurrent.intro_start_s && t < vpCurrent.intro_end_s) {
    btn.textContent = 'Skip Intro';
    btn.classList.remove('hidden');
  } else if (vpCurrent.credits_start_s != null && t >= vpCurrent.credits_start_s && vpCurrent.next_episode) {
    btn.textContent = 'Next Episode ›';
    btn.classList.remove('hidden');
  } else {
    btn.classList.add('hidden');
  }
}

function vpChangeQuality(mode) {
  if (!vpCurrent) return;
  if (mode === 'direct') {
    vpLoadStreamSource(vpCurrent, false);
    return;
  }
  if (vpCurrent.hls_ready && mode === 'remux') {
    vpLoadStreamSource(vpCurrent, true);
    return;
  }
  vpTriggerHls(mode);
}

function vpRetryStream() {
  if (!vpCurrent) return;
  document.getElementById('vpErrorBox')?.classList.add('hidden');
  vpLoadStreamSource(vpCurrent, vpActiveMode === 'hls');
}

function vpLoadStreamSource(d, useHls) {
  const v = document.getElementById('vpVideo');
  if (!v) return;
  document.getElementById('vpErrorBox')?.classList.add('hidden');
  if (vpHlsInstance) { try { vpHlsInstance.destroy(); } catch (_) {} vpHlsInstance = null; }
  vpActiveMode = useHls ? 'hls' : 'direct';
  const streamUrl = useHls
    ? `/api/media/${encodeURIComponent(d.id)}/hls/master.m3u8`
    : `/api/media/${encodeURIComponent(d.id)}/stream`;
  if (useHls && window.Hls && window.Hls.isSupported()) {
    vpHlsInstance = new window.Hls({ lowLatencyMode: false, maxBufferLength: 30 });
    vpHlsInstance.loadSource(streamUrl);
    vpHlsInstance.attachMedia(v);
    vpHlsInstance.on(window.Hls.Events.ERROR, (_ev, data) => {
      if (data && data.fatal) {
        const eb = document.getElementById('vpErrorBox');
        const em = document.getElementById('vpErrorMsg');
        if (em) em.textContent = `HLS stream error (${data.details || data.type}). Try Direct Play or retry.`;
        if (eb) eb.classList.remove('hidden');
      }
    });
  } else {
    v.src = streamUrl;
  }
  v.play().catch(() => {});
}

async function vpToggleDiagnostics() {
  const panel = document.getElementById('vpDiagPanel');
  if (!panel || !vpCurrent) return;
  const show = panel.classList.toggle('hidden') === false;
  if (!show) { clearInterval(vpDiagTimer); return; }
  const serverDiag = await api(`/api/media/${encodeURIComponent(vpCurrent.id)}/diagnostics`).catch(() => null);
  const render = () => {
    const v = document.getElementById('vpVideo');
    if (!v || !vpCurrent) return;
    const q = typeof v.getVideoPlaybackQuality === 'function' ? v.getVideoPlaybackQuality() : null;
    let bufAhead = 0;
    for (let i = 0; i < v.buffered.length; i++) {
      if (v.buffered.start(i) <= v.currentTime + 0.5 && v.buffered.end(i) >= v.currentTime) {
        bufAhead = Math.max(0, v.buffered.end(i) - v.currentTime);
        break;
      }
    }
    const client = detectClientCodecs();
    const kvs = [
      ['Mode', vpActiveMode === 'hls' ? 'HLS Adaptive' : 'Direct Play'],
      ['Container / Codecs', `${vpCurrent.container || '--'} · ${vpCurrent.video_codec || '--'} / ${vpCurrent.audio_codec || '--'}`],
      ['Actual Output', v.videoWidth ? `${v.videoWidth}×${v.videoHeight}` : 'loading…'],
      ['HDR / Audio', `${vpCurrent.hdr_format || 'SDR'} · ${(vpCurrent.audio_tracks || []).length || 1} track(s)`],
      ['Buffer Ahead', `${bufAhead.toFixed(1)}s`],
      ['Dropped Frames', q ? `${q.droppedVideoFrames} / ${q.totalVideoFrames}` : 'n/a'],
      ['Client HEVC / MKV', `${client.hevc} / ${client.mkv}`],
      ['Server Thermal', serverDiag ? `${serverDiag.thermal_state} (${serverDiag.battery_temp_c ?? '--'}°C)` : '--'],
      ['HW Accel', serverDiag?.ffmpeg?.h264_mediacodec ? 'MediaCodec (fallback libx264)' : 'CPU libx264'],
      ['File Status', serverDiag ? (serverDiag.file_online ? 'Online' : 'DISCONNECTED') : '--'],
    ];
    panel.innerHTML = kvs.map(([k, val]) => `<div class="vp-diag-kv"><span>${esc(k)}</span><span>${esc(val)}</span></div>`).join('');
  };
  render();
  clearInterval(vpDiagTimer);
  vpDiagTimer = setInterval(render, 1200);
}

async function openMediaMarkersModal() {
  if (!vpCurrent) return;
  const r = await openFormModal({
    title: 'Categories, Rating & Skip Markers',
    note: 'Only markers you set here are used for Skip Intro / Next Episode.',
    fields: [
      { name: 'category', label: 'Category', type: 'select', value: vpCurrent.category || 'movie', options: [
        { value: 'movie', label: 'Movie' }, { value: 'series', label: 'Series' },
        { value: 'documentary', label: 'Documentary' }, { value: 'anime', label: 'Anime' },
        { value: 'personal', label: 'Personal Video' },
      ] },
      { name: 'genres', label: 'Genres (comma-separated)', value: (vpCurrent.genres || []).join(', '), placeholder: 'Sci-Fi, Thriller' },
      { name: 'content_rating', label: 'Content Rating', value: vpCurrent.content_rating || '', placeholder: 'PG-13, TV-14, R…' },
      { name: 'intro_start', label: 'Intro start (seconds, optional)', type: 'number', value: vpCurrent.intro_start_s ?? '' },
      { name: 'intro_end', label: 'Intro end (seconds, optional)', type: 'number', value: vpCurrent.intro_end_s ?? '' },
      { name: 'credits_start', label: 'Credits start (seconds, optional)', type: 'number', value: vpCurrent.credits_start_s ?? '' },
    ],
    submitText: 'Save',
  });
  if (!r) return;
  try {
    await api(`/api/media/${encodeURIComponent(vpCurrent.id)}/markers`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        category: r.category,
        genres: String(r.genres || '').split(',').map((s) => s.trim()).filter(Boolean),
        content_rating: r.content_rating,
        intro_start_s: r.intro_start !== '' ? Number(r.intro_start) : null,
        intro_end_s: r.intro_end !== '' ? Number(r.intro_end) : null,
        credits_start_s: r.credits_start !== '' ? Number(r.credits_start) : null,
      }),
    });
    toast('Details & markers saved', 'ok');
    openVideoPlayer(vpCurrent.id);
  } catch (e) { toast(e.message, 'danger'); }
}

async function scanMediaLibrary() {
  toast('Scanning media folders…', 'sync', 2500);
  try {
    const r = await api('/api/media/scan', { method: 'POST' });
    toast(`Media scan complete: +${r.added || 0} new`, 'ok');
    loadMediaHome();
    loadOverview();
  } catch (e) { toast(e.message, 'danger'); }
}

function uploadMediaFiles(fileList) {
  if (!fileList || !fileList.length) return;
  initUploadEngineOnce();
  const arr = Array.from(fileList);
  for (const f of arr) {
    const target = /\.(mp3|flac|m4a|opus|ogg|wav)$/i.test(f.name) ? '/Music' : '/Movies';
    if (window.AlphaUpload) {
      window.AlphaUpload.enqueue([f], { dirPath: target, volumeId: 'auto', visibility: 'shared', targetKind: 'media' });
    } else {
      uploadQueue.push({ id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, file: f, dirPath: target, volumeId: 'auto', pct: 0, status: 'queued', error: '' });
    }
  }
  if (!window.AlphaUpload) {
    renderUploadDock();
    processUploadQueue().then(() => scanMediaLibrary());
  }
}

async function quickToggleWatchlist(id, add) {
  try {
    await api(`/api/media/${encodeURIComponent(id)}/watchlist?add=${add}`, { method: 'POST' });
    toast(add ? 'Added to Watchlist' : 'Removed from Watchlist', 'ok', 1800);
    loadMediaHome();
  } catch (e) { toast(e.message, 'danger'); }
}

function openSeriesSheet(showTitle) {
  const show = (mediaHomeData?.series || []).find((s) => s.show_title === showTitle);
  if (!show) return;
  const renderSeason = (sNum) => {
    const sea = show.seasons.find((x) => x.season_num === sNum) || show.seasons[0];
    return `<div class="chip-bar" style="margin-bottom:10px;">${show.seasons.map((x) =>
      `<button type="button" class="chip ${x.season_num === sea.season_num ? 'active' : ''}" onclick="switchSeriesSeason('${escJs(showTitle)}',${x.season_num})">Season ${x.season_num}</button>`
    ).join('')}</div>
    <div class="list-clean">${sea.episodes.map((ep) => {
      const pct = ep.duration_s && ep.position_s ? Math.min(100, Math.round((ep.position_s / ep.duration_s) * 100)) : 0;
      return `<div class="list-item list-item-clickable" onclick="closeGenericModal(); openVideoPlayer('${escJs(ep.id)}')">
        <div class="item-icon ${ep.completed ? 'ok' : 'brand'}">${iconSvg(ep.completed ? 'check' : 'play', 'ic ic-sm')}</div>
        <div class="grow">
          <div class="item-title truncate">E${ep.episode_num || 1} · ${esc(ep.title)}</div>
          <div class="item-meta tnum">${fmtDuration(ep.duration_s)}${pct > 1 && !ep.completed ? ` · ${pct}% watched` : (ep.completed ? ' · Watched' : '')}</div>
        </div>
      </div>`;
    }).join('')}</div>`;
  };
  infoModal({ title: showTitle, html: `<div id="seriesSheetBody">${renderSeason(show.seasons[0].season_num)}</div>` });
}

function switchSeriesSeason(showTitle, sNum) {
  const show = (mediaHomeData?.series || []).find((s) => s.show_title === showTitle);
  if (!show) return;
  const sea = show.seasons.find((x) => x.season_num === sNum);
  const el = document.getElementById('seriesSheetBody');
  if (!sea || !el) return;
  el.innerHTML = `<div class="chip-bar" style="margin-bottom:10px;">${show.seasons.map((x) =>
    `<button type="button" class="chip ${x.season_num === sea.season_num ? 'active' : ''}" onclick="switchSeriesSeason('${escJs(showTitle)}',${x.season_num})">Season ${x.season_num}</button>`
  ).join('')}</div>
  <div class="list-clean">${sea.episodes.map((ep) => `<div class="list-item list-item-clickable" onclick="closeGenericModal(); openVideoPlayer('${escJs(ep.id)}')">
    <div class="item-icon ${ep.completed ? 'ok' : 'brand'}">${iconSvg(ep.completed ? 'check' : 'play', 'ic ic-sm')}</div>
    <div class="grow">
      <div class="item-title truncate">E${ep.episode_num || 1} · ${esc(ep.title)}</div>
      <div class="item-meta tnum">${fmtDuration(ep.duration_s)}</div>
    </div>
  </div>`).join('')}</div>`;
}

let vpHlsInstance = null;
let musicShuffle = false;
let musicRepeat = false;

async function openVideoPlayer(mediaId, startAt = null) {
  try {
    const d = await api(`/api/media/${encodeURIComponent(mediaId)}`);
    vpCurrent = d;
    document.getElementById('vpTitle').textContent = d.show_title ? `${d.show_title} — S${d.season_num || 1}E${d.episode_num || 1} · ${d.title}` : d.title;
    document.getElementById('vpMeta').textContent = [d.year, d.content_rating || null, d.hdr_format || null, d.width && d.height ? `${d.width}×${d.height}` : null, d.video_codec?.toUpperCase(), d.audio_codec?.toUpperCase(), d.direct_play_ok ? 'Direct Play' : (d.remux_ok ? 'Remux Ready' : 'May need HLS')].filter(Boolean).join(' · ');

    const v = document.getElementById('vpVideo');
    if (vpHlsInstance) { try { vpHlsInstance.destroy(); } catch (_) {} vpHlsInstance = null; }
    v.innerHTML = '';
    const subSel = document.getElementById('vpSubSel');
    subSel.innerHTML = '<option value="">Subtitles Off</option>';
    (d.subtitles || []).forEach((s, idx) => {
      const tr = document.createElement('track');
      tr.kind = 'subtitles';
      tr.label = s.label;
      tr.srclang = s.lang;
      tr.src = `/api/media/${encodeURIComponent(mediaId)}/subtitles/${encodeURIComponent(s.id)}`;
      if (s.is_default) tr.default = true;
      v.appendChild(tr);
      subSel.innerHTML += `<option value="${idx}" ${s.is_default ? 'selected' : ''}>${esc(s.label)}</option>`;
    });

    const audioSel = document.getElementById('vpAudioSel');
    if (audioSel) {
      const atracks = d.audio_tracks || [];
      if (atracks.length > 1) {
        audioSel.innerHTML = atracks.map((a, i) => `<option value="${i}">${esc(a.label || a.lang)} · ${esc(a.codec)}</option>`).join('');
        audioSel.classList.remove('hidden');
      } else {
        audioSel.classList.add('hidden');
      }
    }

    const chapBar = document.getElementById('vpChaptersBar');
    if (chapBar) {
      const chs = d.chapters || [];
      if (chs.length) {
        chapBar.innerHTML = chs.map((c) => `<button type="button" class="chip" onclick="const v=document.getElementById('vpVideo'); if(v) v.currentTime=${Number(c.start_s) || 0};">${esc(c.title)} · ${fmtDuration(c.start_s)}</button>`).join('');
        chapBar.classList.remove('hidden');
      } else {
        chapBar.classList.add('hidden');
      }
    }

    const pipBtn = document.getElementById('vpPipBtn');
    if (pipBtn) pipBtn.classList.toggle('hidden', !document.pictureInPictureEnabled);
    const dlUrl = `/api/media/${encodeURIComponent(mediaId)}/stream?download=true`;
    const dlBtn = document.getElementById('vpDlBtn');
    const errDl = document.getElementById('vpErrDlLink');
    if (dlBtn) dlBtn.href = dlUrl;
    if (errDl) errDl.href = dlUrl;
    document.getElementById('vpDiagPanel')?.classList.add('hidden');
    document.getElementById('vpSkipBtn')?.classList.add('hidden');
    clearInterval(vpDiagTimer);

    const qSel = document.getElementById('vpQualitySel');
    if (qSel) qSel.value = d.hls_ready ? 'remux' : 'direct';
    vpLoadStreamSource(d, !!d.hls_ready);

    v.playbackRate = Number(document.getElementById('vpSpeedSel').value || 1);
    document.getElementById('vpHlsBtn').textContent = d.hls_ready ? 'HLS Ready ✓' : (d.remux_ok ? 'Remux HLS' : 'Prepare HLS');
    document.getElementById('vpTmdbBtn').classList.toggle('hidden', !(mediaHomeData?.tmdb_configured && d.kind !== 'track'));
    document.getElementById('vpWlBtn').textContent = d.in_watchlist ? '✓ In Watchlist' : '+ Watchlist';

    const nextBanner = document.getElementById('vpNextBanner');
    if (d.next_episode) {
      document.getElementById('vpNextTitle').textContent = `S${d.next_episode.season_num}E${d.next_episode.episode_num} · ${d.next_episode.title}`;
      document.getElementById('vpNextBtn').onclick = () => openVideoPlayer(d.next_episode.id);
      nextBanner.classList.remove('hidden');
    } else {
      nextBanner.classList.add('hidden');
    }

    openModal('videoPlayerModal');
    v.onloadedmetadata = () => {
      if (startAt != null && startAt >= 0 && startAt < v.duration) {
        v.currentTime = startAt;
      } else if (d.position_s > 5 && !d.completed && d.position_s < v.duration - 10) {
        v.currentTime = d.position_s;
      }
      v.play().catch(() => {});
    };
    v.onerror = () => {
      const eb = document.getElementById('vpErrorBox');
      const em = document.getElementById('vpErrorMsg');
      if (em) em.textContent = `Cannot direct-play ${d.container?.toUpperCase() || 'this'} (${d.video_codec || 'unknown'}/${d.audio_codec || 'unknown'}). Try Remux HLS, Transcode 720p, or Download.`;
      if (eb) eb.classList.remove('hidden');
    };
    v.ontimeupdate = vpUpdateSkipOverlay;
    v.onpause = saveVpProgress;

    if (vpProgressTimer) clearInterval(vpProgressTimer);
    vpProgressTimer = setInterval(saveVpProgress, 5000);
  } catch (e) { toast(e.message, 'danger'); }
}

function closeVideoPlayer() {
  saveVpProgress();
  if (vpProgressTimer) clearInterval(vpProgressTimer);
  if (vpDiagTimer) clearInterval(vpDiagTimer);
  if (vpHlsInstance) { try { vpHlsInstance.destroy(); } catch (_) {} vpHlsInstance = null; }
  const v = document.getElementById('vpVideo');
  v.onerror = null;
  v.ontimeupdate = null;
  v.onpause = null;
  v.pause();
  v.removeAttribute('src');
  v.load();
  document.getElementById('vpErrorBox')?.classList.add('hidden');
  document.getElementById('vpSkipBtn')?.classList.add('hidden');
  closeModal('videoPlayerModal');
  vpCurrent = null;
  if (currentTab === 'media') loadMediaHome();
}

async function vpTriggerHls(quality = 'auto') {
  if (!vpCurrent) return;
  try {
    await api(`/api/media/${encodeURIComponent(vpCurrent.id)}/hls/prepare?quality=${encodeURIComponent(quality)}`, { method: 'POST' });
    toast(`Queued ${quality === 'remux' ? 'zero-loss Remux' : `HLS (${quality})`} — check System Health / Settings → Background Jobs`, 'sync', 3800);
  } catch (e) { toast(e.message, 'danger'); }
}

async function saveVpProgress() {
  const v = document.getElementById('vpVideo');
  if (!vpCurrent || !v || !v.duration || Number.isNaN(v.currentTime)) return;
  try {
    await api(`/api/media/${encodeURIComponent(vpCurrent.id)}/progress`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ position_s: v.currentTime, duration_s: v.duration }),
    });
  } catch (_) {}
}

function vpSeekRel(delta) {
  const v = document.getElementById('vpVideo');
  if (v && v.duration) v.currentTime = Math.max(0, Math.min(v.duration, v.currentTime + delta));
}

function vpSetSpeed(rate) {
  const v = document.getElementById('vpVideo');
  if (v) v.playbackRate = Number(rate) || 1;
}

function vpSelectSubtitle(trackIdxStr) {
  const v = document.getElementById('vpVideo');
  if (!v) return;
  const tracks = v.textTracks;
  const target = trackIdxStr === '' ? -1 : Number(trackIdxStr);
  for (let i = 0; i < tracks.length; i++) {
    tracks[i].mode = (i === target) ? 'showing' : 'disabled';
  }
}

async function vpEnrichTmdb() {
  if (!vpCurrent) return;
  try {
    await api(`/api/media/${encodeURIComponent(vpCurrent.id)}/tmdb`, { method: 'POST' });
    toast('TMDB metadata updated', 'ok');
    openVideoPlayer(vpCurrent.id);
  } catch (e) { toast(e.message, 'danger'); }
}

async function vpToggleWatchlist() {
  if (!vpCurrent) return;
  const next = !vpCurrent.in_watchlist;
  await quickToggleWatchlist(vpCurrent.id, next);
  vpCurrent.in_watchlist = next;
  document.getElementById('vpWlBtn').textContent = next ? '✓ In Watchlist' : '+ Watchlist';
}

async function vpCastCurrent() {
  if (!vpCurrent) return;
  try {
    const d = await api(`/api/media/${encodeURIComponent(vpCurrent.id)}/cast-url`, { method: 'POST' });
    const v = document.getElementById('vpVideo');
    const canRemote = v && v.remote && typeof v.remote.prompt === 'function';
    infoModal({
      title: 'Cast to TV / Remote Player',
      html: `<div class="stack">
        <div class="muted" style="font-size:12.5px;">Signed LAN URL (valid 2h, no login needed on same Wi-Fi):</div>
        <div class="row-nowrap"><input class="full mono" readonly value="${esc(d.url)}" /><button type="button" class="primary sm" onclick="copyText('${escJs(d.url)}','Cast URL copied')">Copy</button></div>
        ${canRemote ? `<button type="button" class="sm" onclick="document.getElementById('vpVideo').remote.prompt().catch(()=>toast('No Cast receiver available','warn'))">Open Browser Cast Picker</button>` : ''}
      </div>`,
    });
  } catch (e) { toast(e.message, 'danger'); }
}

async function openCastModal() {
  try {
    const d = await api('/api/cast/devices');
    const devs = d.devices || [];
    const listHtml = devs.map((c) => `
      <div class="list-item">
        <div class="grow"><div class="item-title">${esc(c.name)}</div><div class="item-meta mono">${esc(c.ip)}:${c.port}</div></div>
        <button type="button" class="xs danger" onclick="deleteCastDev('${escJs(c.id)}')">Remove</button>
      </div>`).join('') || '<div class="muted" style="font-size:12.5px;padding:8px 0;">No Cast TVs saved yet.</div>';
    infoModal({
      title: 'Chromecast & TV Devices',
      html: `<div class="stack">
        <div class="callout info"><div style="font-size:12px;">mDNS discovery works best on LAN; Android Wi-Fi sometimes filters multicast. You can always add a TV IP manually or use the browser's Cast menu from the player.</div></div>
        <div class="list-clean">${listHtml}</div>
        <div class="row">
          <button type="button" class="sm grow" onclick="discoverCast()">Scan LAN (mDNS)</button>
          <button type="button" class="sm primary grow" onclick="addCastDevicePrompt()">+ Add TV IP</button>
        </div>
      </div>`,
    });
  } catch (e) { toast(e.message, 'danger'); }
}

async function discoverCast() {
  toast('Scanning LAN for Cast devices…', 'sync', 2500);
  try {
    const r = await api('/api/cast/discover', { method: 'POST' });
    toast(r.found ? `Found ${r.found} device(s)` : (r.note || 'No devices answered'), r.found ? 'ok' : 'warn', 3500);
    openCastModal();
  } catch (e) { toast(e.message, 'danger'); }
}

async function addCastDevicePrompt() {
  closeGenericModal();
  const res = await openFormModal({
    title: 'Add Cast Device',
    fields: [
      { name: 'name', label: 'Friendly name', placeholder: 'Living Room TV', required: true },
      { name: 'ip', label: 'LAN IP address', placeholder: '192.168.29.xxx', required: true },
    ],
    submitText: 'Save TV',
  });
  if (!res) return;
  try {
    await api('/api/cast/devices', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(res) });
    toast('Cast TV saved', 'ok');
    openCastModal();
  } catch (e) { toast(e.message, 'danger'); }
}

async function deleteCastDev(id) {
  await api(`/api/cast/devices/${encodeURIComponent(id)}`, { method: 'DELETE' });
  openCastModal();
}

// Dedicated Music View + Upgraded Persistent Mini-Player (SVG Icons + Queue!)
const SVG_PLAY = '<svg class="ic ic-sm" viewBox="0 0 24 24" aria-hidden="true"><polygon points="6 4 20 12 6 20 6 4"/></svg>';
const SVG_PAUSE = '<svg class="ic ic-sm" viewBox="0 0 24 24" aria-hidden="true"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>';

function renderMusicPage() {
  const listEl = document.getElementById('musicTracksList');
  const cntEl = document.getElementById('musicTracksCount');
  if (!listEl) return;
  const q = (document.getElementById('musicSearchIn')?.value || '').trim().toLowerCase();
  const indexed = musicTracks.map((t, i) => ({ t, i })).filter(({ t }) => {
    if (!q) return true;
    return [t.title, t.artist, t.album].some((s) => String(s || '').toLowerCase().includes(q));
  });
  if (cntEl) cntEl.textContent = `${indexed.length} track${indexed.length === 1 ? '' : 's'}`;
  if (!indexed.length) {
    listEl.innerHTML = `<div class="empty-state" style="padding:28px;">
      <div class="empty-icon">${iconSvg('audio', 'ic ic-lg')}</div>
      <strong>${q ? 'No matching tracks' : 'No music uploaded yet'}</strong>
      <span>${q ? 'Try a different search filter.' : 'Place audio files in /Music/ or tap Upload Audio.'}</span>
    </div>`;
    return;
  }
  listEl.innerHTML = indexed.map(({ t, i }) => {
    const active = i === musicIdx;
    return `<div class="list-item list-item-clickable track-row ${active ? 'playing' : ''}" onclick="playMusicTrack(${i})">
      <span class="track-num">${active ? iconSvg('play', 'ic ic-xs') : (i + 1)}</span>
      <div class="item-icon ${active ? 'brand' : ''}">${iconSvg('audio', 'ic ic-sm')}</div>
      <div class="grow">
        <div class="item-title truncate">${esc(t.title)}</div>
        <div class="item-meta truncate">${esc([t.artist, t.album].filter(Boolean).join(' · ') || 'Audio track')}</div>
      </div>
      <span class="muted mono tnum shrink-0" style="font-size:12px;">${fmtDuration(t.duration_s)}</span>
      <button type="button" class="xs ghost shrink-0" onclick="event.stopPropagation(); musicAddToQueue(${i})" aria-label="Add ${esc(t.title)} to queue">+ Queue</button>
    </div>`;
  }).join('');
}

function musicActiveList() {
  return musicQueue.length ? musicQueue : musicTracks;
}

function musicPlayAll() {
  if (!musicTracks.length) return toast('No music tracks available', 'warn');
  musicQueue = musicTracks.slice();
  playMusicTrack(musicShuffle ? Math.floor(Math.random() * musicQueue.length) : 0, true);
}

function musicAddToQueue(idx) {
  const t = musicTracks[idx];
  if (!t) return;
  musicQueue.push(t);
  toast(`Added "${t.title}" to queue`, 'ok', 2000);
}

function openMusicQueueModal() {
  const list = musicActiveList();
  const useQueue = musicQueue.length > 0;
  const html = list.length
    ? `<div class="list-clean">${list.map((t, i) => `
        <div class="list-item list-item-clickable ${i === musicIdx ? 'track-row playing' : ''}" onclick="closeGenericModal(); playMusicTrack(${i}, ${useQueue})">
          <span class="track-num">${i + 1}</span>
          <div class="grow">
            <div class="item-title truncate">${esc(t.title)}</div>
            <div class="item-meta truncate">${esc([t.artist, t.album].filter(Boolean).join(' · ') || 'Audio')}</div>
          </div>
          <span class="muted mono tnum" style="font-size:11.5px;">${fmtDuration(t.duration_s)}</span>
        </div>`).join('')}</div>`
    : '<div class="empty-state" style="padding:20px;"><span>Queue is empty.</span></div>';
  infoModal({ title: `Up Next (${list.length})`, html });
}

function updateMusicUiState(playing, track) {
  const btn = document.getElementById('musicPlayBtn');
  const eq = document.getElementById('musicEq');
  if (btn) btn.innerHTML = playing ? SVG_PAUSE : SVG_PLAY;
  if (eq) eq.classList.toggle('paused', !playing);
  if (track) {
    const ht = document.getElementById('musicHeroTitle');
    const hs = document.getElementById('musicHeroSub');
    const he = document.getElementById('musicHeroEyebrow');
    if (he) he.textContent = playing ? 'Now Playing' : 'Paused';
    if (ht) ht.textContent = track.title;
    if (hs) hs.textContent = [track.artist, track.album].filter(Boolean).join(' · ') || 'Alpha Cloud Audio';
  }
  if (currentTab === 'music') renderMusicPage();
}

function playMusicTrack(idx, fromQueue = false) {
  const list = fromQueue ? musicActiveList() : musicTracks;
  if (!list[idx]) return;
  if (!fromQueue) musicQueue = musicTracks.slice();
  const active = musicActiveList();
  musicIdx = idx;
  const t = active[idx] || list[idx];
  const a = document.getElementById('musicAudio');
  a.src = `/api/media/${encodeURIComponent(t.id)}/stream`;
  a.play().catch(() => {});
  document.getElementById('musicBar').classList.remove('hidden');
  document.getElementById('musicTitle').textContent = t.artist ? `${t.title} — ${t.artist}` : t.title;
  updateMusicUiState(true, t);
  a.ontimeupdate = () => {
    if (a.duration) {
      document.getElementById('musicScrub').value = String(Math.round((a.currentTime / a.duration) * 100));
      document.getElementById('musicTime').textContent = `${fmtDuration(a.currentTime)} / ${fmtDuration(a.duration)}`;
    }
  };
  a.onended = () => musicNext();
  if ('mediaSession' in navigator) {
    navigator.mediaSession.metadata = new MediaMetadata({ title: t.title, artist: t.artist || '', album: t.album || 'Alpha Cloud' });
    navigator.mediaSession.setActionHandler('play', () => musicTogglePlay());
    navigator.mediaSession.setActionHandler('pause', () => musicTogglePlay());
    navigator.mediaSession.setActionHandler('previoustrack', musicPrev);
    navigator.mediaSession.setActionHandler('nexttrack', musicNext);
  }
}
function musicTogglePlay() {
  const a = document.getElementById('musicAudio');
  const cur = musicActiveList()[musicIdx];
  if (a.paused) { a.play().catch(() => {}); updateMusicUiState(true, cur); }
  else { a.pause(); updateMusicUiState(false, cur); }
}
function musicPrev() {
  const list = musicActiveList();
  if (!list.length) return;
  if (musicRepeat) return playMusicTrack(musicIdx, true);
  playMusicTrack((musicIdx - 1 + list.length) % list.length, true);
}
function musicNext() {
  const list = musicActiveList();
  if (!list.length) return;
  if (musicRepeat) return playMusicTrack(musicIdx, true);
  if (musicShuffle && list.length > 1) {
    let next = Math.floor(Math.random() * list.length);
    if (next === musicIdx) next = (musicIdx + 1) % list.length;
    return playMusicTrack(next, true);
  }
  playMusicTrack((musicIdx + 1) % list.length, true);
}
function musicSeek(pct) { const a = document.getElementById('musicAudio'); if (a.duration) a.currentTime = (Number(pct) / 100) * a.duration; }
function musicClose() {
  const a = document.getElementById('musicAudio');
  a.pause();
  document.getElementById('musicBar').classList.add('hidden');
  updateMusicUiState(false, null);
}

window.AlphaState = { driveItems: () => currentDriveItems };
window.AlphaMusic = {
  playQueue(list, shuffle, repeat) {
    if (!Array.isArray(list) || !list.length) return;
    musicShuffle = !!shuffle;
    musicRepeat = !!repeat;
    musicQueue = list.slice();
    playMusicTrack(musicShuffle ? Math.floor(Math.random() * musicQueue.length) : 0, true);
  },
  setShuffle(v) { musicShuffle = !!v; },
  setRepeat(v) { musicRepeat = !!v; },
};

// ============================================================================
// v4: ENCRYPTED WHATSAPP BACKUP VAULT
// ============================================================================

function updateVaultPwMeter(pw) {
  const fill = document.getElementById('waPwMeterFill');
  if (!fill) return;
  let score = 0;
  if (pw.length >= 8) score += 30;
  if (pw.length >= 12) score += 25;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score += 20;
  if (/\d|[^A-Za-z0-9]/.test(pw)) score += 25;
  fill.style.width = `${Math.min(100, score)}%`;
  fill.style.background = score >= 75 ? 'var(--ok)' : score >= 50 ? 'var(--warn)' : 'var(--danger)';
}

async function loadWhatsappVault() {
  try {
    const [st, items] = await Promise.all([api('/api/whatsapp/local-status'), api('/api/whatsapp/items')]);
    const probe = document.getElementById('waLocalProbe');
    if (probe) {
      probe.textContent = st.accessible
        ? `Host path accessible (${st.databases_found?.length || 0} local backup DB(s) found — explicit upload required)`
        : `Host path status: restricted or absent (${st.android_path})`;
    }
    const list = items.items || [];
    const box = document.getElementById('waItemsList');
    box.innerHTML = list.length ? list.map((it) => `
      <div class="list-item">
        <div class="item-icon brand">${iconSvg('lock', 'ic ic-sm')}</div>
        <div class="grow">
          <div class="item-title truncate">${esc(it.title)} <span class="badge">${esc(it.kind)}</span></div>
          <div class="item-meta tnum truncate">${fmtBytes(it.original_size)} → ${fmtBytes(it.encrypted_size)} enc${it.message_count ? ` · ${it.message_count} msgs` : ''}${it.date_range ? ` · ${esc(it.date_range)}` : ''}</div>
        </div>
        <div class="row-nowrap shrink-0" style="gap:4px;">
          ${it.kind === 'chat_export' ? `<button type="button" class="xs primary" onclick="unlockWhatsappChat('${escJs(it.id)}','${escJs(it.title)}')">Read</button>` : ''}
          <button type="button" class="xs" onclick="verifyVaultItem('${escJs(it.id)}')">Verify</button>
          <a class="btn xs" href="/api/whatsapp/items/${esc(it.id)}/download-encrypted" title="Download encrypted archive">.acv1</a>
          <button type="button" class="icon-btn sm ghost" style="color:var(--danger-text);" onclick="deleteVaultItem('${escJs(it.id)}','${escJs(it.title)}')" aria-label="Delete">${iconSvg('trash', 'ic ic-sm')}</button>
        </div>
      </div>`).join('') : '<div class="empty-state" style="padding:28px;"><span>No encrypted WhatsApp backups stored yet.</span></div>';
  } catch (e) { toast(e.message, 'danger'); }
}

async function uploadWhatsappBackup() {
  const fileEl = document.getElementById('waFileIn');
  const f = fileEl.files[0];
  const pass = document.getElementById('waPassIn').value;
  if (!f || pass.length < 8) return toast('Select a file and passphrase (8+ chars)', 'warn');
  const waKind = document.getElementById('waKindSel').value;
  const waTitle = document.getElementById('waTitleIn').value.trim() || f.name;
  // Route backups > 4 MiB through the Turbo v2 resumable chunk engine (no 64 MiB limit!)
  if (window.AlphaUpload && f.size > 4 * 1024 * 1024) {
    initUploadEngineOnce();
    window.AlphaUpload.enqueue([f], {
      dirPath: '/Backups/WhatsApp',
      volumeId: 'auto',
      visibility: 'private',
      targetKind: 'whatsapp',
      targetMeta: { kind: waKind, title: waTitle },
      passphrase: pass, // RAM only — never stored in IndexedDB or SQLite
      onComplete: () => {
        toast('Encrypted & stored in Vault', 'ok');
        loadWhatsappVault();
        loadOverview();
      },
    });
    document.getElementById('waPassIn').value = '';
    document.getElementById('waTitleIn').value = '';
    fileEl.value = '';
    updateVaultPwMeter('');
    toast('Uploading large backup via Turbo Engine…', 'sync', 2800);
    return;
  }
  const btn = document.getElementById('waUploadBtn');
  btn.disabled = true;
  btn.textContent = 'Encrypting & Uploading…';
  try {
    const fd = new FormData();
    fd.append('kind', waKind);
    fd.append('title', waTitle);
    fd.append('passphrase', pass);
    fd.append('volume_id', 'auto');
    fd.append('file', f);
    await api('/api/whatsapp/upload', { method: 'POST', body: fd });
    document.getElementById('waPassIn').value = '';
    document.getElementById('waTitleIn').value = '';
    fileEl.value = '';
    updateVaultPwMeter('');
    toast('Encrypted & stored in Vault', 'ok');
    loadWhatsappVault();
    loadOverview();
  } catch (e) { toast(e.message, 'danger'); }
  finally {
    btn.disabled = false;
    btn.textContent = 'Encrypt & Upload to Vault';
  }
}

async function unlockWhatsappChat(id, title) {
  const res = await openFormModal({
    title: `Unlock "${title}"`,
    note: 'Decrypted strictly in RAM for viewing — plaintext is never saved to disk.',
    fields: [{ name: 'pass', label: 'Vault passphrase', type: 'password', required: true }],
    submitText: 'Unlock',
  });
  if (!res) return;
  try {
    const d = await api(`/api/whatsapp/items/${encodeURIComponent(id)}/decrypt-preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passphrase: res.pass, offset: 0, limit: 150 }),
    });
    const msgsHtml = (d.messages || []).map((m) => m.system
      ? `<div class="chat-msg system">${esc(m.text)}</div>`
      : `<div class="chat-msg"><div class="chat-sender">${esc(m.sender)}</div>${esc(m.text)}<div class="chat-ts">${esc(m.ts)}</div></div>`).join('');
    infoModal({
      title: `${title} (${d.total} messages)`,
      html: `<div class="chat-stream">${msgsHtml || '<div class="muted">No messages found.</div>'}</div>
        <div class="muted" style="font-size:11.5px;margin-top:6px;">Showing up to ${d.messages.length} of ${d.total} messages. Close to lock immediately.</div>`,
    });
  } catch (e) { toast(e.message, 'danger'); }
}

async function verifyVaultItem(id) {
  try {
    const r = await api(`/api/whatsapp/items/${encodeURIComponent(id)}/verify`, { method: 'POST' });
    infoModal({
      title: r.ok ? 'Vault Integrity Verified' : 'Vault Integrity Warning',
      html: `<span class="badge ${r.ok ? 'ok' : 'danger'}">${esc(r.detail)}</span><pre class="log-terminal" style="background:var(--bg-subtle);color:var(--text-sec);border:1px solid var(--border);border-radius:10px;min-height:auto;margin-top:8px;">${esc(r.actual_sha256)}</pre>`,
    });
  } catch (e) { toast(e.message, 'danger'); }
}

async function deleteVaultItem(id, title) {
  const ok = await confirmModal({ title: 'Delete Encrypted Backup?', message: `"${title}" will be permanently removed from disk.`, confirmText: 'Delete Forever', danger: true });
  if (!ok) return;
  try {
    await api(`/api/whatsapp/items/${encodeURIComponent(id)}`, { method: 'DELETE' });
    toast('Vault backup deleted', 'ok');
    loadWhatsappVault();
    loadOverview();
  } catch (e) { toast(e.message, 'danger'); }
}

// ============================================================================
// v4: BACKGROUND JOBS, THERMAL & OPTIONAL TMDB SETTINGS
// ============================================================================

async function loadJobsPanel() {
  try {
    const [jr, hr] = await Promise.all([api('/api/jobs'), api('/api/system/health-detail')]);
    const sub = document.getElementById('jobsThermalSub');
    if (sub) {
      const ff = hr.ffmpeg || {};
      sub.textContent = `Thermal: ${hr.thermal_state}${hr.battery_temp_c != null ? ` (${hr.battery_temp_c}°C)` : ''} · FFmpeg: ${ff.ffmpeg ? (ff.h264_mediacodec ? 'MediaCodec HW' : 'CPU x264') : 'Missing'}`;
    }
    const jobs = jr.jobs || [];
    const box = document.getElementById('jobsList');
    if (box) {
      box.innerHTML = jobs.length ? jobs.map((j) => `
        <div class="list-item">
          <div class="grow">
            <div class="item-title">${esc(j.kind)} <span class="badge ${j.status === 'done' ? 'ok' : j.status === 'failed' ? 'danger' : 'brand'}">${esc(j.status)}</span></div>
            <div class="item-meta truncate">${esc(j.message)}</div>
          </div>
          <span class="mono tnum muted" style="font-size:11.5px;">${j.progress_pct}%</span>
        </div>`).join('') : '<div class="muted" style="padding:14px 20px;font-size:12.5px;">No background jobs yet.</div>';
    }
  } catch (_) {}
}

async function loadTmdbSetting() {
  if (!currentUser || currentUser.role !== 'admin') return;
  try {
    const d = await api('/api/settings/tmdb');
    const b = document.getElementById('tmdbStatusBadge');
    if (b) { b.textContent = d.configured ? 'Enabled' : 'Offline'; b.className = `badge ${d.configured ? 'ok' : ''}`; }
  } catch (_) {}
}

async function saveTmdbKey() {
  if (!currentUser || currentUser.role !== 'admin') return toast('Admin only', 'warn');
  try {
    const r = await api('/api/settings/tmdb', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ api_key: document.getElementById('tmdbKeyIn').value.trim() }),
    });
    document.getElementById('tmdbKeyIn').value = '';
    toast(r.configured ? 'TMDB enabled' : 'TMDB disabled (offline mode)', 'ok');
    loadTmdbSetting();
  } catch (e) { toast(e.message, 'danger'); }
}

// Boot Alpha Cloud
boot();
