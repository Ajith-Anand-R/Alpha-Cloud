/**
 * Alpha Cloud Identity SDK (Firebase-style Drop-in Auth for Web Apps)
 * ------------------------------------------------------------------
 * Usage:
 *   <script src="https://<your-alpha-cloud>/static/alpha-auth.js"></script>
 *   <script>
 *     AlphaAuth.init({
 *       serverUrl: 'https://alphainnovations.app',
 *       clientId: 'ac_xxxxxxxxxxxxxxxx',
 *       redirectUri: window.location.origin + '/auth/callback',
 *       scope: 'openid profile role offline_access',
 *     });
 *     AlphaAuth.onAuthStateChanged((user) => { ... });
 *     AlphaAuth.renderButton('#login-btn', {
 *       mode: 'popup', // or 'redirect'
 *       onSuccess: (session) => console.log('Signed in:', session.user),
 *       onOffline: () => showLocalPasswordForm(),
 *     });
 *   </script>
 */
(function (global) {
  'use strict';

  const DEFAULT_SCOPE = 'openid profile role offline_access';
  const MSG_TYPE = 'alpha_cloud_auth_callback';

  let cfg = {
    serverUrl: '',
    clientId: '',
    redirectUri: '',
    scope: DEFAULT_SCOPE,
    storagePrefix: 'alpha_auth_',
    timeoutMs: 2500,
  };
  const listeners = new Set();
  let lastOnline = null;
  let refreshPromise = null;

  function storageKey(name) {
    return `${cfg.storagePrefix}${cfg.clientId || 'default'}_${name}`;
  }

  function safeGet(store, key) {
    try { return store.getItem(key); } catch (_) { return null; }
  }
  function safeSet(store, key, val) {
    try { store.setItem(key, val); } catch (_) {}
  }
  function safeDel(store, key) {
    try { store.removeItem(key); } catch (_) {}
  }

  function b64UrlEncode(bytes) {
    let bin = '';
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64UrlDecode(str) {
    const pad = '='.repeat((4 - (str.length % 4)) % 4);
    const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function randomString(byteLen) {
    const arr = new Uint8Array(byteLen);
    if (global.crypto && typeof global.crypto.getRandomValues === 'function') {
      global.crypto.getRandomValues(arr);
    } else {
      for (let i = 0; i < byteLen; i++) arr[i] = Math.floor(Math.random() * 256);
    }
    return b64UrlEncode(arr);
  }

  // Minimal pure-JS SHA-256 fallback so PKCE S256 works even on plain HTTP LAN origins
  // where browsers disable window.crypto.subtle.
  function sha256Fallback(ascii) {
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let H = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    const bytes = new TextEncoder().encode(ascii);
    const bitLen = bytes.length * 8;
    const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(bytes);
    buf[bytes.length] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);

    const w = new Uint32Array(64);
    const rotr = (n, x) => (x >>> n) | (x << (32 - n));
    for (let i = 0; i < paddedLen; i += 64) {
      for (let t = 0; t < 16; t++) w[t] = view.getUint32(i + t * 4, false);
      for (let t = 16; t < 64; t++) {
        const s0 = rotr(7, w[t - 15]) ^ rotr(18, w[t - 15]) ^ (w[t - 15] >>> 3);
        const s1 = rotr(17, w[t - 2]) ^ rotr(19, w[t - 2]) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let t = 0; t < 64; t++) {
        const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
        const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      H = [
        (H[0] + a) >>> 0, (H[1] + b) >>> 0, (H[2] + c) >>> 0, (H[3] + d) >>> 0,
        (H[4] + e) >>> 0, (H[5] + f) >>> 0, (H[6] + g) >>> 0, (H[7] + h) >>> 0,
      ];
    }
    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) outView.setUint32(i * 4, H[i], false);
    return out;
  }

  async function pkceChallenge(verifier) {
    if (global.crypto && global.crypto.subtle && typeof global.crypto.subtle.digest === 'function') {
      const digest = await global.crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
      return b64UrlEncode(new Uint8Array(digest));
    }
    return b64UrlEncode(sha256Fallback(verifier));
  }

  function decodeJwtPayload(jwt) {
    try {
      const parts = String(jwt).split('.');
      if (parts.length !== 3) return null;
      return JSON.parse(new TextDecoder().decode(b64UrlDecode(parts[1])));
    } catch (_) {
      return null;
    }
  }

  function loadSession() {
    const raw = safeGet(global.localStorage, storageKey('session'));
    if (!raw) return null;
    try { return JSON.parse(raw); } catch (_) { return null; }
  }

  function saveSession(session) {
    if (session) {
      safeSet(global.localStorage, storageKey('session'), JSON.stringify(session));
    } else {
      safeDel(global.localStorage, storageKey('session'));
    }
    notify(session ? session.user : null, session);
  }

  function notify(user, session) {
    listeners.forEach((cb) => {
      try { cb(user, session); } catch (_) {}
    });
  }

  function ensureConfigured() {
    if (!cfg.serverUrl || !cfg.clientId || !cfg.redirectUri) {
      throw new Error('AlphaAuth is not initialized. Call AlphaAuth.init({ serverUrl, clientId, redirectUri }) first.');
    }
  }

  function buildAuthUrl(verifier, challenge, state, nonce, opts) {
    const base = cfg.serverUrl.replace(/\/+$/, '');
    const u = new URL(`${base}/oauth/authorize`);
    u.searchParams.set('response_type', 'code');
    u.searchParams.set('client_id', cfg.clientId);
    u.searchParams.set('redirect_uri', cfg.redirectUri);
    u.searchParams.set('scope', (opts && opts.scope) || cfg.scope);
    u.searchParams.set('state', state);
    u.searchParams.set('nonce', nonce);
    u.searchParams.set('code_challenge', challenge);
    u.searchParams.set('code_challenge_method', 'S256');
    if (opts && opts.prompt) u.searchParams.set('prompt', opts.prompt);
    if (opts && opts.loginHint) u.searchParams.set('login_hint', opts.loginHint);
    safeSet(global.sessionStorage, storageKey('pkce_verifier'), verifier);
    safeSet(global.sessionStorage, storageKey('oauth_state'), state);
    safeSet(global.sessionStorage, storageKey('oauth_nonce'), nonce);
    return u.toString();
  }

  async function exchangeCodeForSession(code, expectedState, receivedState) {
    if (!expectedState || expectedState !== receivedState) {
      throw new Error('Invalid OAuth state (CSRF protection triggered).');
    }
    const verifier = safeGet(global.sessionStorage, storageKey('pkce_verifier')) || '';
    const expectedNonce = safeGet(global.sessionStorage, storageKey('oauth_nonce')) || '';
    safeDel(global.sessionStorage, storageKey('pkce_verifier'));
    safeDel(global.sessionStorage, storageKey('oauth_state'));
    safeDel(global.sessionStorage, storageKey('oauth_nonce'));
    if (!verifier) {
      throw new Error('Missing PKCE verifier — please try signing in again.');
    }
    const base = cfg.serverUrl.replace(/\/+$/, '');
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: cfg.clientId,
      code,
      redirect_uri: cfg.redirectUri,
      code_verifier: verifier,
    });
    const res = await fetch(`${base}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error_description || data.error || 'Token exchange failed');
    }
    const claims = decodeJwtPayload(data.id_token);
    if (!claims) throw new Error('Invalid ID token returned by Alpha Cloud');
    if (expectedNonce && claims.nonce !== expectedNonce) {
      throw new Error('ID token nonce mismatch');
    }
    if (claims.aud !== cfg.clientId) {
      throw new Error('ID token audience mismatch');
    }
    const session = {
      accessToken: data.access_token,
      idToken: data.id_token,
      refreshToken: data.refresh_token || null,
      scope: data.scope || cfg.scope,
      expiresAt: Math.floor(Date.now() / 1000) + (Number(data.expires_in) || 3600),
      claims,
      user: {
        uid: claims.sub,
        username: claims.preferred_username || claims.name || claims.sub,
        name: claims.name || claims.preferred_username || claims.sub,
        role: claims.role || 'user',
        provider: 'alpha-cloud',
      },
    };
    saveSession(session);
    return session;
  }

  const AlphaAuth = {
    init(options) {
      if (!options || typeof options !== 'object') {
        throw new Error('AlphaAuth.init requires an options object.');
      }
      cfg = {
        ...cfg,
        ...options,
        serverUrl: String(options.serverUrl || '').replace(/\/+$/, ''),
        scope: options.scope || DEFAULT_SCOPE,
      };
      return AlphaAuth;
    },

    async isAvailable(timeoutMs) {
      if (!cfg.serverUrl) return false;
      const ms = timeoutMs || cfg.timeoutMs || 2500;
      const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
      const timer = ctrl ? setTimeout(() => ctrl.abort(), ms) : null;
      try {
        const res = await fetch(`${cfg.serverUrl}/oauth/health`, {
          method: 'GET',
          cache: 'no-store',
          signal: ctrl ? ctrl.signal : undefined,
        });
        if (!res.ok) {
          lastOnline = false;
          return false;
        }
        const j = await res.json().catch(() => ({}));
        lastOnline = !!(j && j.ok);
        return lastOnline;
      } catch (_) {
        lastOnline = false;
        return false;
      } finally {
        if (timer) clearTimeout(timer);
      }
    },

    getLastAvailability() {
      return lastOnline;
    },

    async signInWithRedirect(opts) {
      ensureConfigured();
      const verifier = randomString(48);
      const challenge = await pkceChallenge(verifier);
      const state = randomString(18);
      const nonce = randomString(18);
      const url = buildAuthUrl(verifier, challenge, state, nonce, opts);
      global.location.assign(url);
    },

    async signInWithPopup(opts) {
      ensureConfigured();
      const verifier = randomString(48);
      const challenge = await pkceChallenge(verifier);
      const state = randomString(18);
      const nonce = randomString(18);
      const url = buildAuthUrl(verifier, challenge, state, nonce, opts);

      const width = 460;
      const height = 640;
      const left = Math.max(0, Math.round(global.screenX + (global.outerWidth - width) / 2));
      const top = Math.max(0, Math.round(global.screenY + (global.outerHeight - height) / 2));
      const popup = global.open(
        url,
        'alpha_cloud_auth',
        `width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes`
      );
      if (!popup) {
        // Fallback to redirect if browser blocked popup
        return AlphaAuth.signInWithRedirect(opts);
      }

      const expectedOrigin = new URL(cfg.redirectUri, global.location.href).origin;
      return new Promise((resolve, reject) => {
        let done = false;
        const cleanup = () => {
          done = true;
          clearInterval(pollTimer);
          global.removeEventListener('message', onMsg);
        };
        const onMsg = async (ev) => {
          if (ev.origin !== expectedOrigin) return;
          const d = ev.data;
          if (!d || d.type !== MSG_TYPE) return;
          cleanup();
          if (d.error) {
            reject(new Error(d.error_description || d.error));
            return;
          }
          try {
            const sess = await exchangeCodeForSession(d.code, state, d.state);
            resolve(sess);
          } catch (err) {
            reject(err);
          }
        };
        global.addEventListener('message', onMsg);
        const pollTimer = setInterval(() => {
          if (done) return;
          if (popup.closed) {
            cleanup();
            reject(new Error('Sign-in window closed'));
          }
        }, 400);
      });
    },

    async handleCallback() {
      const sp = new URLSearchParams(global.location.search);
      const code = sp.get('code');
      const state = sp.get('state');
      const err = sp.get('error');
      const errDesc = sp.get('error_description');
      if (!code && !err) return null;

      // Popup completion: hand code back to opener window securely
      if (global.opener && global.opener !== global) {
        try {
          global.opener.postMessage(
            { type: MSG_TYPE, code, state, error: err, error_description: errDesc },
            global.location.origin
          );
          global.close();
          return { popupCompleted: true };
        } catch (_) {}
      }

      // Clean URL query parameters
      try {
        const cleanUrl = global.location.pathname + (global.location.hash || '');
        global.history.replaceState({}, document.title, cleanUrl);
      } catch (_) {}

      if (err) throw new Error(errDesc || err);
      ensureConfigured();
      const expectedState = safeGet(global.sessionStorage, storageKey('oauth_state'));
      return exchangeCodeForSession(code, expectedState, state);
    },

    async signIn(opts) {
      const o = opts || {};
      const online = await AlphaAuth.isAvailable(o.timeoutMs);
      if (!online) {
        if (typeof o.onOffline === 'function') return o.onOffline();
        const e = new Error('Alpha Cloud is unreachable — please sign in with your local credentials.');
        e.code = 'ALPHA_CLOUD_OFFLINE';
        throw e;
      }
      return o.mode === 'redirect'
        ? AlphaAuth.signInWithRedirect(o)
        : AlphaAuth.signInWithPopup(o);
    },

    getSession() {
      return loadSession();
    },

    getUser() {
      const s = loadSession();
      return s ? s.user : null;
    },

    async getIdToken(opts) {
      const s = loadSession();
      if (!s) return null;
      const now = Math.floor(Date.now() / 1000);
      if ((opts && opts.forceRefresh) || s.expiresAt - now < 60) {
        if (s.refreshToken) {
          const fresh = await AlphaAuth.refresh().catch(() => null);
          return fresh ? fresh.idToken : null;
        }
        return null;
      }
      return s.idToken;
    },

    async getAccessToken() {
      const s = loadSession();
      if (!s) return null;
      const now = Math.floor(Date.now() / 1000);
      if (s.expiresAt - now < 60 && s.refreshToken) {
        const fresh = await AlphaAuth.refresh().catch(() => null);
        return fresh ? fresh.accessToken : null;
      }
      return s.accessToken;
    },

    async refresh() {
      if (refreshPromise) return refreshPromise;
      const s = loadSession();
      if (!s || !s.refreshToken) throw new Error('No refresh token available');
      refreshPromise = (async () => {
        const base = cfg.serverUrl.replace(/\/+$/, '');
        const body = new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: cfg.clientId,
          refresh_token: s.refreshToken,
        });
        const res = await fetch(`${base}/oauth/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: body.toString(),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          saveSession(null);
          throw new Error(data.error_description || data.error || 'Session refresh failed');
        }
        const claims = decodeJwtPayload(data.id_token) || s.claims;
        const next = {
          accessToken: data.access_token,
          idToken: data.id_token,
          refreshToken: data.refresh_token || s.refreshToken,
          scope: data.scope || s.scope,
          expiresAt: Math.floor(Date.now() / 1000) + (Number(data.expires_in) || 3600),
          claims,
          user: {
            uid: claims.sub,
            username: claims.preferred_username || claims.name || s.user.username,
            name: claims.name || claims.preferred_username || s.user.name,
            role: claims.role || s.user.role,
            provider: 'alpha-cloud',
          },
        };
        saveSession(next);
        return next;
      })();
      try {
        return await refreshPromise;
      } finally {
        refreshPromise = null;
      }
    },

    async signOut() {
      const s = loadSession();
      if (s && cfg.serverUrl) {
        const base = cfg.serverUrl.replace(/\/+$/, '');
        const toks = [s.refreshToken, s.accessToken].filter(Boolean);
        await Promise.all(
          toks.map((t) =>
            fetch(`${base}/oauth/revoke`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
              body: new URLSearchParams({ token: t, client_id: cfg.clientId }).toString(),
            }).catch(() => {})
          )
        );
      }
      saveSession(null);
    },

    onAuthStateChanged(callback) {
      if (typeof callback !== 'function') return () => {};
      listeners.add(callback);
      const s = loadSession();
      try { callback(s ? s.user : null, s); } catch (_) {}
      return () => listeners.delete(callback);
    },

    renderButton(target, options) {
      const el = typeof target === 'string' ? document.querySelector(target) : target;
      if (!el) return null;
      const o = options || {};
      const dark = o.theme !== 'light';
      const label = o.text || 'Sign in with Alpha Cloud';
      const offlineLabel = o.offlineText || 'Alpha Cloud offline — use local login';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.style.cssText = [
        'display:inline-flex', 'align-items:center', 'justify-content:center', 'gap:10px',
        'width:100%', 'padding:11px 16px', 'border-radius:12px',
        `border:1px solid ${dark ? 'rgba(255,255,255,0.16)' : 'rgba(15,23,42,0.14)'}`,
        `background:${dark ? '#111827' : '#ffffff'}`,
        `color:${dark ? '#f9fafb' : '#0f172a'}`,
        'font:600 14px/1.2 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif',
        'cursor:pointer', 'transition:opacity 0.15s,transform 0.08s',
      ].join(';');

      const img = document.createElement('img');
      img.src = `${cfg.serverUrl}/static/assets/favicon-32.png`;
      img.alt = '';
      img.width = 20;
      img.height = 20;
      img.style.cssText = 'border-radius:5px;flex-shrink:0;';

      const txt = document.createElement('span');
      txt.textContent = label;

      const dot = document.createElement('span');
      dot.style.cssText = 'width:7px;height:7px;border-radius:50%;background:#6b7280;margin-left:auto;flex-shrink:0;';

      btn.append(img, txt, dot);
      el.innerHTML = '';
      el.appendChild(btn);

      // Probe availability immediately to show live indicator & optional offline disable
      AlphaAuth.isAvailable(o.timeoutMs).then((ok) => {
        dot.style.background = ok ? '#22c55e' : '#f59e0b';
        dot.title = ok ? 'Alpha Cloud is online' : 'Alpha Cloud is unreachable';
        if (!ok) {
          if (o.hideWhenOffline) {
            btn.style.display = 'none';
          } else {
            txt.textContent = offlineLabel;
            btn.style.opacity = '0.72';
          }
          if (typeof o.onOffline === 'function') o.onOffline();
        }
      });

      btn.addEventListener('click', async () => {
        btn.disabled = true;
        try {
          const sess = await AlphaAuth.signIn({
            mode: o.mode || 'popup',
            prompt: o.prompt,
            loginHint: o.loginHint,
            onOffline: o.onOffline,
          });
          if (sess && typeof o.onSuccess === 'function') o.onSuccess(sess);
        } catch (err) {
          if (err && err.code === 'ALPHA_CLOUD_OFFLINE' && typeof o.onOffline === 'function') {
            o.onOffline(err);
          } else if (typeof o.onError === 'function') {
            o.onError(err);
          }
        } finally {
          btn.disabled = false;
        }
      });
      return btn;
    },
  };

  global.AlphaAuth = AlphaAuth;
})(typeof window !== 'undefined' ? window : globalThis);
