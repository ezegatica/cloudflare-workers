/**
 * <gati-sso-widget> — Reusable vanilla-JS Web Component for Gati SSO (OAuth2 PKCE S256).
 *
 * Attributes:
 *   - app (required): App ID registered in Gati SSO
 *   - issuer (optional): SSO origin (default: "https://sso.eze.net.ar")
 *   - environment (optional): Target environment name (e.g. "production", "preview", "local")
 *   - redirect-uri (optional): Override redirect URI (defaults to origin + pathname)
 *
 * Public methods:
 *   - getAccessToken(): Promise<string | null> (auto-refreshes before expiry)
 *   - getUser(): object | null
 *   - login(): Promise<void>
 *   - logout(): Promise<void>
 *   - setStatus(state: 'idle'|'syncing'|'synced'|'offline'|'error', label?: string): void
 *   - setMenuActions(actions: Array<{ id?: string, label: string, onClick: () => void }>): void
 *
 * Events (composed + bubbles):
 *   - gati-auth:ready  ({ detail: { authenticated, user } })
 *   - gati-auth:login  ({ detail: { user } })
 *   - gati-auth:logout ()
 */

const DEFAULT_ISSUER = 'https://sso.eze.net.ar';

function base64UrlEncode(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomBase64Url(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

async function sha256Base64Url(value) {
  const data = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return base64UrlEncode(new Uint8Array(digest));
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeHttpUrl(raw, fallback = '') {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
  } catch {
    // ignore invalid URL
  }
  return fallback;
}

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function getInitials(user) {
  const source = (user?.displayName || user?.email || '?').trim();
  const parts = source.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

function isDarkMode() {
  if (document.documentElement.classList.contains('dark')) return true;
  if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
    return !document.documentElement.classList.contains('light');
  }
  return false;
}

class GatiSsoWidget extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: 'open' });
    this._session = null;
    this._refreshPromise = null;
    this._menuOpen = false;
    this._status = { state: 'idle', label: '' };
    this._menuActions = [];
    this._initialized = false;
    this._themeObserver = null;
    this._onDocClick = (e) => {
      if (this._menuOpen && !this.contains(e.target) && !e.composedPath().includes(this.shadowRoot)) {
        this._menuOpen = false;
        this._render();
      }
    };
  }

  get app() {
    return this.getAttribute('app') || '';
  }

  get issuer() {
    const candidate = (this.getAttribute('issuer') || DEFAULT_ISSUER).replace(/\/$/, '');
    return safeHttpUrl(candidate, DEFAULT_ISSUER).replace(/\/$/, '');
  }

  get environment() {
    return this.getAttribute('environment') || '';
  }

  get redirectUri() {
    return this.getAttribute('redirect-uri') || `${window.location.origin}${window.location.pathname}`;
  }

  get _storageKey() {
    return `gati_auth_${this.app}`;
  }

  get _pkceKey() {
    return `gati_pkce_${this.app}`;
  }

  connectedCallback() {
    document.addEventListener('click', this._onDocClick);
    this._themeObserver = new MutationObserver(() => this._applyTheme());
    this._themeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['class'],
    });
    this._render();
    if (!this._initialized) {
      this._initialized = true;
      void this._bootstrap();
    }
  }

  disconnectedCallback() {
    document.removeEventListener('click', this._onDocClick);
    if (this._themeObserver) {
      this._themeObserver.disconnect();
      this._themeObserver = null;
    }
  }

  _loadSession() {
    try {
      const raw = localStorage.getItem(this._storageKey);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || !parsed.accessToken) return null;
      return parsed;
    } catch {
      return null;
    }
  }

  _saveSession(tokenResponse) {
    const expiresIn = Number(tokenResponse.expires_in) || 900;
    const session = {
      accessToken: tokenResponse.access_token,
      refreshToken: tokenResponse.refresh_token || this._session?.refreshToken || null,
      expiresAt: Date.now() + expiresIn * 1000,
      user: tokenResponse.user || this._session?.user || null,
    };
    this._session = session;
    localStorage.setItem(this._storageKey, JSON.stringify(session));
    return session;
  }

  _clearSession() {
    this._session = null;
    localStorage.removeItem(this._storageKey);
  }

  _emit(name, detail = {}) {
    this.dispatchEvent(
      new CustomEvent(name, {
        detail,
        bubbles: true,
        composed: true,
      })
    );
  }

  async _bootstrap() {
    this._session = this._loadSession();
    const url = new URL(window.location.href);
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    const loginFlag = url.searchParams.get('login');

    if (code && state) {
      url.searchParams.delete('code');
      url.searchParams.delete('state');
      window.history.replaceState({}, '', url.toString());

      try {
        const rawPkce = sessionStorage.getItem(this._pkceKey);
        sessionStorage.removeItem(this._pkceKey);
        const pkce = rawPkce ? JSON.parse(rawPkce) : null;
        if (!pkce || !pkce.state || !timingSafeEqual(pkce.state, state)) {
          throw new Error('Invalid OAuth state');
        }

        const res = await fetch(`${this.issuer}/api/auth/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            grant_type: 'authorization_code',
            code,
            code_verifier: pkce.codeVerifier,
            redirect_uri: pkce.redirectUri,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.access_token) {
          throw new Error(data.error || 'Token exchange failed');
        }
        const session = this._saveSession(data);
        this._render();
        this._emit('gati-auth:login', { user: session.user });
        this._emit('gati-auth:ready', { authenticated: true, user: session.user });
        return;
      } catch (err) {
        console.error('[gati-sso-widget] OAuth callback error:', err);
        this.setStatus('error', 'Error de sesión');
      }
    } else if (loginFlag === '1') {
      url.searchParams.delete('login');
      window.history.replaceState({}, '', url.toString());
      if (!this._session) {
        await this.login();
        return;
      }
    }

    this._render();
    this._emit('gati-auth:ready', {
      authenticated: Boolean(this._session),
      user: this._session?.user || null,
    });
  }

  getUser() {
    return this._session?.user || null;
  }

  async getAccessToken() {
    if (!this._session) {
      this._session = this._loadSession();
    }
    if (!this._session) return null;

    // Refresh proactively when within 60 seconds of expiry
    if (Date.now() < (this._session.expiresAt || 0) - 60_000) {
      return this._session.accessToken;
    }

    if (!this._session.refreshToken) {
      this._clearSession();
      this._render();
      this._emit('gati-auth:logout');
      return null;
    }

    if (this._refreshPromise) {
      return this._refreshPromise;
    }

    this._refreshPromise = (async () => {
      try {
        const res = await fetch(`${this.issuer}/api/auth/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            grant_type: 'refresh_token',
            refresh_token: this._session.refreshToken,
            app: this.app,
          }),
        });
        if (res.status === 401 || res.status === 403) {
          this._clearSession();
          this._render();
          this._emit('gati-auth:logout');
          return null;
        }
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.access_token) {
          throw new Error(data.error || 'Refresh failed');
        }
        const updated = this._saveSession(data);
        this._render();
        return updated.accessToken;
      } catch (err) {
        console.warn('[gati-sso-widget] Token refresh error:', err);
        return null;
      } finally {
        this._refreshPromise = null;
      }
    })();

    return this._refreshPromise;
  }

  async login() {
    if (!this.app) {
      throw new Error('<gati-sso-widget> requires an "app" attribute');
    }
    const codeVerifier = randomBase64Url(32);
    const codeChallenge = await sha256Base64Url(codeVerifier);
    const state = randomBase64Url(16);
    const redirectUri = this.redirectUri;

    sessionStorage.setItem(
      this._pkceKey,
      JSON.stringify({ codeVerifier, state, redirectUri })
    );

    const loginUrl = new URL(`${this.issuer}/login`);
    loginUrl.searchParams.set('app', this.app);
    if (this.environment) loginUrl.searchParams.set('environment', this.environment);
    loginUrl.searchParams.set('redirect_uri', redirectUri);
    loginUrl.searchParams.set('state', state);
    loginUrl.searchParams.set('code_challenge', codeChallenge);
    loginUrl.searchParams.set('code_challenge_method', 'S256');

    window.location.assign(loginUrl.toString());
  }

  async logout() {
    const current = this._session;
    this._clearSession();
    this._menuOpen = false;
    this.setStatus('idle', '');
    this._render();
    this._emit('gati-auth:logout');

    if (current) {
      await fetch(`${this.issuer}/api/auth/logout`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          access_token: current.accessToken,
          refresh_token: current.refreshToken,
        }),
      }).catch(() => undefined);
    }
  }

  setStatus(state, label = '') {
    this._status = { state, label };
    this._render();
  }

  setMenuActions(actions) {
    this._menuActions = Array.isArray(actions) ? actions : [];
    this._render();
  }

  _applyTheme() {
    const root = this.shadowRoot?.querySelector('.gati-root');
    if (root) {
      root.classList.toggle('dark', isDarkMode());
    }
  }

  _render() {
    if (!this.shadowRoot) return;
    const dark = isDarkMode();
    const user = this._session?.user;
    const { state, label } = this._status;

    const statusColors = {
      idle: '#9ca3af',
      syncing: '#3b82f6',
      synced: '#10b981',
      offline: '#f59e0b',
      error: '#ef4444',
    };
    const dotColor = statusColors[state] || statusColors.idle;

    const accountUrl = new URL(`${this.issuer}/account`);
    if (this.app) accountUrl.searchParams.set('app', this.app);
    accountUrl.searchParams.set('return_to', window.location.href);

    this.shadowRoot.innerHTML = `
      <style>
        :host {
          position: fixed;
          top: 1rem;
          left: 1rem;
          z-index: 40;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        }
        .gati-root {
          --bg: rgba(255, 255, 255, 0.92);
          --bg-hover: #f3f4f6;
          --text: #1f2937;
          --muted: #6b7280;
          --border: #e5e7eb;
          --shadow: 0 4px 12px rgba(0, 0, 0, 0.1);
          position: relative;
          color: var(--text);
        }
        .gati-root.dark {
          --bg: rgba(31, 41, 55, 0.92);
          --bg-hover: #374151;
          --text: #f3f4f6;
          --muted: #9ca3af;
          --border: #374151;
          --shadow: 0 4px 14px rgba(0, 0, 0, 0.4);
        }
        .pill {
          display: inline-flex;
          align-items: center;
          gap: 0.5rem;
          padding: 0.375rem 0.75rem;
          border-radius: 9999px;
          background: var(--bg);
          backdrop-filter: blur(8px);
          border: 1px solid var(--border);
          box-shadow: var(--shadow);
          color: var(--text);
          font-size: 0.8125rem;
          font-weight: 500;
          cursor: pointer;
          transition: background-color 0.15s ease;
        }
        .pill:hover {
          background: var(--bg-hover);
        }
        .avatar {
          width: 1.5rem;
          height: 1.5rem;
          border-radius: 9999px;
          background: #2563eb;
          color: #ffffff;
          display: inline-flex;
          align-items: center;
          justify-content: center;
          font-size: 0.6875rem;
          font-weight: 700;
          overflow: hidden;
          flex-shrink: 0;
        }
        .avatar img {
          width: 100%;
          height: 100%;
          object-fit: cover;
        }
        .dot {
          width: 0.5rem;
          height: 0.5rem;
          border-radius: 9999px;
          background: ${dotColor};
          flex-shrink: 0;
        }
        .dot.syncing {
          animation: pulse 1s infinite ease-in-out;
        }
        @keyframes pulse {
          0%, 100% { opacity: 1; transform: scale(1); }
          50% { opacity: 0.45; transform: scale(0.85); }
        }
        .status-label {
          max-width: 9rem;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
        }
        .menu {
          position: absolute;
          top: calc(100% + 0.5rem);
          left: 0;
          min-width: 14rem;
          background: var(--bg);
          backdrop-filter: blur(10px);
          border: 1px solid var(--border);
          border-radius: 0.75rem;
          box-shadow: var(--shadow);
          padding: 0.375rem;
          display: flex;
          flex-direction: column;
          gap: 0.125rem;
        }
        .menu-header {
          padding: 0.5rem 0.625rem;
          border-bottom: 1px solid var(--border);
          margin-bottom: 0.25rem;
        }
        .menu-name {
          font-size: 0.8125rem;
          font-weight: 600;
          color: var(--text);
        }
        .menu-email {
          font-size: 0.75rem;
          color: var(--muted);
          word-break: break-all;
        }
        .menu-item {
          display: flex;
          align-items: center;
          width: 100%;
          text-align: left;
          padding: 0.45rem 0.625rem;
          border: none;
          border-radius: 0.5rem;
          background: transparent;
          color: var(--text);
          font-size: 0.8125rem;
          cursor: pointer;
          text-decoration: none;
          box-sizing: border-box;
        }
        .menu-item:hover {
          background: var(--bg-hover);
        }
        .menu-item.danger {
          color: #ef4444;
        }
      </style>
      <div class="gati-root ${dark ? 'dark' : ''}">
        ${
          user
            ? `
          <button type="button" class="pill" id="gati-pill" aria-expanded="${this._menuOpen}" aria-haspopup="menu">
            <span class="avatar">
              ${
                safeHttpUrl(user.avatarUrl)
                  ? `<img src="${escapeHtml(safeHttpUrl(user.avatarUrl))}" alt="" />`
                  : escapeHtml(getInitials(user))
              }
            </span>
            <span class="dot ${state === 'syncing' ? 'syncing' : ''}"></span>
            <span class="status-label">${escapeHtml(label || user.displayName || user.email)}</span>
          </button>
          ${
            this._menuOpen
              ? `
            <div class="menu" role="menu">
              <div class="menu-header">
                ${user.displayName ? `<div class="menu-name">${escapeHtml(user.displayName)}</div>` : ''}
                <div class="menu-email">${escapeHtml(user.email || '')}</div>
              </div>
              ${this._menuActions
                .map(
                  (action, idx) =>
                    `<button type="button" class="menu-item" data-action-idx="${idx}">${escapeHtml(action.label)}</button>`
                )
                .join('')}
              <a class="menu-item" href="${escapeHtml(accountUrl.toString())}" target="_blank" rel="noopener noreferrer">Mi cuenta</a>
              <button type="button" class="menu-item danger" id="gati-logout">Cerrar sesión</button>
            </div>`
              : ''
          }
        `
            : `
          <button type="button" class="pill" id="gati-login">
            <span class="dot"></span>
            <span>Iniciar sesión</span>
          </button>
        `
        }
      </div>
    `;

    const loginBtn = this.shadowRoot.getElementById('gati-login');
    if (loginBtn) {
      loginBtn.addEventListener('click', () => {
        void this.login();
      });
    }

    const pillBtn = this.shadowRoot.getElementById('gati-pill');
    if (pillBtn) {
      pillBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        this._menuOpen = !this._menuOpen;
        this._render();
      });
    }

    const logoutBtn = this.shadowRoot.getElementById('gati-logout');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', () => {
        void this.logout();
      });
    }

    this.shadowRoot.querySelectorAll('[data-action-idx]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.getAttribute('data-action-idx'));
        this._menuOpen = false;
        this._render();
        this._menuActions[idx]?.onClick?.();
      });
    });
  }
}

if (!customElements.get('gati-sso-widget')) {
  customElements.define('gati-sso-widget', GatiSsoWidget);
}

export { GatiSsoWidget };
