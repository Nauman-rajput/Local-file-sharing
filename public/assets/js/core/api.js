import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../core/state.js';
import { app } from '../core/registry.js';

export async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  if (res.status === 401) {
    refreshAuthGate().catch(() => app.showLockScreen('auth'));
    throw new Error('Authentication required');
  }
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    const data = await res.json();
    if (res.status === 403 && data.blocked) {
      app.showLockScreen('blocked');
      throw new Error(data.error || 'Blocked');
    }
    if (res.status === 403 && data.approvalRequired) {
      app.showLockScreen('approval');
      throw new Error(data.error || 'Approval required');
    }
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res;
}

// Auth / Identity Gate / QR Pair Init

export async function refreshAuthGate(extraMsg = '') {
  const auth = await fetch('/api/auth/status').then((r) => r.json());
  if (auth.policy) state.policy = auth.policy;
  state.joinPinRequired = Boolean(auth.joinPinRequired);
  state.cookiePersistent = Boolean(auth.cookiePersistent);
  syncAuthStorageFlags(auth);
  app.syncCookieConsentUI();
  state.me = auth.me || null;
  state.unlockedVaults = Array.isArray(auth.unlockedVaults) ? auth.unlockedVaults : [];
  if (auth.blocked) {
    app.showLockScreen('blocked');
  } else if (auth.approvalRequired) {
    app.showLockScreen('approval');
  } else if (!auth.authorized) {
    const lockMsg = extraMsg || (auth.lockoutSeconds ? `Locked out for ${auth.lockoutSeconds}s due to failed attempts.` : '');
    app.showLockScreen('auth', lockMsg);
  } else {
    app.showAppShell();
    app.updateIdentityUI();
  }
  return auth;
}


export async function tryAutoPairFromUrl() {
  const params = new URLSearchParams(window.location.search);
  const pairToken = params.get('pair');
  if (!pairToken) return false;

  // Clean the pair token out of the address bar immediately
  try {
    const cleanUrl = window.location.pathname + window.location.hash;
    window.history.replaceState({}, document.title, cleanUrl);
  } catch (_) {}

  try {
    const res = await fetch('/api/auth/pair', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: pairToken }),
    });
    if (res.ok) {
      const data = await res.json().catch(() => ({}));
      if (data.needsRegistration) {
        app.toast('QR Verified! Set your Device Name & Password to get your unique ID.', 'success');
      } else {
        app.toast('Paired securely via Laptop QR!', 'success');
      }
      return true;
    }
  } catch (_) {}
  return false;
}


Object.assign(app, {
  apiFetch,
  refreshAuthGate,
  tryAutoPairFromUrl,
});
