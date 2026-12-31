import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../../core/state.js';
import { app } from '../../core/registry.js';

export function stopApprovalPoll() {
  if (state.approvalPollTimer) {
    clearInterval(state.approvalPollTimer);
    state.approvalPollTimer = null;
  }
}

export function setAuthTab(tab) {
  state.authTab = tab === 'login' ? 'login' : 'register';
  const isReg = state.authTab === 'register';
  $('authGateTabs').querySelectorAll('.auth-tab').forEach((btn) => {
    const active = btn.dataset.authTab === state.authTab;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  $('registerForm').classList.toggle('hidden', !isReg);
  $('loginForm').classList.toggle('hidden', isReg);
  $('pinVerifyError').classList.add('hidden');
  setTimeout(() => {
    if (isReg) {
      const nameInput = $('regDeviceName');
      if (!nameInput.value.trim()) nameInput.value = app.guessDefaultDeviceName();
      $('regPassword').focus();
    } else {
      $('loginPassword').focus();
    }
  }, 60);
}

export function showLockScreen(mode = 'auth', extraMsg = '') {
  $('appShell').classList.add('hidden');
  $('pinScreen').classList.remove('hidden');
  const authTabs = $('authGateTabs');
  const regForm = $('registerForm');
  const loginForm = $('loginForm');
  const waitBox = $('approvalWaitBox');
  const errEl = $('pinVerifyError');
  errEl.classList.add('hidden');
  if (extraMsg) {
    errEl.textContent = extraMsg;
    errEl.classList.remove('hidden');
  }

  if (mode === 'blocked') {
    stopApprovalPoll();
    $('lockTitle').textContent = 'Access Blocked';
    $('lockSubtitle').textContent = 'This device IP has been blocked by the laptop host.';
    authTabs.classList.add('hidden');
    regForm.classList.add('hidden');
    loginForm.classList.add('hidden');
    waitBox.classList.add('hidden');
  } else if (mode === 'approval') {
    $('lockTitle').textContent = 'Waiting for Laptop Approval';
    $('lockSubtitle').textContent = 'Ask the laptop owner to click Approve in LocalDrop Security Center.';
    authTabs.classList.add('hidden');
    regForm.classList.add('hidden');
    loginForm.classList.add('hidden');
    waitBox.classList.remove('hidden');
    if (!state.approvalPollTimer) {
      state.approvalPollTimer = setInterval(async () => {
        try {
          const st = await fetch('/api/auth/status').then((r) => r.json());
          if (st.policy) state.policy = st.policy;
          state.joinPinRequired = Boolean(st.joinPinRequired);
          syncAuthStorageFlags(st);
          if (st.blocked) {
            showLockScreen('blocked');
          } else if (st.authorized) {
            stopApprovalPoll();
            state.me = st.me || state.me;
            state.unlockedVaults = Array.isArray(st.unlockedVaults) ? st.unlockedVaults : [];
            showAppShell();
            app.updateIdentityUI();
            await app.loadAll();
            app.connectSSE();
          }
        } catch (_) {}
      }, 2500);
    }
  } else {
    stopApprovalPoll();
    $('lockTitle').textContent = 'Connect to LocalDrop';
    $('lockSubtitle').textContent = state.joinPinRequired
      ? 'Create your unique Device ID (with laptop PIN) or unlock an existing ID by password.'
      : 'Create your unique Device ID with a password, or unlock an existing ID from any device.';
    authTabs.classList.remove('hidden');
    waitBox.classList.add('hidden');
    const joinPinGroup = $('regJoinPinGroup');
    const joinPinInput = $('regJoinPin');
    joinPinGroup.classList.toggle('hidden', !state.joinPinRequired);
    joinPinInput.required = Boolean(state.joinPinRequired);
    const loginPinGroup = $('loginJoinPinGroup');
    const loginPinInput = $('loginJoinPin');
    if (loginPinGroup && loginPinInput) {
      loginPinGroup.classList.toggle('hidden', !state.joinPinRequired);
      loginPinInput.required = Boolean(state.joinPinRequired);
    }
    if (!$('regDeviceName').value.trim()) {
      $('regDeviceName').value = app.guessDefaultDeviceName();
    }
    setAuthTab(state.authTab || 'register');
  }
}


export function showAppShell() {
  stopApprovalPoll();
  $('pinScreen').classList.add('hidden');
  $('appShell').classList.remove('hidden');
}


let splashDismissed = false;
export function dismissSplashOverlay(immediate = false) {
  if (splashDismissed) return;
  splashDismissed = true;
  const el = $('splashOverlay');
  if (!el) return;
  try { sessionStorage.setItem('ld_splash_done', '1'); } catch (_) {}
  if (immediate) {
    el.classList.add('hidden');
    return;
  }
  el.classList.add('splash-exit');
  setTimeout(() => { el.classList.add('hidden'); }, 350);
}

export function showErrorPage({ code = 'OFFLINE', title = 'Unable to Reach LocalDrop', message = 'Could not connect to the local server. Make sure LocalDrop Rust is running and both devices share the same Wi-Fi or LAN subnet.' } = {}) {
  dismissSplashOverlay(true);
  const el = $('errorOverlay');
  if (!el) return;
  if ($('errorCodeBadge')) $('errorCodeBadge').textContent = code;
  if ($('errorTitle')) $('errorTitle').textContent = title;
  if ($('errorMessage')) $('errorMessage').textContent = message;
  el.classList.remove('hidden');
}

export function hideErrorPage() {
  const el = $('errorOverlay');
  if (el) el.classList.add('hidden');
}

export function getSavedCookieConsent() {
  try {
    const v = localStorage.getItem('ld_cookie_consent');
    if (v === 'accepted' || v === 'declined') return v;
  } catch (_) {}
  return null;
}

export function syncCookieConsentUI() {
  const isLocal = Boolean(state.info && state.info.isLocal);
  const row = $('setRememberCookiesRow');
  const chk = $('setRememberCookies');
  if (row) row.classList.toggle('hidden', isLocal);
  if (chk) chk.checked = Boolean(state.cookiePersistent);
}

export function openCookieConsentPrompt() {
  const modal = $('cookieConsentModal');
  if (modal) modal.classList.remove('hidden');
}

export async function submitCookieConsent(accept) {
  const acceptBool = Boolean(accept);
  const btnA = $('btnCookieAccept');
  const btnD = $('btnCookieDecline');
  if (btnA) btnA.disabled = true;
  if (btnD) btnD.disabled = true;
  try {
    const res = await fetch('/api/auth/cookie-consent', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accept: acceptBool }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      app.toast(data.error || 'Could not update cookie preference', 'error');
      return false;
    }
    state.cookiePersistent = Boolean(data.persistent);
    try {
      localStorage.setItem('ld_cookie_consent', acceptBool ? 'accepted' : 'declined');
    } catch (_) {}
    syncCookieConsentUI();
    app.closeModal('cookieConsentModal');
    if (acceptBool) {
      app.toast('Cookies saved — you will stay signed in on this browser.', 'success');
    } else {
      app.toast('Cookies declined — session-only login active.', 'info');
    }
    return true;
  } catch (_) {
    app.toast('Connection error while saving cookie preference', 'error');
    return false;
  } finally {
    if (btnA) btnA.disabled = false;
    if (btnD) btnD.disabled = false;
  }
}

Object.assign(app, {
  stopApprovalPoll,
  setAuthTab,
  showLockScreen,
  showAppShell,
  dismissSplashOverlay,
  showErrorPage,
  hideErrorPage,
  getSavedCookieConsent,
  syncCookieConsentUI,
  openCookieConsentPrompt,
  submitCookieConsent,
});
