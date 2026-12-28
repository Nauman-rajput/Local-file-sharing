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


Object.assign(app, {
  stopApprovalPoll,
  setAuthTab,
  showLockScreen,
  showAppShell,
  dismissSplashOverlay,
  showErrorPage,
  hideErrorPage,
});
