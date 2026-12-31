import './utils/format.js';
import './components/toast.js';
import './components/sound.js';
import './components/notifications.js';
import './core/api.js';
import './core/events.js';
import './features/auth/index.js';
import './features/devices/index.js';
import './features/transfers/files.js';
import './features/transfers/upload.js';
import './features/transfers/notes.js';
import './features/messaging/index.js';
import './features/profile/index.js';
import './features/admin/index.js';
import { state, $, canAccessAllStorage, syncAuthStorageFlags } from './core/state.js';
import { app } from './core/registry.js';

export async function init() {
  bindEvents();
  app.applyViewMode();

  const params = new URLSearchParams(window.location.search);
  const forceSplash = params.get('splash') === '1';
  const forceError = params.get('error') === '1';
  let splashAlreadyShown = false;
  try { splashAlreadyShown = sessionStorage.getItem('ld_splash_done') === '1'; } catch (_) {}
  const shouldShowSplash = forceSplash || (!splashAlreadyShown && !forceError);
  const splashStart = Date.now();
  if (!shouldShowSplash) {
    app.dismissSplashOverlay(true);
  } else {
    const el = $('splashOverlay');
    if (el) {
      el.classList.remove('hidden', 'splash-exit');
      el.addEventListener('click', () => app.dismissSplashOverlay(false), { once: true });
    }
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') app.dismissSplashOverlay(false);
    }, { once: true });
  }

  if (forceError) {
    app.showErrorPage({
      code: 'ERROR · Preview',
      title: 'Signal Lost on Local LAN',
      message: 'This is the LocalDrop Rust branded error page. Retry or return home to resume normal operation.',
    });
    return;
  }

  app.hideErrorPage();

  const finishSplash = () => {
    if (!shouldShowSplash) return;
    const elapsed = Date.now() - splashStart;
    const wait = Math.max(0, 1100 - elapsed);
    setTimeout(() => app.dismissSplashOverlay(false), wait);
  };

  try {
    await app.tryAutoPairFromUrl();
    const authRes = await fetch('/api/auth/status');
    if (!authRes.ok) {
      throw new Error(`Server returned HTTP ${authRes.status}`);
    }
    const auth = await authRes.json();
    if (auth.policy) state.policy = auth.policy;
    state.joinPinRequired = Boolean(auth.joinPinRequired);
    state.cookiePersistent = Boolean(auth.cookiePersistent);
    syncAuthStorageFlags(auth);
    app.syncCookieConsentUI();
    state.me = auth.me || null;
    state.unlockedVaults = Array.isArray(auth.unlockedVaults) ? auth.unlockedVaults : [];

    if (auth.blocked) {
      app.showLockScreen('blocked');
      finishSplash();
      return;
    }
    if (auth.approvalRequired) {
      app.showLockScreen('approval');
      finishSplash();
      return;
    }
    if (!auth.authorized) {
      const lockMsg = auth.lockoutSeconds ? `Locked out for ${auth.lockoutSeconds}s due to failed attempts.` : '';
      app.showLockScreen('auth', lockMsg);
      finishSplash();
      return;
    }
    app.showAppShell();
    if (!(auth.isLocal || canAccessAllStorage()) && state.scope === 'received') {
      state.scope = 'my_received';
    }
    app.updateIdentityUI();
    await loadAll();
    app.connectSSE();
    finishSplash();
  } catch (err) {
    app.showErrorPage({
      code: 'OFFLINE · Server Unreachable',
      title: 'Unable to Reach LocalDrop',
      message: (err && err.message) ? `${err.message}. Verify LocalDrop Rust is running on the host laptop.` : 'Could not connect to the local server.',
    });
    app.toast('Could not connect to LocalDrop server', 'error');
  }
}

export async function loadAll() {
  await Promise.all([
    app.loadInfo(),
    app.loadProfile(),
    app.loadPeers(),
    app.loadFiles(),
    app.loadNotes(),
    app.loadContacts(),
    app.loadMessagesSummary(),
  ]);
  app.loadStoredNotifications();
  app.renderHomeQuickCards();
  app.renderHomeRecentActivity();
  app.updateNotifBadge();
  if (state.info && state.info.isLocal) {
    app.loadAdminDashboard().catch(() => {});
  }
}


export function switchMainTab(tab) {
  state.activeTab = tab;
  app.closeSidebar();
  document.querySelectorAll('.side-nav-item[data-tab]').forEach((b) => {
    const active = b.dataset.tab === tab;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', String(active));
  });
  const isHome = tab === 'home';
  const isClip = tab === 'clipboard';
  const isMonitor = tab === 'admin_monitor';
  const isMessages = tab === 'messages';
  $('tabHome').classList.toggle('hidden', !isHome);
  $('tabFiles').classList.toggle('hidden', isHome || isClip || isMonitor || isMessages);
  $('tabClipboard').classList.toggle('hidden', !isClip);
  $('tabAdminMonitor').classList.toggle('hidden', !isMonitor);
  $('tabMessages').classList.toggle('hidden', !isMessages);
  $('userFilesInspectorBar').classList.add('hidden');

  if (isHome) {
    app.renderUnlockedVaultsBar();
    app.renderHomeQuickCards();
    app.renderHomeRecentActivity();
    return;
  }

  if (isMonitor) {
    app.renderUnlockedVaultsBar();
    app.loadAdminDashboard().catch(() => {});
    return;
  }

  if (isMessages) {
    const emptyTextEl = $('chatEmptyText');
    if (emptyTextEl) {
      emptyTextEl.textContent = (state.info && state.info.isLocal)
        ? 'Chat privately with any connected or registered device on this network.'
        : 'Chat privately with the Laptop Admin or any accepted contact on this network.';
    }
    app.renderUnlockedVaultsBar();
    app.loadMessagesSummary(false).catch(() => {});
    if (state.messages.activePeerId) {
      app.loadChatThread(state.messages.activePeerId).catch(() => {});
    }
    return;
  }

  if (!isClip) {
    if (tab === 'vault') {
      state.scope = 'vault';
      if (!state.activeVaultId || !state.unlockedVaults.includes(state.activeVaultId)) {
        state.activeVaultId = state.unlockedVaults[0] || '';
      }
    } else if (tab === 'shared' || tab === 'my_received' || tab === 'my_shared' || tab === 'personal' || tab === 'all_storage') {
      state.scope = tab;
    } else {
      state.scope = (state.info && state.info.isLocal) || canAccessAllStorage() ? 'received' : 'my_received';
    }
    state.category = 'all';
    state.currentDir = '';
    app.renderUnlockedVaultsBar();
    app.syncFilePanelVisibility();
    app.loadFiles('');
  } else {
    app.renderUnlockedVaultsBar();
  }
}

// Event Binding
export function bindEvents() {
  // Error Page actions
  if ($('btnErrorRetry')) {
    $('btnErrorRetry').addEventListener('click', () => {
      window.location.href = '/';
    });
  }
  if ($('btnErrorHome')) {
    $('btnErrorHome').addEventListener('click', () => {
      window.location.href = '/';
    });
  }

  // Modal closers
  document.querySelectorAll('[data-close]').forEach((el) => {
    el.addEventListener('click', () => app.closeModal(el.dataset.close));
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      app.setNotifDropdownOpen(false);
      app.closeSidebar();
      ['qrModal', 'profileModal', 'userProfileModal', 'previewModal', 'unlockVaultModal', 'shareUploadedModal'].forEach(app.closeModal);
    }
  });

  // Side Panel Drawer Controls
  $('btnSidebarToggle').addEventListener('click', app.openSidebar);
  $('btnSidebarClose').addEventListener('click', app.closeSidebar);
  $('sidebarBackdrop').addEventListener('click', app.closeSidebar);
  $('navBtnProfile').addEventListener('click', () => { app.closeSidebar(); app.openProfileModal('profile'); });
  $('navBtnSettings').addEventListener('click', () => { app.closeSidebar(); app.openProfileModal('settings'); });
  $('btnHomeOpenNotifs').addEventListener('click', (e) => {
    e.stopPropagation();
    app.setNotifDropdownOpen(true);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });

  // Notification Bell Center Controls
  $('notifBellBtn').addEventListener('click', (e) => {
    e.stopPropagation();
    app.setNotifDropdownOpen(!state.notifOpen);
  });
  $('notifDropdown').addEventListener('click', (e) => e.stopPropagation());
  document.addEventListener('click', () => {
    if (state.notifOpen) app.setNotifDropdownOpen(false);
  });
  // Unlock Web Audio API on first user interaction so SSE chimes play reliably
  ['pointerdown', 'keydown', 'touchstart'].forEach((evt) => {
    document.addEventListener(evt, app.unlockAudioContext, { passive: true });
  });
  app.updateSoundToggleUI();
  if ($('btnNotifSoundToggle')) {
    $('btnNotifSoundToggle').addEventListener('click', async (e) => {
      e.stopPropagation();
      const nextVal = !(state.settings && state.settings.messageSounds);
      state.settings.messageSounds = nextVal;
      app.updateSoundToggleUI();
      if (nextVal) {
        app.unlockAudioContext();
        app.playNotificationSound('send_ok', true);
        app.toast('Notification sounds enabled', 'info');
      } else {
        app.toast('Notification sounds muted', 'info');
      }
      await app.saveProfileSettings({ messageSounds: nextVal }, false);
    });
  }
  if ($('btnTestSound')) {
    $('btnTestSound').addEventListener('click', () => {
      app.unlockAudioContext();
      app.playNotificationSound('file_received', true);
      app.toast('Notification sound preview', 'info');
    });
  }
  $('btnNotifMarkRead').addEventListener('click', () => {
    state.notifications.forEach((n) => { n.read = true; });
    app.saveStoredNotifications();
    app.updateNotifBadge();
    app.renderNotificationCenter();
    app.renderHomeRecentActivity();
  });
  $('btnNotifClear').addEventListener('click', () => {
    state.notifications = [];
    app.saveStoredNotifications();
    app.updateNotifBadge();
    app.renderNotificationCenter();
    app.renderHomeRecentActivity();
  });
  $('notifFilterBar').querySelectorAll('[data-notif-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.notifFilter = btn.dataset.notifFilter;
      $('notifFilterBar').querySelectorAll('[data-notif-filter]').forEach((b) => {
        b.classList.toggle('active', b === btn);
      });
      app.renderNotificationCenter();
    });
  });

  // Topbar Identity Badge -> Profile & Settings Modal
  $('myIdentityBadge').addEventListener('click', () => app.openProfileModal('profile'));

  // Profile & Settings inner tab switcher
  document.querySelectorAll('.profile-tab').forEach((btn) => {
    btn.addEventListener('click', () => app.setProfileTab(btn.dataset.profileTab));
  });
  $('btnProfCopyId').addEventListener('click', () => {
    const id = (state.profile && state.profile.id) || (state.me && state.me.id) || '';
    if (id) app.copyText(id);
  });
  $('btnProfUploadAvatar').addEventListener('click', () => $('profAvatarInput').click());
  $('profAvatarInput').addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (file) app.uploadAvatarFile(file);
    e.target.value = '';
  });
  $('btnProfRemoveAvatar').addEventListener('click', async () => {
    try {
      await app.apiFetch('/api/profile/avatar', { method: 'DELETE' });
      state.avatarVersion = Date.now();
      app.toast('Profile photo removed', 'info');
      await app.loadProfile();
      app.loadPeers().catch(() => {});
    } catch (err) {
      app.toast(err.message || 'Could not remove photo', 'error');
    }
  });
  $('profileEditForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('btnProfSave');
    btn.disabled = true;
    try {
      await app.apiFetch('/api/profile', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: $('profName').value.trim(),
          username: $('profUsername') ? $('profUsername').value.trim() : undefined,
          bio: $('profBio').value.trim(),
          deviceModel: $('profDeviceModel').value.trim(),
        }),
      });
      app.toast('Profile saved', 'success');
      await app.loadProfile();
      app.loadPeers().catch(() => {});
    } catch (err) {
      app.toast(err.message || 'Could not save profile', 'error');
    } finally {
      btn.disabled = false;
    }
  });
  $('passwordChangeForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = $('profPwError');
    errEl.classList.add('hidden');
    const currentPassword = $('profCurrentPw').value;
    const newPassword = $('profNewPw').value;
    const confirmPassword = $('profConfirmPw').value;
    if (newPassword.length < 8) {
      errEl.textContent = 'New password must be at least 8 characters.';
      errEl.classList.remove('hidden');
      return;
    }
    if (newPassword !== confirmPassword) {
      errEl.textContent = 'New passwords do not match.';
      errEl.classList.remove('hidden');
      return;
    }
    const btn = $('btnProfUpdatePw');
    btn.disabled = true;
    try {
      const res = await fetch('/api/profile/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        errEl.textContent = data.error || 'Could not update password';
        errEl.classList.remove('hidden');
        return;
      }
      $('profCurrentPw').value = '';
      $('profNewPw').value = '';
      $('profConfirmPw').value = '';
      app.toast(`Password updated${data.revokedSessions ? ` (${data.revokedSessions} other session(s) signed out)` : ''}`, 'success');
    } catch (_) {
      errEl.textContent = 'Connection error';
      errEl.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });
  $('settingsForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    await app.saveProfileSettings({
      viewMode: $('setViewMode').value,
      parallelStreams: parseInt($('setParallelStreams').value, 10) || 4,
      autoAcceptContacts: $('setAutoAcceptContacts').checked,
      messageSounds: $('setMessageSounds').checked,
    }, true);
    app.updateSoundToggleUI();
  });
  $('contactSearchInput').addEventListener('input', (e) => {
    state.contactSearch = e.target.value;
    app.renderContactsPanel();
  });

  // Public User Profile Modal actions
  $('btnPubProfCopyId').addEventListener('click', () => {
    if (state.publicProfileTarget && state.publicProfileTarget.id) {
      app.copyText(state.publicProfileTarget.id);
    }
  });
  $('btnPubProfMessage').addEventListener('click', () => {
    if (state.publicProfileTarget && state.publicProfileTarget.id) {
      app.closeModal('userProfileModal');
      app.openChatWith(state.publicProfileTarget.id);
    }
  });
  $('btnPubProfContact').addEventListener('click', async () => {
    if (state.publicProfileTarget && state.publicProfileTarget.id) {
      await app.requestContact(state.publicProfileTarget.id);
      app.closeModal('userProfileModal');
    }
  });

  // Private Messages Chat controls
  $('btnChatOpenContacts').addEventListener('click', () => app.openProfileModal('contacts'));
  $('btnChatStartFromEmpty').addEventListener('click', () => app.openProfileModal('contacts'));
  $('chatThreadSearch').addEventListener('input', (e) => {
    state.chatThreadSearch = e.target.value;
    app.renderChatThreads();
  });
  $('btnChatBack').addEventListener('click', () => {
    $('chatLayout').classList.remove('has-active-thread');
  });
  $('chatPeerHeader').addEventListener('click', () => {
    if (state.messages.activePeerId) app.openUserProfile(state.messages.activePeerId);
  });
  $('btnChatRequestContact').addEventListener('click', () => {
    if (state.messages.activePeerId) app.requestContact(state.messages.activePeerId);
  });
  $('chatComposerForm').addEventListener('submit', (e) => {
    e.preventDefault();
    app.sendChatMessage();
  });
  $('chatMessageInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      app.sendChatMessage();
    }
  });
  $('chatMessageInput').addEventListener('input', (e) => {
    const el = e.target;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 120)}px`;
    el.style.overflowY = el.scrollHeight > 120 ? 'auto' : 'hidden';
  });

  // Show/Hide Password Toggles
  document.querySelectorAll('[data-toggle-pw]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const input = $(btn.dataset.togglePw);
      if (!input) return;
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.classList.toggle('active', show);
      btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    });
  });
  $('btnOpenUnlockVault').addEventListener('click', () => app.openUnlockVaultModal(''));
  $('btnMeshUnlockVault').addEventListener('click', () => app.openUnlockVaultModal(''));

  $('btnLogout').addEventListener('click', async () => {
    if (!window.confirm('Log out of this Device ID and end active peer sessions?')) return;
    try {
      await fetch('/api/auth/logout', { method: 'POST' });
    } catch (_) {}
    if (state.eventSource) {
      try { state.eventSource.close(); } catch (_) {}
      state.eventSource = null;
    }
    try { localStorage.removeItem(app.notifStorageKey()); } catch (_) {}
    try { localStorage.removeItem('ld_cookie_consent'); } catch (_) {}
    state.cookiePersistent = false;
    state.notifications = [];
    state.me = null;
    state.unlockedVaults = [];
    state.activeVaultId = '';
    state.uploadTarget = 'auto';
    state.allStorageGranted = false;
    state.allStoragePending = false;
    state.inspectUserId = '';
    state.adminDashboard = null;
    app.toast('Logged out cleanly', 'info');
    app.refreshAuthGate().catch(() => app.showLockScreen('auth'));
  });

  // Unlock Another Device Vault by Password Form
  $('unlockVaultForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = $('vaultUnlockError');
    errEl.classList.add('hidden');
    const deviceId = $('vaultUnlockId').value.trim();
    const password = $('vaultUnlockPassword').value;
    if (!deviceId) {
      errEl.textContent = 'Username or Device ID is required.';
      errEl.classList.remove('hidden');
      return;
    }
    if (!password) return;
    const btn = $('btnUnlockVaultSubmit');
    btn.disabled = true;
    try {
      const res = await fetch('/api/auth/unlock-vault', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identifier: deviceId, deviceId, password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        errEl.textContent = data.error || 'Incorrect password or Device ID';
        errEl.classList.remove('hidden');
        return;
      }
      if (data.unlockedId && data.unlockedName) {
        state.vaultNames[data.unlockedId] = data.unlockedName;
      }
      if (Array.isArray(data.unlockedVaults)) {
        state.unlockedVaults = data.unlockedVaults;
      } else if (data.unlockedId && !state.unlockedVaults.includes(data.unlockedId)) {
        state.unlockedVaults.push(data.unlockedId);
      }
      app.closeModal('unlockVaultModal');
      $('vaultUnlockId').value = '';
      $('vaultUnlockPassword').value = '';
      const label = data.unlockedName ? `${data.unlockedId} (${data.unlockedName})` : data.unlockedId;
      app.toast(`🔓 Unlocked ${label} Vault!`, 'success');
      await app.loadPeers();
      const myId = state.me && state.me.id ? state.me.id : '';
      if (data.unlockedId === myId) {
        app.switchMainTab('my_shared');
      } else if (data.unlockedId) {
        app.openVaultTab(data.unlockedId);
      }
    } catch (_) {
      errEl.textContent = 'Connection error';
      errEl.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  // Own Vault Inline Unlock / Lock (uses account password)
  if ($('myVaultUnlockForm')) {
    $('myVaultUnlockForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = $('myVaultUnlockError');
      if (errEl) errEl.classList.add('hidden');
      const myId = state.me && state.me.id ? state.me.id : '';
      const password = $('myVaultPasswordInput').value;
      if (!myId || !password) return;
      const btn = $('btnMyVaultUnlockSubmit');
      if (btn) btn.disabled = true;
      try {
        const res = await fetch('/api/auth/unlock-vault', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: myId, password }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          if (errEl) {
            errEl.textContent = data.error || 'Incorrect account password';
            errEl.classList.remove('hidden');
          }
          return;
        }
        $('myVaultPasswordInput').value = '';
        state.unlockedVaults = Array.isArray(data.unlockedVaults) ? data.unlockedVaults : state.unlockedVaults;
        app.toast('🔓 Your Vault is unlocked', 'success');
        app.renderUnlockedVaultTabs();
        app.renderUploadTargetOptions();
        app.syncFilePanelVisibility();
        await app.loadFiles('');
      } catch (_) {
        if (errEl) {
          errEl.textContent = 'Connection error';
          errEl.classList.remove('hidden');
        }
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }
  if ($('btnLockMyVault')) {
    $('btnLockMyVault').addEventListener('click', async () => {
      const myId = state.me && state.me.id ? state.me.id : '';
      if (!myId) return;
      try {
        const data = await app.apiFetch('/api/auth/lock-vault', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId: myId }),
        });
        state.unlockedVaults = Array.isArray(data.unlockedVaults) ? data.unlockedVaults : [];
        app.toast('🔒 Your Vault is now locked', 'info');
        app.renderUnlockedVaultTabs();
        app.renderUploadTargetOptions();
        app.syncFilePanelVisibility();
      } catch (err) {
        app.toast(err.message || 'Could not lock vault', 'error');
      }
    });
  }

  // Share Uploaded Files Modal Actions
  if ($('btnShareConfirm')) {
    $('btnShareConfirm').addEventListener('click', () => app.submitShareUploadedModal());
  }
  if ($('btnShareSkip')) {
    $('btnShareSkip').addEventListener('click', () => {
      state.shareModalPaths = [];
      state.shareModalFileNames = [];
      app.closeModal('shareUploadedModal');
    });
  }

  // Cookie Consent Modal & Settings Toggle
  if ($('btnCookieAccept')) {
    $('btnCookieAccept').addEventListener('click', () => app.submitCookieConsent(true));
  }
  if ($('btnCookieDecline')) {
    $('btnCookieDecline').addEventListener('click', () => app.submitCookieConsent(false));
  }
  if ($('setRememberCookies')) {
    $('setRememberCookies').addEventListener('change', (e) => {
      app.submitCookieConsent(Boolean(e.target.checked));
    });
  }

  // Auth Gate 2-Tab Switcher
  $('authGateTabs').querySelectorAll('.auth-tab').forEach((btn) => {
    btn.addEventListener('click', () => app.setAuthTab(btn.dataset.authTab));
  });

  // Auth Gate Tab 1: New Device Registration
  $('registerForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = $('pinVerifyError');
    errEl.classList.add('hidden');
    const name = $('regDeviceName').value.trim() || app.guessDefaultDeviceName();
    const username = $('regUsername') ? $('regUsername').value.trim() : '';
    const password = $('regPassword').value;
    const joinPin = $('regJoinPin').value.trim();
    if (password.length < 8) {
      errEl.textContent = 'Password must be at least 8 characters.';
      errEl.classList.remove('hidden');
      return;
    }
    const btn = $('btnRegisterSubmit');
    btn.disabled = true;
    try {
      const savedConsent = app.getSavedCookieConsent();
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, username, password, joinPin, rememberCookies: savedConsent === 'accepted' }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        errEl.textContent = data.error || 'Registration failed';
        errEl.classList.remove('hidden');
        return;
      }
      if ($('regUsername')) $('regUsername').value = '';
      $('regPassword').value = '';
      $('regJoinPin').value = '';
      state.cookiePersistent = Boolean(data.cookiePersistent);
      if (data.device) {
        state.me = data.device;
        const welcomeTag = data.device.username ? `@${data.device.username} (${data.device.id})` : data.device.id;
        app.toast(`🎉 Created: ${welcomeTag}`, 'success');
      }
      if (data.approvalRequired) {
        app.showLockScreen('approval');
        if (!savedConsent) app.openCookieConsentPrompt();
        return;
      }
      app.showAppShell();
      app.updateIdentityUI();
      await loadAll();
      app.connectSSE();
      if (!savedConsent) app.openCookieConsentPrompt();
    } catch (_) {
      errEl.textContent = 'Connection error';
      errEl.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  // Auth Gate Tab 2: Unlock Existing ID
  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = $('pinVerifyError');
    errEl.classList.add('hidden');
    const identifier = $('loginDeviceId').value.trim();
    const password = $('loginPassword').value;
    const joinPin = $('loginJoinPin') ? $('loginJoinPin').value.trim() : '';
    if (!identifier) {
      errEl.textContent = 'Username or Device ID is required.';
      errEl.classList.remove('hidden');
      return;
    }
    if (!password) return;
    const btn = $('btnLoginSubmit');
    btn.disabled = true;
    try {
      const savedConsent = app.getSavedCookieConsent();
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identifier, deviceId: identifier, password, joinPin, rememberCookies: savedConsent === 'accepted' }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        errEl.textContent = data.error || 'Invalid Device ID or password';
        errEl.classList.remove('hidden');
        return;
      }
      $('loginPassword').value = '';
      state.cookiePersistent = Boolean(data.cookiePersistent);
      if (data.device) {
        state.me = data.device;
        app.toast(`🔓 Unlocked ${data.device.id} (${data.device.name})`, 'success');
      }
      if (data.approvalRequired) {
        app.showLockScreen('approval');
        if (!savedConsent) app.openCookieConsentPrompt();
        return;
      }
      app.showAppShell();
      app.updateIdentityUI();
      await loadAll();
      app.connectSSE();
      if (!savedConsent) app.openCookieConsentPrompt();
    } catch (_) {
      errEl.textContent = 'Connection error';
      errEl.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  // QR & URL
  $('btnQrModal').addEventListener('click', () => app.openModal('qrModal'));
  $('qrPreviewBtn').addEventListener('click', () => app.openModal('qrModal'));
  $('btnCopyUrl').addEventListener('click', () => app.copyText(state.activeUrl));
  $('btnCopyModalUrl').addEventListener('click', () => app.copyText(state.activeUrl));
  $('ifaceSelect').addEventListener('change', (e) => app.updateActiveUrlUI(e.target.value));

  // Host actions
  $('btnOpenFolder').addEventListener('click', async () => {
    try {
      const meta = app.getScopeRootMeta();
      const openTarget = state.currentDir
        ? state.currentDir
        : (state.category !== 'all' && meta.rootPrefix ? `${meta.rootPrefix}/${state.category}` : meta.rootPrefix);
      await app.apiFetch('/api/open-folder', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: openTarget }),
      });
      app.toast(`Opened ${openTarget || 'LocalDrop root'} on laptop`, 'success');
    } catch (err) {
      app.toast(err.message, 'error');
    }
  });

  $('btnPinSettings').addEventListener('click', () => app.openProfileModal('security'));

  $('pinConfigForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pin = $('pinConfigInput').value.trim();
    if (!pin) return;
    await app.updateSecurityPolicy({ pin });
    $('pinConfigInput').value = '';
  });

  $('btnRegenPin').addEventListener('click', () => app.updateSecurityPolicy({ regeneratePin: true }));
  $('btnRotateQr').addEventListener('click', () => app.updateSecurityPolicy({ rotatePair: true }));
  $('btnRevokeAll').addEventListener('click', () => {
    if (window.confirm('Kick all connected mobile devices? They will need to scan QR or unlock again.')) {
      app.updateSecurityPolicy({ revokeAllSessions: true });
    }
  });

  $('chkPinEnabled').addEventListener('change', (e) => app.updateSecurityPolicy({ pinEnabled: e.target.checked }));
  $('chkRequireApproval').addEventListener('change', (e) => app.updateSecurityPolicy({ requireApproval: e.target.checked }));
  $('chkProtectDelete').addEventListener('change', (e) => app.updateSecurityPolicy({ protectDelete: e.target.checked }));
  $('chkReadOnlyLan').addEventListener('change', (e) => app.updateSecurityPolicy({ readOnlyLan: e.target.checked }));

  // Sidebar Navigation Items
  document.querySelectorAll('.side-nav-item[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchMainTab(btn.dataset.tab));
  });

  // All-Storage Permission Gate & Filters
  $('btnRequestAllStorage').addEventListener('click', app.requestAllStoragePermission);
  $('btnCheckAllStorageStatus').addEventListener('click', async () => {
    try {
      const st = await fetch('/api/auth/status').then((r) => r.json());
      syncAuthStorageFlags(st);
      app.syncFilePanelVisibility();
      if (canAccessAllStorage()) {
        app.toast('🗄️ All-Storage access is granted!', 'success');
        app.loadFiles('');
      } else {
        app.toast('Still waiting for Admin approval on laptop...', 'info');
      }
    } catch (_) {
      app.toast('Could not check status', 'error');
    }
  });
  $('allStorageOwnerFilter').addEventListener('change', (e) => {
    state.allStorageOwnerFilter = e.target.value;
    state.currentDir = '';
    app.loadFiles('');
  });
  $('allStorageSectionFilter').addEventListener('change', (e) => {
    state.allStorageSectionFilter = e.target.value;
    state.currentDir = '';
    app.loadFiles('');
  });

  // Admin Server Monitor Controls
  $('btnRefreshAdminMonitor').addEventListener('click', async () => {
    try {
      await app.loadAdminDashboard();
      app.toast('Server Monitor refreshed', 'success');
    } catch (err) {
      app.toast(err.message || 'Refresh failed', 'error');
    }
  });
  $('adminExchangeDeviceFilter').addEventListener('change', (e) => {
    state.adminExchangeDeviceFilter = e.target.value;
    app.renderAdminExchanges();
  });
  $('adminExchangeSearch').addEventListener('input', (e) => {
    state.adminExchangeSearch = e.target.value;
    app.renderAdminExchanges();
  });

  $('uploadTargetSelect').addEventListener('change', (e) => {
    state.uploadTarget = e.target.value;
    app.updateDropzoneDestinationLabel();
  });

  // File pickers & new folder
  $('btnPickFiles').addEventListener('click', () => $('fileInput').click());
  $('btnPickFolder').addEventListener('click', () => $('folderInput').click());
  $('fileInput').addEventListener('change', (e) => {
    app.enqueueFiles(Array.from(e.target.files || []));
    e.target.value = '';
  });
  $('folderInput').addEventListener('change', (e) => {
    app.enqueueFiles(Array.from(e.target.files || []));
    e.target.value = '';
  });
  $('btnNewFolder').addEventListener('click', async () => {
    const name = window.prompt('New folder name:');
    if (!name || !name.trim()) return;
    const meta = app.getScopeRootMeta();
    const parentDir = state.currentDir
      ? state.currentDir
      : (state.category !== 'all' ? `${meta.rootPrefix}/${state.category}` : meta.rootPrefix);
    try {
      await app.apiFetch('/api/folders', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ dir: parentDir, name: name.trim() }),
      });
      app.toast(`Folder "${name.trim()}" created in ${parentDir}`, 'success');
      app.loadFiles();
    } catch (err) {
      app.toast(err.message, 'error');
    }
  });

  $('btnClearFinished').addEventListener('click', () => {
    state.uploads = state.uploads.filter((u) => u.status === 'uploading' || u.status === 'queued');
    app.renderUploadQueueFull();
  });

  const turboSel = $('turboSelect');
  if (turboSel) {
    turboSel.value = String(state.parallelStreams || 4);
    turboSel.addEventListener('change', (e) => {
      state.parallelStreams = parseInt(e.target.value, 10) || 4;
      localStorage.setItem('ld_streams', String(state.parallelStreams));
      app.saveProfileSettings({ parallelStreams: state.parallelStreams }, false);
      app.toast(`Upload speed mode: ${state.parallelStreams}x parallel streams`, 'info');
    });
  }

  // Search, Sort, Filters, View Mode, Multi-select
  $('searchInput').addEventListener('input', (e) => {
    state.search = e.target.value;
    app.renderFiles();
  });
  $('sortSelect').addEventListener('change', (e) => {
    state.sort = e.target.value;
    app.renderFiles();
  });
  $('categoryChips').querySelectorAll('.chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      state.category = chip.dataset.cat;
      state.currentDir = '';
      app.loadFiles('');
    });
  });
  $('btnViewToggle').addEventListener('click', () => {
    state.viewMode = state.viewMode === 'grid' ? 'list' : 'grid';
    localStorage.setItem('ld_view', state.viewMode);
    app.applyViewMode();
    app.saveProfileSettings({ viewMode: state.viewMode }, false);
  });
  $('btnSelectMode').addEventListener('click', () => {
    state.selectMode = !state.selectMode;
    state.selected.clear();
    app.updateSelectionBar();
    app.renderFiles();
  });
  $('btnCancelSelect').addEventListener('click', () => {
    state.selectMode = false;
    state.selected.clear();
    app.updateSelectionBar();
    app.renderFiles();
  });
  $('btnSelectAll').addEventListener('click', () => {
    app.getFilteredItems().forEach((item) => state.selected.add(item.path));
    app.updateSelectionBar();
    app.renderFiles();
  });
  $('btnDownloadZip').addEventListener('click', app.downloadSelectedZip);
  $('btnDeleteSelected').addEventListener('click', () => {
    app.confirmDelete(Array.from(state.selected), '');
  });

  // Notes
  $('btnSendNote').addEventListener('click', app.sendNote);
  $('noteInput').addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      app.sendNote();
    }
  });

  // Global Drag & Drop
  const isDropBlocked = () => (
    state.activeTab === 'received' ||
    state.activeTab === 'my_received' ||
    (state.activeTab !== 'home' && (state.scope === 'received' || state.scope === 'my_received'))
  );
  let dragCounter = 0;
  window.addEventListener('dragenter', (e) => {
    if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes('Files')) return;
    if (isDropBlocked()) return;
    e.preventDefault();
    dragCounter++;
    $('dragOverlay').classList.remove('hidden');
    $('dropzone').classList.add('dragover');
  });
  window.addEventListener('dragover', (e) => {
    if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes('Files')) return;
    if (isDropBlocked()) return;
    e.preventDefault();
  });
  window.addEventListener('dragleave', () => {
    dragCounter = Math.max(0, dragCounter - 1);
    if (dragCounter === 0) {
      $('dragOverlay').classList.add('hidden');
      $('dropzone').classList.remove('dragover');
    }
  });
  window.addEventListener('drop', async (e) => {
    e.preventDefault();
    dragCounter = 0;
    $('dragOverlay').classList.add('hidden');
    $('dropzone').classList.remove('dragover');
    if (isDropBlocked()) {
      app.toast('Switch to Personal tab to upload files.', 'info');
      return;
    }
    if (!e.dataTransfer) return;
    const extracted = await app.extractDroppedItems(e.dataTransfer);
    if (extracted.length > 0) {
      app.enqueueFiles(extracted);
    }
  });
}


Object.assign(app, {
  init,
  loadAll,
  switchMainTab,
  bindEvents,
});

init();
