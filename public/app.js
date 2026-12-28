(() => {
  'use strict';

  const state = {
    info: null,
    activeUrl: '',
    me: null,            // { id, name, role, ip }
    joinPinRequired: false,
    authTab: 'register', // 'register' | 'login'
    scope: 'received',   // 'received' | 'shared' | 'my_received' | 'my_shared' | 'personal' | 'vault' | 'all_storage' | 'user_files'
    activeVaultId: '',   // selected unlocked vault ID when scope === 'vault'
    unlockedVaults: [],  // string[]
    vaultNames: {},      // { [id]: name }
    allStorageGranted: false,
    allStoragePending: false,
    allStorageOwnerFilter: 'all',
    allStorageSectionFilter: 'all',
    inspectUserId: '',
    inspectSection: 'all',
    adminDashboard: null,
    adminRefreshTimer: null,
    adminExchangeDeviceFilter: 'all',
    adminExchangeSearch: '',
    peers: {
      me: null,
      online: [],
      registered: [],
      incomingRequests: [],
      outgoingRequests: [],
      activePeers: [],
      unlockedVaults: [],
    },
    category: 'all',     // 'all' | 'Images' | 'Videos' | 'Audio' | 'Documents' | 'Archives' | 'Apps' | 'Code' | 'Others'
    currentDir: '',      // '' or scoped subfolder
    categoryCounts: {},
    uploadTarget: 'auto',
    items: [],
    notes: [],
    search: '',
    sort: 'newest',
    viewMode: localStorage.getItem('ld_view') || 'grid',
    selectMode: false,
    selected: new Set(),
    activeTab: 'home',
    notifications: [],
    notifFilter: 'all',
    notifOpen: false,
    prevThreadUnreads: {},
    recentNotifKeys: new Map(),
    hostPendingDevices: [],
    eventSource: null,
    uploads: [],
    profile: null,
    settings: {
      viewMode: localStorage.getItem('ld_view') || 'grid',
      parallelStreams: parseInt(localStorage.getItem('ld_streams') || '4', 10),
      autoAcceptContacts: false,
      messageSounds: true,
    },
    avatarVersion: Date.now(),
    activeProfileTab: 'profile',
    contacts: {
      contacts: [],
      incoming: [],
      outgoing: [],
    },
    contactSearch: '',
    messages: {
      threads: [],
      totalUnread: 0,
      activePeerId: '',
      activePeer: null,
      activeMessages: [],
      isContact: true,
    },
    chatThreadSearch: '',
    publicProfileTarget: null,
    dmRefreshTimer: null,
    contactRefreshTimer: null,
    profileRefreshTimer: null,
    activeWorkers: 0,
    parallelStreams: parseInt(localStorage.getItem('ld_streams') || '4', 10),
    refreshTimer: null,
    peersRefreshTimer: null,
    progressRafScheduled: false,
    lastProgressPaint: 0,
    approvalPollTimer: null,
    policy: { pinEnabled: true, requireApproval: false, protectDelete: true, readOnlyLan: false },
  };

  const $ = (id) => document.getElementById(id);

  // Formatters
  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const val = bytes / Math.pow(1024, i);
    return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
  }

  function formatTime(ms) {
    const d = new Date(ms);
    const diff = Date.now() - ms;
    if (diff < 60000) return 'Just now';
    if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
    if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  function formatLogTimestamp(ts) {
    if (!ts) return '—';
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return String(ts);
    const sameDay = d.toDateString() === new Date().toDateString();
    if (sameDay) {
      return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    }
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  function canAccessAllStorage() {
    if (state.info && state.info.isLocal) return true;
    if (state.me && (state.me.id === 'ADMIN' || state.me.role === 'admin')) return true;
    return Boolean(state.allStorageGranted);
  }

  function syncAuthStorageFlags(obj) {
    if (!obj) return;
    if (typeof obj.allStorageGranted === 'boolean') state.allStorageGranted = obj.allStorageGranted;
    if (typeof obj.allStoragePending === 'boolean') state.allStoragePending = obj.allStoragePending;
    if (obj.isLocal) {
      state.allStorageGranted = true;
      state.allStoragePending = false;
    }
  }

  function formatEta(seconds) {
    if (!Number.isFinite(seconds) || seconds <= 0) return '';
    if (seconds < 60) return `${Math.ceil(seconds)}s left`;
    const mins = Math.floor(seconds / 60);
    const secs = Math.ceil(seconds % 60);
    return `${mins}m ${secs}s left`;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function linkify(text) {
    const escaped = escapeHtml(text);
    return escaped.replace(/(https?:\/\/[^\s<]+)/gi, '<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>');
  }

  // Reliable clipboard copy (works on http://192.168.x.x on mobile browsers too)
  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        toast('Copied to clipboard', 'success');
        return;
      }
    } catch (_) {}
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try {
      document.execCommand('copy');
      toast('Copied to clipboard', 'success');
    } catch (_) {
      toast('Copy failed — select and copy manually', 'error');
    }
    document.body.removeChild(ta);
  }

  function toast(message, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = message;
    $('toastContainer').appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.25s';
      setTimeout(() => el.remove(), 260);
    }, 3000);
  }

  function guessDefaultDeviceName() {
    const ua = navigator.userAgent || '';
    if (/iPhone/i.test(ua)) return 'iPhone';
    if (/iPad/i.test(ua)) return 'iPad';
    if (/Android/i.test(ua)) return 'Android Phone';
    if (/Macintosh|Mac OS X/i.test(ua)) return 'MacBook';
    if (/Windows/i.test(ua)) return 'Windows PC';
    if (/Linux/i.test(ua)) return 'Linux Device';
    return 'My Device';
  }

  function getDeviceNameById(id) {
    if (!id) return '';
    if (state.me && state.me.id === id) return state.me.name || id;
    const onlineHit = (state.peers.online || []).find((d) => d.id === id);
    if (onlineHit && onlineHit.name) return onlineHit.name;
    const regHit = (state.peers.registered || []).find((d) => d.id === id);
    if (regHit && regHit.name) return regHit.name;
    if (state.vaultNames[id]) return state.vaultNames[id];
    if (id === 'ADMIN') return 'Laptop Host';
    return id;
  }

  // API helper
  async function apiFetch(url, options = {}) {
    const res = await fetch(url, options);
    if (res.status === 401) {
      refreshAuthGate().catch(() => showLockScreen('auth'));
      throw new Error('Authentication required');
    }
    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      const data = await res.json();
      if (res.status === 403 && data.blocked) {
        showLockScreen('blocked');
        throw new Error(data.error || 'Blocked');
      }
      if (res.status === 403 && data.approvalRequired) {
        showLockScreen('approval');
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
  function stopApprovalPoll() {
    if (state.approvalPollTimer) {
      clearInterval(state.approvalPollTimer);
      state.approvalPollTimer = null;
    }
  }

  function setAuthTab(tab) {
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
        if (!nameInput.value.trim()) nameInput.value = guessDefaultDeviceName();
        $('regPassword').focus();
      } else {
        $('loginPassword').focus();
      }
    }, 60);
  }

  function showLockScreen(mode = 'auth', extraMsg = '') {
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
              updateIdentityUI();
              await loadAll();
              connectSSE();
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
        $('regDeviceName').value = guessDefaultDeviceName();
      }
      setAuthTab(state.authTab || 'register');
    }
  }

  async function refreshAuthGate(extraMsg = '') {
    const auth = await fetch('/api/auth/status').then((r) => r.json());
    if (auth.policy) state.policy = auth.policy;
    state.joinPinRequired = Boolean(auth.joinPinRequired);
    syncAuthStorageFlags(auth);
    state.me = auth.me || null;
    state.unlockedVaults = Array.isArray(auth.unlockedVaults) ? auth.unlockedVaults : [];
    if (auth.blocked) {
      showLockScreen('blocked');
    } else if (auth.approvalRequired) {
      showLockScreen('approval');
    } else if (!auth.authorized) {
      const lockMsg = extraMsg || (auth.lockoutSeconds ? `Locked out for ${auth.lockoutSeconds}s due to failed attempts.` : '');
      showLockScreen('auth', lockMsg);
    } else {
      showAppShell();
      updateIdentityUI();
    }
    return auth;
  }

  function showAppShell() {
    stopApprovalPoll();
    $('pinScreen').classList.add('hidden');
    $('appShell').classList.remove('hidden');
  }

  async function tryAutoPairFromUrl() {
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
          toast('QR Verified! Set your Device Name & Password to get your unique ID.', 'success');
        } else {
          toast('Paired securely via Laptop QR!', 'success');
        }
        return true;
      }
    } catch (_) {}
    return false;
  }

  let splashDismissed = false;
  function dismissSplashOverlay(immediate = false) {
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

  function showErrorPage({ code = 'OFFLINE', title = 'Unable to Reach LocalDrop', message = 'Could not connect to the local server. Make sure LocalDrop Rust is running and both devices share the same Wi-Fi or LAN subnet.' } = {}) {
    dismissSplashOverlay(true);
    const el = $('errorOverlay');
    if (!el) return;
    if ($('errorCodeBadge')) $('errorCodeBadge').textContent = code;
    if ($('errorTitle')) $('errorTitle').textContent = title;
    if ($('errorMessage')) $('errorMessage').textContent = message;
    el.classList.remove('hidden');
  }

  function hideErrorPage() {
    const el = $('errorOverlay');
    if (el) el.classList.add('hidden');
  }

  async function init() {
    bindEvents();
    applyViewMode();

    const params = new URLSearchParams(window.location.search);
    const forceSplash = params.get('splash') === '1';
    const forceError = params.get('error') === '1';
    let splashAlreadyShown = false;
    try { splashAlreadyShown = sessionStorage.getItem('ld_splash_done') === '1'; } catch (_) {}
    const shouldShowSplash = forceSplash || (!splashAlreadyShown && !forceError);
    const splashStart = Date.now();
    if (!shouldShowSplash) {
      dismissSplashOverlay(true);
    } else {
      const el = $('splashOverlay');
      if (el) {
        el.classList.remove('hidden', 'splash-exit');
        el.addEventListener('click', () => dismissSplashOverlay(false), { once: true });
      }
      document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') dismissSplashOverlay(false);
      }, { once: true });
    }

    if (forceError) {
      showErrorPage({
        code: 'ERROR · Preview',
        title: 'Signal Lost on Local LAN',
        message: 'This is the LocalDrop Rust branded error page. Retry or return home to resume normal operation.',
      });
      return;
    }

    hideErrorPage();

    const finishSplash = () => {
      if (!shouldShowSplash) return;
      const elapsed = Date.now() - splashStart;
      const wait = Math.max(0, 1100 - elapsed);
      setTimeout(() => dismissSplashOverlay(false), wait);
    };

    try {
      await tryAutoPairFromUrl();
      const authRes = await fetch('/api/auth/status');
      if (!authRes.ok) {
        throw new Error(`Server returned HTTP ${authRes.status}`);
      }
      const auth = await authRes.json();
      if (auth.policy) state.policy = auth.policy;
      state.joinPinRequired = Boolean(auth.joinPinRequired);
      syncAuthStorageFlags(auth);
      state.me = auth.me || null;
      state.unlockedVaults = Array.isArray(auth.unlockedVaults) ? auth.unlockedVaults : [];

      if (auth.blocked) {
        showLockScreen('blocked');
        finishSplash();
        return;
      }
      if (auth.approvalRequired) {
        showLockScreen('approval');
        finishSplash();
        return;
      }
      if (!auth.authorized) {
        const lockMsg = auth.lockoutSeconds ? `Locked out for ${auth.lockoutSeconds}s due to failed attempts.` : '';
        showLockScreen('auth', lockMsg);
        finishSplash();
        return;
      }
      showAppShell();
      if (!(auth.isLocal || canAccessAllStorage()) && state.scope === 'received') {
        state.scope = 'my_received';
      }
      updateIdentityUI();
      await loadAll();
      connectSSE();
      finishSplash();
    } catch (err) {
      showErrorPage({
        code: 'OFFLINE · Server Unreachable',
        title: 'Unable to Reach LocalDrop',
        message: (err && err.message) ? `${err.message}. Verify LocalDrop Rust is running on the host laptop.` : 'Could not connect to the local server.',
      });
      toast('Could not connect to LocalDrop server', 'error');
    }
  }

  async function loadAll() {
    await Promise.all([
      loadInfo(),
      loadProfile(),
      loadPeers(),
      loadFiles(),
      loadNotes(),
      loadContacts(),
      loadMessagesSummary(),
    ]);
    loadStoredNotifications();
    renderHomeQuickCards();
    renderHomeRecentActivity();
    updateNotifBadge();
    if (state.info && state.info.isLocal) {
      loadAdminDashboard().catch(() => {});
    }
  }

  async function loadInfo() {
    const info = await apiFetch('/api/info');
    state.info = info;
    state.activeUrl = state.activeUrl || info.primaryUrl;

    $('hostNameText').textContent = `${info.hostname} · Port ${info.port}`;
    updateActiveUrlUI(state.activeUrl);

    // Interfaces dropdown if multiple IPs exist
    const sel = $('ifaceSelect');
    if (info.interfaces && info.interfaces.length > 1) {
      sel.innerHTML = info.interfaces
        .map((i) => `<option value="${escapeHtml(i.url)}" ${i.url === state.activeUrl ? 'selected' : ''}>${escapeHtml(i.name)} (${escapeHtml(i.ip)})</option>`)
        .join('');
      sel.classList.remove('hidden');
    } else {
      sel.classList.add('hidden');
    }

    // Storage stats
    syncAuthStorageFlags(info);
    if (!info.isLocal && !canAccessAllStorage() && state.scope === 'received') {
      state.scope = 'my_received';
    }
    $('statFiles').textContent = `${info.fileCount} ${info.fileCount === 1 ? 'file' : 'files'}`;
    $('statSize').textContent = `${formatBytes(info.totalSize)} total`;
    if (info.receivedCount != null) $('receivedCountBadge').textContent = info.receivedCount;
    if (info.sharedCount != null) $('sharedCountBadge').textContent = info.sharedCount;
    if (info.personalCount != null) $('personalCountBadge').textContent = info.personalCount;
    updateAllStorageBadge(info.allStorageCount != null ? info.allStorageCount : info.fileCount);
    if (info.diskFree != null) {
      $('statDisk').textContent = `${formatBytes(info.diskFree)} free on disk`;
      $('statDisk').classList.remove('hidden');
      const sideNote = $('sidebarStorageNote');
      if (sideNote) sideNote.textContent = `${formatBytes(info.totalSize)} used · ${formatBytes(info.diskFree)} free`;
    }
    renderHomeQuickCards();
    updateDropzoneDestinationLabel();

    if (info.policy) state.policy = info.policy;

    // Host-only controls (Open Folder + Security Center + PIN chip + Server Monitor tab)
    const pinChip = $('statPinChip');
    if (info.isLocal) {
      $('btnOpenFolder').classList.remove('hidden');
      $('btnPinSettings').classList.remove('hidden');
      $('tabBtnAdminMonitor').classList.remove('hidden');
      $('pinBtnLabel').textContent = info.pinEnabled ? `Security · PIN ${info.pin}` : 'Security';
      if (info.pinEnabled && info.pin) {
        pinChip.textContent = `PIN: ${info.pin}`;
        pinChip.classList.remove('hidden');
      } else {
        pinChip.classList.add('hidden');
      }
      const pBadge = $('pendingBadge');
      if (info.pendingCount > 0) {
        pBadge.textContent = info.pendingCount;
        pBadge.classList.remove('hidden');
      } else {
        pBadge.classList.add('hidden');
      }
      refreshSecurityOverviewIfHost();
      scheduleAdminDashboardRefresh();
    } else {
      $('btnOpenFolder').classList.add('hidden');
      $('btnPinSettings').classList.add('hidden');
      $('tabBtnAdminMonitor').classList.add('hidden');
      $('allStorageAlertBar').classList.add('hidden');
      pinChip.classList.add('hidden');
    }

    applyLanSafetyUI();
    updateIdentityUI();
    updateDevicesUI(info.devices);
  }

  function updateAllStorageBadge(count) {
    const badge = $('allStorageCountBadge');
    if (!badge) return;
    if (!canAccessAllStorage()) {
      badge.textContent = '🔒';
    } else if (count != null) {
      badge.textContent = String(count);
    }
  }

  function updateIdentityUI() {
    const badge = $('myIdentityBadge');
    const avatarEl = $('myTopbarAvatar');
    const nameEl = $('myNameText');
    const idText = $('myIdText');
    const logoutBtn = $('btnLogout');
    const isLocal = Boolean(state.info && state.info.isLocal);
    const me = state.profile || state.me || (isLocal ? { id: 'ADMIN', name: (state.info && state.info.hostname) || 'Laptop Host', role: 'admin', hasAvatar: false } : null);

    if (me && me.id) {
      const displayName = me.name || me.id;
      if (avatarEl) {
        avatarEl.outerHTML = renderAvatarHtml(me.id, displayName, Boolean(me.hasAvatar), 'avatar-xs', 'myTopbarAvatar');
      }
      if (nameEl) nameEl.textContent = displayName;
      idText.textContent = me.id;
      badge.title = `${displayName} (${me.id}) — Open Profile & Settings`;
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }

    const secTabBtn = $('profTabBtnSecurity');
    if (secTabBtn) secTabBtn.classList.toggle('hidden', !isLocal);

    const isRemote = state.info ? !state.info.isLocal : Boolean(me && me.id !== 'ADMIN' && me.role !== 'admin');
    logoutBtn.classList.toggle('hidden', !isRemote);

    const isDeviceUser = Boolean(me && me.id && me.id !== 'ADMIN' && me.role !== 'admin');
    $('tabBtnMyReceived').classList.toggle('hidden', !isDeviceUser);
    $('tabBtnMyShared').classList.toggle('hidden', !isDeviceUser);
    if (isDeviceUser) {
      $('myReceivedLabel').textContent = `My Inbox (${me.id})`;
      $('mySharedLabel').textContent = `My Vault (${me.id})`;
    }

    renderUnlockedVaultTabs();
  }

  function renderUnlockedVaultTabs() {
    const vaults = state.unlockedVaults || [];
    const tabBtn = $('tabBtnVaults');
    const badge = $('vaultsCountBadge');
    // Keep Vaults nav item always visible in the sidebar
    tabBtn.classList.remove('hidden');
    badge.textContent = String(vaults.length);
    renderUnlockedVaultsBar();
    renderHomeQuickCards();
  }

  function renderUnlockedVaultsBar() {
    const bar = $('unlockedVaultsBar');
    const vaults = state.unlockedVaults || [];
    if (state.activeTab !== 'vault') {
      bar.classList.add('hidden');
      bar.innerHTML = '';
      return;
    }
    if (vaults.length === 0) {
      bar.classList.remove('hidden');
      bar.innerHTML =
        `<span class="muted small-text">No vaults unlocked yet. Unlock any Device ID with its password.</span>` +
        `<button type="button" class="btn btn-xs btn-primary" id="btnBarUnlockVault">🔑 Unlock Vault</button>`;
      const ub = document.getElementById('btnBarUnlockVault');
      if (ub) ub.addEventListener('click', () => openUnlockVaultModal(''));
      return;
    }
    if (!state.activeVaultId || !vaults.includes(state.activeVaultId)) {
      state.activeVaultId = vaults[0];
    }
    bar.classList.remove('hidden');
    bar.innerHTML =
      `<span class="muted small-text" style="font-weight:700;">🔑 Unlocked Vaults:</span>` +
      vaults.map((vid) => {
        const name = getDeviceNameById(vid);
        const label = name && name !== vid ? `${vid} (${name})` : vid;
        const active = vid === state.activeVaultId ? 'active' : '';
        return `<button type="button" class="vault-pill ${active}" data-vault-pill="${escapeHtml(vid)}">🔓 ${escapeHtml(label)}</button>`;
      }).join('');

    bar.querySelectorAll('[data-vault-pill]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const vid = btn.dataset.vaultPill;
        state.activeVaultId = vid;
        state.scope = 'vault';
        state.category = 'all';
        state.currentDir = '';
        renderUnlockedVaultsBar();
        loadFiles('');
      });
    });
  }

  // Peer-to-Peer Mesh & Consent Management
  function schedulePeersRefresh() {
    if (state.peersRefreshTimer) clearTimeout(state.peersRefreshTimer);
    state.peersRefreshTimer = setTimeout(() => {
      state.peersRefreshTimer = null;
      loadPeers().catch(() => {});
    }, 200);
  }

  async function loadPeers() {
    const data = await apiFetch('/api/peers');
    state.peers = {
      me: data.me || state.me,
      online: Array.isArray(data.online) ? data.online : [],
      registered: Array.isArray(data.registered) ? data.registered : [],
      incomingRequests: Array.isArray(data.incomingRequests) ? data.incomingRequests : [],
      outgoingRequests: Array.isArray(data.outgoingRequests) ? data.outgoingRequests : [],
      activePeers: Array.isArray(data.activePeers) ? data.activePeers : [],
      unlockedVaults: Array.isArray(data.unlockedVaults) ? data.unlockedVaults : [],
    };
    if (data.me) state.me = data.me;
    if (Array.isArray(data.unlockedVaults)) state.unlockedVaults = data.unlockedVaults;

    for (const d of [...state.peers.online, ...state.peers.registered]) {
      if (d && d.id && d.name) state.vaultNames[d.id] = d.name;
    }

    if (state.scope === 'vault' && state.activeVaultId && !state.unlockedVaults.includes(state.activeVaultId)) {
      if (state.unlockedVaults.length > 0) {
        state.activeVaultId = state.unlockedVaults[0];
      } else {
        switchMainTab('received');
      }
    }

    updateIdentityUI();
    renderPeerConsentBanner();
    renderPeerDevicesMesh();
    renderUploadTargetOptions();
    updateDropzoneDestinationLabel();
    updateNotifBadge();
    renderHomeQuickCards();
    if (state.notifOpen) renderNotificationCenter();
  }

  function renderPeerConsentBanner() {
    const banner = $('peerConsentBanner');
    const reqs = state.peers.incomingRequests || [];
    if (reqs.length === 0) {
      banner.classList.add('hidden');
      banner.innerHTML = '';
      return;
    }
    banner.classList.remove('hidden');
    banner.innerHTML = reqs.map((req) => {
      const fromName = req.fromName || getDeviceNameById(req.fromId);
      return `
        <div class="peer-consent-row">
          <div class="peer-consent-text">
            📨 Device <code>${escapeHtml(req.fromId)}</code> (${escapeHtml(fromName)}) wants to share files with you <em>(this session only)</em>.
          </div>
          <div class="peer-consent-actions">
            <button type="button" class="btn btn-xs btn-primary" data-peer-respond="accept" data-from-id="${escapeHtml(req.fromId)}">✓ Accept for Session</button>
            <button type="button" class="btn btn-xs btn-danger" data-peer-respond="decline" data-from-id="${escapeHtml(req.fromId)}">✕ Decline</button>
          </div>
        </div>
      `;
    }).join('');

    banner.querySelectorAll('[data-peer-respond]').forEach((btn) => {
      btn.addEventListener('click', () => {
        respondToPeerRequest(btn.dataset.fromId, btn.dataset.peerRespond === 'accept');
      });
    });
  }

  function renderPeerDevicesMesh() {
    const grid = $('peerDevicesGrid');
    const footer = $('peerMeshFooter');
    const online = state.peers.online || [];
    const registered = state.peers.registered || [];
    const activePeers = new Set(state.peers.activePeers || []);
    const outgoing = new Set(state.peers.outgoingRequests || []);
    const incomingMap = new Map((state.peers.incomingRequests || []).map((r) => [r.fromId, r]));
    const unlockedSet = new Set(state.unlockedVaults || []);
    const myId = state.me ? state.me.id : null;

    $('peerOnlineCountBadge').textContent = `${online.length} online`;

    if (online.length === 0) {
      grid.innerHTML = '<div class="muted small-text">No active devices discovered yet.</div>';
    } else {
      grid.innerHTML = online.map((d) => {
        const isMe = Boolean(myId && d.id === myId);
        const isAdmin = d.id === 'ADMIN' || d.role === 'admin';
        const isActivePeer = activePeers.has(d.id);
        const isPendingOut = outgoing.has(d.id);
        const isPendingIn = incomingMap.has(d.id);
        const isUnlocked = unlockedSet.has(d.id);

        let badgeHtml = '';
        let actionsHtml = '';

        if (isMe) {
          badgeHtml = '<span class="peer-status-badge you">(You)</span>';
          actionsHtml = `<button type="button" class="btn btn-xs btn-secondary" data-copy-id="${escapeHtml(d.id)}">Copy My ID</button>`;
        } else if (isAdmin) {
          badgeHtml = '<span class="peer-status-badge admin">Admin Host</span>';
          actionsHtml = `<button type="button" class="btn btn-xs btn-primary" data-send-target="received">Send to Admin</button>`;
          actionsHtml += `<button type="button" class="btn btn-xs btn-secondary" data-chat-id="${escapeHtml(d.id)}">💬 Message</button>`;
        } else {
          if (isActivePeer) {
            badgeHtml = '<span class="peer-status-badge active">✓ Session Active</span>';
            actionsHtml += `<button type="button" class="btn btn-xs btn-primary" data-send-target="peer:${escapeHtml(d.id)}">Send Files</button>`;
            actionsHtml += `<button type="button" class="btn btn-xs btn-danger" data-peer-revoke="${escapeHtml(d.id)}">End Session</button>`;
          } else if (isPendingOut) {
            badgeHtml = '<span class="peer-status-badge pending">⏳ Waiting Approval...</span>';
          } else if (isPendingIn) {
            badgeHtml = '<span class="peer-status-badge pending">📨 Requested You</span>';
            actionsHtml += `<button type="button" class="btn btn-xs btn-primary" data-peer-respond="accept" data-from-id="${escapeHtml(d.id)}">✓ Accept</button>`;
            actionsHtml += `<button type="button" class="btn btn-xs btn-danger" data-peer-respond="decline" data-from-id="${escapeHtml(d.id)}">✕ Decline</button>`;
          } else {
            actionsHtml += `<button type="button" class="btn btn-xs btn-primary" data-peer-request="${escapeHtml(d.id)}">Request Share</button>`;
          }

          if (isUnlocked) {
            actionsHtml += `<button type="button" class="btn btn-xs btn-secondary" data-open-vault="${escapeHtml(d.id)}">🔓 Browse Vault</button>`;
          } else {
            actionsHtml += `<button type="button" class="btn btn-xs btn-secondary" data-unlock-id="${escapeHtml(d.id)}">🔑 Password</button>`;
          }

          const isContact = (state.info && state.info.isLocal) || isContactId(d.id);
          if (isContact) {
            actionsHtml += `<button type="button" class="btn btn-xs btn-secondary" data-chat-id="${escapeHtml(d.id)}">💬 Message</button>`;
          } else {
            actionsHtml += `<button type="button" class="btn btn-xs btn-ghost" data-add-contact="${escapeHtml(d.id)}">+ Contact</button>`;
          }
        }

        const cardCls = isMe ? 'is-me' : (isActivePeer ? 'is-active-peer' : '');
        const avHtml = renderAvatarHtml(d.id, d.name || d.id, Boolean(d.hasAvatar), 'avatar-sm');
        return `
          <div class="peer-card ${cardCls}">
            <div class="peer-card-top">
              <div class="peer-id-wrap">
                <button type="button" class="peer-avatar-btn" data-open-profile="${escapeHtml(d.id)}" title="View profile of ${escapeHtml(d.name || d.id)}">${avHtml}</button>
                <span class="peer-online-dot"></span>
                <span class="peer-id-code ${isAdmin ? 'admin-code' : ''}">${escapeHtml(d.id)}</span>
                <span class="peer-meta" title="${escapeHtml(d.name || d.id)}">${escapeHtml(d.name || d.id)}</span>
              </div>
              ${badgeHtml}
            </div>
            <div class="peer-ip">${escapeHtml(d.ip || 'LAN')}${d.deviceModel ? ` · ${escapeHtml(d.deviceModel)}` : ''}</div>
            ${actionsHtml ? `<div class="peer-card-actions">${actionsHtml}</div>` : ''}
          </div>
        `;
      }).join('');
    }

    // Bind mesh card actions
    grid.querySelectorAll('[data-copy-id]').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.dataset.copyId));
    });
    grid.querySelectorAll('[data-open-profile]').forEach((btn) => {
      btn.addEventListener('click', () => openUserProfile(btn.dataset.openProfile));
    });
    grid.querySelectorAll('[data-chat-id]').forEach((btn) => {
      btn.addEventListener('click', () => openChatWith(btn.dataset.chatId));
    });
    grid.querySelectorAll('[data-add-contact]').forEach((btn) => {
      btn.addEventListener('click', () => requestContact(btn.dataset.addContact));
    });
    grid.querySelectorAll('[data-send-target]').forEach((btn) => {
      btn.addEventListener('click', () => focusUploadForTarget(btn.dataset.sendTarget));
    });
    grid.querySelectorAll('[data-peer-request]').forEach((btn) => {
      btn.addEventListener('click', () => sendPeerRequest(btn.dataset.peerRequest));
    });
    grid.querySelectorAll('[data-peer-revoke]').forEach((btn) => {
      btn.addEventListener('click', () => revokePeerSession(btn.dataset.peerRevoke));
    });
    grid.querySelectorAll('[data-peer-respond]').forEach((btn) => {
      btn.addEventListener('click', () => respondToPeerRequest(btn.dataset.fromId, btn.dataset.peerRespond === 'accept'));
    });
    grid.querySelectorAll('[data-unlock-id]').forEach((btn) => {
      btn.addEventListener('click', () => openUnlockVaultModal(btn.dataset.unlockId));
    });
    grid.querySelectorAll('[data-open-vault]').forEach((btn) => {
      btn.addEventListener('click', () => openVaultTab(btn.dataset.openVault));
    });

    // Show subtle footer if offline registered vaults exist
    const onlineIds = new Set(online.map((d) => d.id));
    const offlineReg = registered.filter((r) => r.id && !onlineIds.has(r.id) && r.id !== myId && r.id !== 'ADMIN');
    if (offlineReg.length > 0) {
      footer.classList.remove('hidden');
      footer.innerHTML = `<span>${offlineReg.length} offline registered device ${offlineReg.length === 1 ? 'ID' : 'IDs'} (${offlineReg.map((r) => escapeHtml(r.id)).slice(0, 4).join(', ')}${offlineReg.length > 4 ? '…' : ''}) — unlock anytime by password.</span>`;
    } else {
      footer.classList.add('hidden');
      footer.innerHTML = '';
    }
  }

  async function sendPeerRequest(targetId) {
    try {
      const res = await apiFetch('/api/peer/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetId }),
      });
      const name = getDeviceNameById(targetId);
      if (res.status === 'active') {
        toast(`✓ Share session active with ${targetId} (${name})`, 'success');
      } else {
        toast(`📨 Share request sent to ${targetId} (${name}) — waiting approval`, 'info');
      }
      await loadPeers();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function respondToPeerRequest(fromId, accept) {
    try {
      await apiFetch('/api/peer/respond', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fromId, accept }),
      });
      const name = getDeviceNameById(fromId);
      if (accept) {
        toast(`✓ Session active with ${fromId} (${name})`, 'success');
      } else {
        toast(`Declined share request from ${fromId}`, 'info');
      }
      await loadPeers();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function revokePeerSession(peerId) {
    try {
      await apiFetch('/api/peer/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ peerId }),
      });
      if (state.uploadTarget === `peer:${peerId}`) {
        state.uploadTarget = 'auto';
      }
      toast(`Ended share session with ${peerId}`, 'info');
      await loadPeers();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function openUnlockVaultModal(prefillId = '') {
    $('vaultUnlockId').value = prefillId || '';
    $('vaultUnlockPassword').value = '';
    $('vaultUnlockError').classList.add('hidden');
    openModal('unlockVaultModal');
    setTimeout(() => {
      if (prefillId) $('vaultUnlockPassword').focus();
      else $('vaultUnlockId').focus();
    }, 60);
  }

  function openVaultTab(vaultId) {
    state.activeVaultId = vaultId;
    switchMainTab('vault');
  }

  function focusUploadForTarget(target) {
    if (state.activeTab === 'clipboard' || state.activeTab === 'admin_monitor' || state.scope === 'user_files') {
      switchMainTab('received');
    }
    state.uploadTarget = target;
    renderUploadTargetOptions();
    const sel = $('uploadTargetSelect');
    if (sel) sel.value = target;
    updateDropzoneDestinationLabel();
    const dz = $('dropzone');
    if (dz) {
      dz.scrollIntoView({ behavior: 'smooth', block: 'center' });
      dz.classList.add('pulse-highlight');
      setTimeout(() => dz.classList.remove('pulse-highlight'), 1400);
    }
  }

  function renderUploadTargetOptions() {
    const sel = $('uploadTargetSelect');
    if (!sel) return;
    const prev = state.uploadTarget || 'auto';
    const isDeviceUser = Boolean(state.me && state.me.id && state.me.id !== 'ADMIN' && state.me.role !== 'admin');

    const opts = [
      { value: 'auto', label: 'Auto (Smart Folder)' },
      { value: 'personal', label: '🔒 My Personal Directory' },
      { value: 'received', label: 'Laptop: Received' },
      { value: 'shared', label: 'Laptop: Shared' },
    ];
    if (isDeviceUser) {
      opts.push({ value: 'my_shared', label: `My Vault (${state.me.id})` });
    }
    for (const peerId of (state.peers.activePeers || [])) {
      const name = getDeviceNameById(peerId);
      const label = name && name !== peerId ? `Send to ${peerId} (${name}) ✓` : `Send to ${peerId} ✓`;
      opts.push({ value: `peer:${peerId}`, label });
    }
    for (const vaultId of (state.unlockedVaults || [])) {
      const name = getDeviceNameById(vaultId);
      const label = name && name !== vaultId ? `Send to ${vaultId} (${name}) Vault 🔑` : `Send to ${vaultId} Vault 🔑`;
      opts.push({ value: `vault:${vaultId}`, label });
    }

    sel.innerHTML = opts
      .map((o) => `<option value="${escapeHtml(o.value)}">${escapeHtml(o.label)}</option>`)
      .join('');

    const stillValid = opts.some((o) => o.value === prev);
    state.uploadTarget = stillValid ? prev : 'auto';
    sel.value = state.uploadTarget;
  }

  function applyLanSafetyUI() {
    const isRemote = state.info && !state.info.isLocal;
    const banner = $('lanSafetyBanner');
    const noteComposer = document.querySelector('.clipboard-composer');

    if (!isRemote) {
      banner.classList.add('hidden');
      if (noteComposer) noteComposer.classList.remove('hidden');
      syncFilePanelVisibility();
      return;
    }

    if (state.policy.readOnlyLan) {
      banner.textContent = '🛡️ Read-Only LAN Mode is active on the laptop — viewing & downloading only.';
      banner.classList.remove('hidden');
      if (noteComposer) noteComposer.classList.add('hidden');
    } else if (state.policy.protectDelete) {
      banner.textContent = '🛡️ LAN Safety Active — Delete & Rename are protected by the laptop host.';
      banner.classList.remove('hidden');
      if (noteComposer) noteComposer.classList.remove('hidden');
    } else {
      banner.classList.add('hidden');
      if (noteComposer) noteComposer.classList.remove('hidden');
    }
    syncFilePanelVisibility();
  }

  function syncFilePanelVisibility() {
    const isGateActive = state.scope === 'all_storage' && !canAccessAllStorage();
    const isReadOnlyRemote = Boolean(state.info && !state.info.isLocal && state.policy.readOnlyLan);
    const isInspector = state.scope === 'user_files';

    $('allStorageGate').classList.toggle('hidden', !isGateActive);
    if (isGateActive) {
      $('allStorageGateRequestBox').classList.toggle('hidden', Boolean(state.allStoragePending));
      $('allStorageGatePendingBox').classList.toggle('hidden', !state.allStoragePending);
    }

    $('allStorageFiltersBar').classList.toggle('hidden', state.scope !== 'all_storage' || isGateActive);
    $('userFilesInspectorBar').classList.toggle('hidden', !isInspector);
    $('dropzone').classList.toggle('hidden', isGateActive || isReadOnlyRemote || isInspector);
    $('btnNewFolder').classList.toggle('hidden', state.scope === 'all_storage' || isInspector);
    $('explorerToolbar').classList.toggle('hidden', isGateActive);
    $('categoryChips').classList.toggle('hidden', isGateActive);
    $('fileContainer').classList.toggle('hidden', isGateActive);
    if (isGateActive) {
      $('selectionBar').classList.add('hidden');
      $('emptyState').classList.add('hidden');
    }
    updateAllStorageBadge();
  }

  async function refreshSecurityOverviewIfHost() {
    if (!state.info || !state.info.isLocal) return;
    try {
      const ov = await apiFetch('/api/security/overview');
      state.hostPendingDevices = Array.isArray(ov.pending) ? ov.pending : [];
      renderPendingAlertBar(state.hostPendingDevices);
      updateNotifBadge();
      if (state.notifOpen) renderNotificationCenter();
      if (!$('profileModal').classList.contains('hidden') && state.activeProfileTab === 'security') {
        renderSecurityModal(ov);
      }
    } catch (_) {}
  }

  function renderPendingAlertBar(pending) {
    const bar = $('pendingAlertBar');
    if (!pending || pending.length === 0) {
      bar.classList.add('hidden');
      bar.innerHTML = '';
      return;
    }
    bar.classList.remove('hidden');
    bar.innerHTML = pending.map((p) => `
      <div class="pending-alert-row">
        <div><strong>⚠️ New LAN Device Request:</strong> ${escapeHtml(p.name)} (<code>${escapeHtml(p.ip)}</code>)</div>
        <div class="sec-dev-actions">
          <button class="btn btn-xs btn-primary" data-dev-act="approve" data-ip="${escapeHtml(p.ip)}">Approve</button>
          <button class="btn btn-xs btn-danger" data-dev-act="block" data-ip="${escapeHtml(p.ip)}">Block</button>
        </div>
      </div>
    `).join('');
    bindDeviceActionButtons(bar);
  }

  function renderSecurityModal(ov) {
    $('secPinDisplay').textContent = ov.policy.pinEnabled ? ov.pin : 'OFF';
    $('chkPinEnabled').checked = Boolean(ov.policy.pinEnabled);
    $('chkRequireApproval').checked = Boolean(ov.policy.requireApproval);
    $('chkProtectDelete').checked = Boolean(ov.policy.protectDelete);
    $('chkReadOnlyLan').checked = Boolean(ov.policy.readOnlyLan);

    // Devices & Blocklist
    const rows = [];
    for (const p of (ov.pending || [])) {
      rows.push(`
        <div class="sec-dev-row">
          <div><strong>${escapeHtml(p.name)}</strong> <span class="muted">${escapeHtml(p.ip)} · Pending</span></div>
          <div class="sec-dev-actions">
            <button class="btn btn-xs btn-primary" data-dev-act="approve" data-ip="${escapeHtml(p.ip)}">Approve</button>
            <button class="btn btn-xs btn-danger" data-dev-act="block" data-ip="${escapeHtml(p.ip)}">Block</button>
          </div>
        </div>
      `);
    }
    for (const d of ((ov.devices && ov.devices.devices) || [])) {
      if (d.isLocal) continue;
      rows.push(`
        <div class="sec-dev-row">
          <div><strong>${escapeHtml(d.name)}</strong> <span class="muted">${escapeHtml(d.ip)} · Connected</span></div>
          <div class="sec-dev-actions">
            <button class="btn btn-xs btn-secondary" data-dev-act="kick" data-ip="${escapeHtml(d.ip)}">Kick</button>
            <button class="btn btn-xs btn-danger" data-dev-act="block" data-ip="${escapeHtml(d.ip)}">Block</button>
          </div>
        </div>
      `);
    }
    for (const bip of (ov.blocked || [])) {
      rows.push(`
        <div class="sec-dev-row">
          <div><strong>Blocked Device</strong> <span class="muted">${escapeHtml(bip)}</span></div>
          <div class="sec-dev-actions">
            <button class="btn btn-xs btn-secondary" data-dev-act="unblock" data-ip="${escapeHtml(bip)}">Unblock</button>
          </div>
        </div>
      `);
    }
    const devBox = $('secDevicesList');
    devBox.innerHTML = rows.length ? rows.join('') : '<div class="muted small-text">No remote LAN devices connected or blocked.</div>';
    bindDeviceActionButtons(devBox);

    // Audit Log
    const auditBox = $('secAuditList');
    const logs = ov.audit || [];
    auditBox.innerHTML = logs.length
      ? logs.map((e) => `
          <div class="audit-row ${escapeHtml(e.level)}">
            <span><strong>${escapeHtml(e.action)}</strong> · ${escapeHtml(e.detail)} <span class="muted">(${escapeHtml(e.ip)})</span></span>
            <span class="muted">${formatTime(e.time)}</span>
          </div>
        `).join('')
      : '<div class="muted small-text">No security events yet.</div>';
  }

  function bindDeviceActionButtons(root) {
    root.querySelectorAll('[data-dev-act]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const action = btn.dataset.devAct;
        const ip = btn.dataset.ip;
        try {
          await apiFetch('/api/security/device', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action, ip }),
          });
          toast(`Device ${ip}: ${action}d`, 'success');
          loadInfo();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });
  }

  async function updateSecurityPolicy(payload) {
    try {
      await apiFetch('/api/security/policy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      await loadInfo();
      // Refresh QR image cache-buster if pair token rotated
      if (payload.rotatePair) {
        updateActiveUrlUI(state.activeUrl);
      }
      toast('LAN security updated', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function updateActiveUrlUI(url) {
    state.activeUrl = url;
    $('lanUrlText').textContent = url;
    $('qrModalUrl').textContent = url;
    const qrSrc = `/api/qr?url=${encodeURIComponent(url)}&_=${Date.now()}`;
    $('qrThumbImg').src = qrSrc;
    $('qrLargeImg').src = qrSrc;
  }

  function updateDevicesUI(stats) {
    if (!stats) return;
    const count = stats.count || 1;
    $('deviceCountLabel').textContent = `${count} ${count === 1 ? 'device' : 'devices'} connected`;
    const box = $('connectedDevicesList');
    if (stats.devices && stats.devices.length > 0) {
      box.innerHTML =
        `<div class="muted" style="margin-bottom:4px">Active devices on LAN:</div>` +
        stats.devices
          .map((d) => `<div class="device-pill"><span>${escapeHtml(d.name)}</span><span class="muted">${escapeHtml(d.ip)}</span></div>`)
          .join('');
    } else {
      box.innerHTML = '';
    }
  }

  // SSE Live Sync
  function connectSSE() {
    if (state.eventSource) {
      try { state.eventSource.close(); } catch (_) {}
    }
    const es = new EventSource('/api/events');
    state.eventSource = es;

    es.onopen = () => {
      $('liveDot').classList.remove('offline');
    };
    es.onerror = () => {
      $('liveDot').classList.add('offline');
    };
    es.addEventListener('devices', (e) => {
      try { updateDevicesUI(JSON.parse(e.data)); } catch (_) {}
      schedulePeersRefresh();
      scheduleAdminDashboardRefresh();
    });
    es.addEventListener('peer', (e) => {
      schedulePeersRefresh();
      scheduleAdminDashboardRefresh();
      try {
        const ev = JSON.parse(e.data);
        const myId = state.me ? state.me.id : null;
        if (ev.action === 'request' && ev.targetId === myId) {
          playNotificationSound('approval');
          toast(`📨 ${ev.fromId} (${ev.fromName || ev.fromId}) wants to share files with you!`, 'info');
        } else if (ev.action === 'accepted') {
          const otherId = ev.fromId === myId ? ev.targetId : ev.fromId;
          const otherName = ev.fromId === myId ? (ev.targetName || otherId) : (ev.fromName || otherId);
          toast(`✓ Share session active with ${otherId} (${otherName})!`, 'success');
        } else if (ev.action === 'declined' && ev.targetId === myId) {
          toast(`${ev.fromId} (${ev.fromName || ev.fromId}) declined your share request`, 'error');
        } else if (ev.action === 'revoked') {
          const otherId = ev.fromId === myId ? ev.targetId : ev.fromId;
          toast(`Share session ended with ${otherId}`, 'info');
        }
      } catch (_) {}
    });
    es.addEventListener('peer_file', (e) => {
      try {
        const ev = JSON.parse(e.data);
        const myId = state.me ? state.me.id : (state.info && state.info.isLocal ? 'ADMIN' : null);
        if (myId && ev.targetId === myId && ev.fromId !== myId) {
          const fromLabel = ev.fromName && ev.fromName !== ev.fromId ? `${ev.fromName} (${ev.fromId})` : ev.fromId;
          toast(`📥 Received ${ev.name} from ${fromLabel}!`, 'success');
          pushNotification({
            type: 'file_received',
            title: `File received from ${fromLabel}`,
            body: ev.name || 'New file received',
            targetTab: (state.info && state.info.isLocal) ? 'received' : 'my_received',
            dedupKey: `rx:${ev.fromId}:${ev.name}`,
          });
        }
      } catch (_) {}
      scheduleFilesRefresh();
      scheduleAdminDashboardRefresh();
    });
    es.addEventListener('storage_perm', (e) => {
      try {
        const ev = JSON.parse(e.data);
        const isLocal = Boolean(state.info && state.info.isLocal);
        const myId = state.me ? state.me.id : null;
        if (isLocal) {
          scheduleAdminDashboardRefresh();
          if (ev.action === 'request') {
            playNotificationSound('approval');
            toast(`🗄️ ${ev.deviceId} (${ev.deviceName || ev.deviceId}) requested All-Storage access!`, 'info');
          }
        } else if (myId && ev.deviceId === myId) {
          if (ev.action === 'granted') {
            state.allStorageGranted = true;
            state.allStoragePending = false;
            playNotificationSound('approval');
            toast('🗄️ Admin granted All-Storage access!', 'success');
            syncFilePanelVisibility();
            if (state.scope === 'all_storage') {
              loadFiles('').catch(() => {});
            }
          } else if (ev.action === 'revoked') {
            state.allStorageGranted = false;
            state.allStoragePending = false;
            toast('🔒 Admin revoked All-Storage access', 'error');
            syncFilePanelVisibility();
          } else if (ev.action === 'request') {
            state.allStoragePending = true;
            syncFilePanelVisibility();
          }
        }
      } catch (_) {}
    });
    es.addEventListener('exchange', () => {
      scheduleAdminDashboardRefresh();
    });
    es.addEventListener('files', (e) => {
      try {
        const ev = e && e.data ? JSON.parse(e.data) : null;
        const myId = state.me ? state.me.id : (state.info && state.info.isLocal ? 'ADMIN' : null);
        const isLocal = Boolean(state.info && state.info.isLocal);
        if (ev && ev.action === 'upload' && ev.fromId && ev.fromId !== myId) {
          const fromLabel = ev.fromName && ev.fromName !== ev.fromId ? `${ev.fromName} (${ev.fromId})` : ev.fromId;
          const sizeTxt = ev.size ? ` (${formatBytes(ev.size)})` : '';
          if (isLocal && (ev.toId === 'ADMIN' || ev.section === 'received')) {
            pushNotification({
              type: 'file_received',
              title: `File received from ${fromLabel}`,
              body: `${ev.name || 'File'}${sizeTxt}`,
              targetTab: 'received',
              dedupKey: `rx:${ev.fromId}:${ev.name}`,
            });
          } else if (!isLocal && ev.section === 'shared') {
            pushNotification({
              type: 'file_received',
              title: `File received from ${fromLabel}`,
              body: `${ev.name || 'File'}${sizeTxt} → Shared`,
              targetTab: 'shared',
              dedupKey: `rx:${ev.fromId}:${ev.name}`,
            });
          }
        }
      } catch (_) {}
      scheduleFilesRefresh();
      scheduleAdminDashboardRefresh();
    });
    es.addEventListener('notes', () => {
      loadNotes();
    });
    es.addEventListener('dm', () => {
      scheduleDmRefresh(true);
    });
    es.addEventListener('contact', () => {
      scheduleContactsRefresh();
    });
    es.addEventListener('profile', () => {
      scheduleProfileRefresh();
    });
    es.addEventListener('security', async (e) => {
      try {
        const secEv = e && e.data ? JSON.parse(e.data) : null;
        if (secEv && secEv.pendingAdded && state.info && state.info.isLocal) {
          playNotificationSound('approval');
        }
      } catch (_) {}
      try {
        const auth = await fetch('/api/auth/status').then((r) => r.json());
        if (auth.policy) state.policy = auth.policy;
        state.joinPinRequired = Boolean(auth.joinPinRequired);
        syncAuthStorageFlags(auth);
        state.me = auth.me || null;
        state.unlockedVaults = Array.isArray(auth.unlockedVaults) ? auth.unlockedVaults : [];
        if (auth.blocked) {
          showLockScreen('blocked');
        } else if (auth.approvalRequired) {
          showLockScreen('approval');
        } else if (!auth.authorized) {
          showLockScreen('auth');
        } else {
          loadInfo().catch(() => {});
          loadPeers().catch(() => {});
          syncFilePanelVisibility();
          renderFiles();
        }
      } catch (_) {}
    });
  }

  function updateDropzoneDestinationLabel() {
    const isLocal = Boolean(state.info && state.info.isLocal);
    const targetMode = state.uploadTarget || 'auto';

    if (targetMode.startsWith('peer:')) {
      const peerId = targetMode.slice(5);
      const name = getDeviceNameById(peerId);
      const label = name && name !== peerId ? `${peerId} (${name})` : peerId;
      $('dropzoneTitle').textContent = `Send Directly to ${label}`;
      $('dropzoneSub').textContent = `Files will be delivered straight into ${peerId}'s private Inbox (session consent active).`;
      return;
    }

    if (targetMode.startsWith('vault:')) {
      const vaultId = targetMode.slice(6);
      const name = getDeviceNameById(vaultId);
      const label = name && name !== vaultId ? `${vaultId} (${name})` : vaultId;
      $('dropzoneTitle').textContent = `Upload to ${label}'s Shared Vault`;
      $('dropzoneSub').textContent = `Files will be saved into ${vaultId}'s password-unlocked Shared Vault.`;
      return;
    }

    if (targetMode === 'personal' || (targetMode === 'auto' && state.scope === 'personal')) {
      const myId = state.me ? state.me.id : (isLocal ? 'ADMIN' : 'My Device');
      $('dropzoneTitle').textContent = `Upload to 🔒 My Personal Directory (${myId}) — Auto-Sorted`;
      $('dropzoneSub').textContent = 'Files save directly into your private Personal/<Category>/ directory.';
      return;
    }

    if (targetMode === 'my_shared') {
      const myId = state.me ? state.me.id : 'My Device';
      $('dropzoneTitle').textContent = `Upload to My Vault (${myId})`;
      $('dropzoneSub').textContent = 'Files will be auto-sorted into your password-protected shareable vault.';
      return;
    }

    const resolvedSection = targetMode === 'auto'
      ? (state.scope === 'my_shared' ? `My Vault (${state.me ? state.me.id : 'Me'})`
        : state.scope === 'vault' && state.activeVaultId ? `${state.activeVaultId} Vault`
        : isLocal ? 'Shared (Laptop)' : 'Received (Laptop)')
      : (targetMode === 'shared' ? 'Shared (Laptop)' : 'Received (Laptop)');

    if (state.currentDir && state.currentDir !== 'Received' && state.currentDir !== 'Shared' && state.currentDir !== 'Personal' && targetMode === 'auto') {
      $('dropzoneTitle').textContent = `Upload into ${state.currentDir}`;
      $('dropzoneSub').textContent = 'Files will be saved directly inside this folder.';
    } else {
      const hint = isLocal && targetMode === 'auto' && state.scope !== 'vault'
        ? 'Laptop → Shared/<Category> (visible to Mobile)'
        : !isLocal && targetMode === 'auto' && state.scope !== 'my_shared' && state.scope !== 'vault'
          ? 'Mobile → Received/<Category> (saved on Laptop)'
          : `Auto-sorted into ${resolvedSection} by category`;
      $('dropzoneTitle').textContent = `Upload to ${resolvedSection} — Auto-Sorted`;
      $('dropzoneSub').textContent = hint;
    }
  }

  // Files Loading & Rendering (Multi-Scope + Categories + All-Storage + User Inspector)
  async function loadFiles(dir = state.currentDir) {
    state.currentDir = dir;

    if (state.scope === 'all_storage' && !canAccessAllStorage()) {
      syncFilePanelVisibility();
      return;
    }

    const params = new URLSearchParams({
      scope: state.scope || 'received',
      category: state.category,
      dir: dir || '',
    });
    if (state.scope === 'vault' && state.activeVaultId) {
      params.set('vaultId', state.activeVaultId);
    }
    if (state.scope === 'user_files' && state.inspectUserId) {
      params.set('vaultId', state.inspectUserId);
      params.set('sectionFilter', state.inspectSection || 'all');
    }
    if (state.scope === 'all_storage') {
      params.set('ownerFilter', state.allStorageOwnerFilter || 'all');
      params.set('sectionFilter', state.allStorageSectionFilter || 'all');
    }

    let data;
    try {
      data = await apiFetch(`/api/files?${params.toString()}`);
    } catch (err) {
      if (err && err.status === 403 && err.data && err.data.allStorageRequired) {
        state.allStorageGranted = false;
        if (typeof err.data.allStoragePending === 'boolean') {
          state.allStoragePending = err.data.allStoragePending;
        }
        syncFilePanelVisibility();
        return;
      }
      throw err;
    }

    state.items = data.items || [];
    state.categoryCounts = data.categoryCounts || {};
    state.selected.clear();
    updateSelectionBar();
    renderCategoryChips();
    renderBreadcrumbs();
    if (state.scope === 'all_storage') {
      populateAllStorageOwnerFilter();
      updateAllStorageFilterSummary();
    }
    if (state.scope === 'user_files') {
      renderUserFilesInspectorBar();
    }
    syncFilePanelVisibility();
    renderFiles();
    updateDropzoneDestinationLabel();

    const counts = data.counts || {};
    const recCount = counts.received != null ? counts.received : data.receivedCount;
    const shCount = counts.shared != null ? counts.shared : data.sharedCount;
    if (recCount != null) $('receivedCountBadge').textContent = recCount;
    if (shCount != null) $('sharedCountBadge').textContent = shCount;
    if (counts.myReceived != null) $('myReceivedCountBadge').textContent = counts.myReceived;
    if (counts.myShared != null) $('mySharedCountBadge').textContent = counts.myShared;
    if (counts.personal != null) $('personalCountBadge').textContent = counts.personal;
    if (counts.allStorage != null) updateAllStorageBadge(counts.allStorage);

    if (data.totalFiles != null) {
      $('statFiles').textContent = `${data.totalFiles} ${data.totalFiles === 1 ? 'file' : 'files'}`;
    }
    if (data.totalSize != null) {
      $('statSize').textContent = `${formatBytes(data.totalSize)} total`;
    }
  }

  function renderCategoryChips() {
    const totalInSection = Object.values(state.categoryCounts).reduce((a, b) => a + b, 0);
    const labels = {
      all: 'All',
      Images: 'Images',
      Videos: 'Videos',
      Audio: 'Audio',
      Documents: 'Documents',
      Archives: 'Archives',
      Apps: 'Apps / APK',
      Code: 'Code',
      Others: 'Others',
    };
    $('categoryChips').querySelectorAll('.chip').forEach((chip) => {
      const cat = chip.dataset.cat;
      const count = cat === 'all' ? totalInSection : (state.categoryCounts[cat] || 0);
      chip.classList.toggle('active', cat === state.category && !state.currentDir);
      chip.innerHTML = `${escapeHtml(labels[cat] || cat)}<span class="chip-count">${count}</span>`;
    });
  }

  function getScopeRootMeta() {
    const myId = state.me ? state.me.id : '';
    const isAdmin = Boolean((state.info && state.info.isLocal) || myId === 'ADMIN' || (state.me && state.me.role === 'admin'));
    if (state.scope === 'shared') {
      return { label: 'Shared (Laptop)', rootPrefix: 'Shared', stripSegments: 1 };
    }
    if (state.scope === 'personal') {
      if (isAdmin || !myId) {
        return { label: '🔒 Personal (ADMIN)', rootPrefix: 'Personal', stripSegments: 1 };
      }
      return { label: `🔒 Personal (${myId})`, rootPrefix: `Devices/${myId}/Personal`, stripSegments: 3 };
    }
    if (state.scope === 'my_received') {
      return { label: `My Inbox (${myId || 'Me'})`, rootPrefix: `Devices/${myId}/Received`, stripSegments: 3 };
    }
    if (state.scope === 'my_shared') {
      return { label: `My Vault (${myId || 'Me'})`, rootPrefix: `Devices/${myId}/Shared`, stripSegments: 3 };
    }
    if (state.scope === 'vault') {
      const vid = state.activeVaultId || '';
      const vname = getDeviceNameById(vid);
      const label = vname && vname !== vid ? `Vault: ${vid} (${vname})` : `Vault: ${vid}`;
      return { label, rootPrefix: `Devices/${vid}/Shared`, stripSegments: 3 };
    }
    if (state.scope === 'all_storage') {
      return { label: '🗄️ All Storage', rootPrefix: '', stripSegments: 0 };
    }
    if (state.scope === 'user_files') {
      const uid = state.inspectUserId || 'ADMIN';
      const uname = getDeviceNameById(uid);
      const label = uname && uname !== uid ? `👤 ${uid} (${uname})` : `👤 ${uid}`;
      return { label, rootPrefix: uid === 'ADMIN' ? '' : `Devices/${uid}`, stripSegments: 0 };
    }
    return { label: 'Received (Laptop)', rootPrefix: 'Received', stripSegments: 1 };
  }

  function renderBreadcrumbs() {
    const meta = getScopeRootMeta();
    let html = `<button class="crumb ${state.category === 'all' && !state.currentDir ? 'current' : ''}" data-crumb-root="1">${escapeHtml(meta.label)}</button>`;

    if (state.currentDir) {
      const parts = state.currentDir.split('/').filter(Boolean);
      let prefixParts = [];
      let subParts = parts;
      if (parts.length >= 3 && parts[0] === 'Devices' && (parts[2] === 'Received' || parts[2] === 'Shared' || parts[2] === 'Personal')) {
        prefixParts = parts.slice(0, 3);
        subParts = parts.slice(3);
      } else if (parts.length >= 1 && (parts[0] === 'Received' || parts[0] === 'Shared' || parts[0] === 'Personal')) {
        prefixParts = parts.slice(0, 1);
        subParts = parts.slice(1);
      }
      let acc = prefixParts.join('/');
      subParts.forEach((p, idx) => {
        acc = acc ? `${acc}/${p}` : p;
        const isLast = idx === subParts.length - 1;
        html += `<span class="crumb-sep">/</span><button class="crumb ${isLast ? 'current' : ''}" data-dir="${escapeHtml(acc)}">${escapeHtml(p)}</button>`;
      });
    } else if (state.category !== 'all') {
      html += `<span class="crumb-sep">/</span><button class="crumb current" data-cat-crumb="${escapeHtml(state.category)}">${escapeHtml(state.category)}</button>`;
    }

    $('breadcrumbs').innerHTML = html;
    $('breadcrumbs').querySelectorAll('[data-crumb-root]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.category = 'all';
        loadFiles('');
      });
    });
    $('breadcrumbs').querySelectorAll('[data-dir]').forEach((btn) => {
      btn.addEventListener('click', () => loadFiles(btn.dataset.dir));
    });
  }

  function getFilteredItems() {
    const q = state.search.trim().toLowerCase();
    let list = state.items.filter((item) => {
      if (q && !item.name.toLowerCase().includes(q)) return false;
      return true;
    });

    list.sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
      if (state.sort === 'name') return a.name.localeCompare(b.name, undefined, { numeric: true });
      if (state.sort === 'size') return b.size - a.size;
      return b.mtime - a.mtime;
    });
    return list;
  }

  function getCategoryIcon(cat) {
    const icons = {
      folder: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M10 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-8l-2-2z"/></svg>',
      image: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>',
      video: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg>',
      audio: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>',
      document: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>',
      archive: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/><line x1="10" y1="12" x2="14" y2="12"/></svg>',
      app: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="2" width="14" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg>',
      code: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>',
      other: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/></svg>',
    };
    return icons[cat] || icons.other;
  }

  function renderIdRefBadges(item) {
    const showGlobalTags = state.scope === 'all_storage' || state.scope === 'user_files';
    if (item.isDir && !showGlobalTags) return '';

    const badges = [];
    const ref = item.idRef || null;
    const owner = (ref && ref.ownerId) || item.ownerId || '';
    const section = item.section || '';

    if (!item.isDir) {
      let refText = '';
      let refTitle = '';
      let chipClass = 'id-ref-chip';

      if (section === 'Personal' || (ref && ref.toId === 'Personal') || state.scope === 'personal') {
        const pOwner = owner || (ref && ref.fromId) || (state.me ? state.me.id : 'ADMIN');
        refText = `${pOwner} · Personal`;
        refTitle = `Personal file owned by ${pOwner}${ref && ref.fromName ? ` (${ref.fromName})` : ''}`;
        chipClass = 'id-ref-chip personal';
      } else if (ref && ref.fromId && ref.toId) {
        refText = `${ref.fromId} → ${ref.toId}`;
        const fromFull = ref.fromName && ref.fromName !== ref.fromId ? `${ref.fromId} (${ref.fromName})` : ref.fromId;
        const toFull = ref.toName && ref.toName !== ref.toId ? `${ref.toId} (${ref.toName})` : ref.toId;
        refTitle = `From ${fromFull} to ${toFull}`;
        if (ref.toId === 'Shared' || section === 'Shared') chipClass = 'id-ref-chip shared';
      } else if (ref && ref.fromId) {
        const dst = section === 'Shared' ? 'Shared' : (owner || 'ADMIN');
        refText = `${ref.fromId} → ${dst}`;
        refTitle = `Uploaded by ${ref.fromId}`;
        if (dst === 'Shared') chipClass = 'id-ref-chip shared';
      } else if (owner) {
        if (section === 'Shared') {
          refText = `${owner} → Shared`;
          chipClass = 'id-ref-chip shared';
        } else if (section === 'Personal') {
          refText = `${owner} · Personal`;
          chipClass = 'id-ref-chip personal';
        } else {
          refText = `LAN → ${owner}`;
        }
        refTitle = `Owner: ${owner}`;
      } else {
        const myId = state.me ? state.me.id : 'ADMIN';
        if (state.scope === 'shared') {
          refText = 'ADMIN → Shared';
          chipClass = 'id-ref-chip shared';
        } else if (state.scope === 'my_shared') {
          refText = `${myId} → Shared`;
          chipClass = 'id-ref-chip shared';
        } else if (state.scope === 'my_received') {
          refText = `Peer → ${myId}`;
        } else if (state.scope === 'vault' && state.activeVaultId) {
          refText = `${state.activeVaultId} → Shared`;
          chipClass = 'id-ref-chip shared';
        } else {
          refText = 'LAN → ADMIN';
        }
        refTitle = refText;
      }

      if (refText) {
        badges.push(`<span class="${chipClass}" title="${escapeHtml(refTitle)}">${escapeHtml(refText)}</span>`);
      }
    }

    if (showGlobalTags) {
      if (section) {
        const secCls = section === 'Personal' ? 'sec-personal' : (section === 'Shared' ? 'sec-shared' : 'sec-received');
        badges.push(`<span class="section-tag ${secCls}">${escapeHtml(section)}</span>`);
      }
      if (owner) {
        badges.push(`<span class="owner-tag" title="Storage Owner">${escapeHtml(owner)}</span>`);
      }
    }

    if (badges.length === 0) return '';
    return `<div class="file-id-badges">${badges.join('')}</div>`;
  }

  function renderFiles() {
    const container = $('fileContainer');
    const items = getFilteredItems();

    if (state.scope === 'all_storage' && !canAccessAllStorage()) {
      container.innerHTML = '';
      $('emptyState').classList.add('hidden');
      return;
    }

    if (items.length === 0) {
      container.innerHTML = '';
      $('emptyState').classList.remove('hidden');
      return;
    }
    $('emptyState').classList.add('hidden');

    container.innerHTML = items.map((item) => {
      const encodedPath = encodeURIComponent(item.path);
      const isSelected = state.selected.has(item.path);
      const extLabel = item.isDir ? 'FOLDER' : (item.ext ? item.ext.slice(1, 7) : 'FILE');
      const isThumbImage = !item.isDir && item.category === 'image' && item.ext !== '.heic';
      const metaText = item.isDir
        ? `${item.childCount} ${item.childCount === 1 ? 'item' : 'items'} · ${formatTime(item.mtime)}`
        : `${formatBytes(item.size)} · ${formatTime(item.mtime)}`;

      const thumbHtml = isThumbImage
        ? `<img src="/api/files/preview?path=${encodedPath}" loading="lazy" alt="${escapeHtml(item.name)}" />`
        : `<div class="file-icon-big cat-${item.category}">${getCategoryIcon(item.category)}</div>`;

      const checkHtml = state.selectMode
        ? `<div class="select-check" data-action="toggle" data-path="${escapeHtml(item.path)}">${isSelected ? '✓' : ''}</div>`
        : '';

      const downloadUrl = `/api/files/download?path=${encodedPath}`;
      const isOwnDeviceScope = state.scope === 'my_shared' || state.scope === 'my_received' || state.scope === 'personal';
      const canModify = (state.info && state.info.isLocal) || (isOwnDeviceScope && !state.policy.readOnlyLan) || (!state.policy.protectDelete && !state.policy.readOnlyLan);
      const modifyBtns = canModify
        ? `<button class="btn btn-secondary btn-icon-only" data-action="rename" data-path="${escapeHtml(item.path)}" title="Rename">✎</button>
           <button class="btn btn-danger btn-icon-only" data-action="delete" data-path="${escapeHtml(item.path)}" title="Delete">✕</button>`
        : '';
      const folderTag = (!item.isDir && item.folder && state.category === 'all' && !state.currentDir)
        ? `<span class="folder-tag-pill">${escapeHtml(item.folder)}</span>`
        : '';
      const idRefHtml = renderIdRefBadges(item);
      return `
        <article class="file-card ${isSelected ? 'selected' : ''}" data-path="${escapeHtml(item.path)}">
          ${checkHtml}
          <div class="file-thumb" data-action="open" data-path="${escapeHtml(item.path)}">
            ${thumbHtml}
            <span class="file-type-badge">${escapeHtml(extLabel)}</span>
          </div>
          <div class="file-body">
            <div class="file-info-col">
              <div class="file-name" title="${escapeHtml(item.name)}" data-action="open" data-path="${escapeHtml(item.path)}">${escapeHtml(item.name)}</div>
              <div class="file-meta">${folderTag}${escapeHtml(metaText)}</div>
              ${idRefHtml}
            </div>
            <div class="file-actions">
              <a class="btn btn-primary" href="${downloadUrl}" download>${item.isDir ? 'ZIP' : 'Download'}</a>
              ${modifyBtns}
            </div>
          </div>
        </article>
      `;
    }).join('');

    container.querySelectorAll('[data-action]').forEach((el) => {
      el.addEventListener('click', (e) => {
        const action = el.dataset.action;
        const itemPath = el.dataset.path;
        const item = state.items.find((x) => x.path === itemPath);
        if (!item) return;

        if (action === 'toggle') {
          e.stopPropagation();
          toggleSelection(itemPath);
        } else if (action === 'open') {
          if (state.selectMode) {
            toggleSelection(itemPath);
          } else if (item.isDir) {
            loadFiles(item.path);
          } else {
            openPreview(item);
          }
        } else if (action === 'rename') {
          e.stopPropagation();
          promptRename(item);
        } else if (action === 'delete') {
          e.stopPropagation();
          confirmDelete([item.path], item.name);
        }
      });
    });
  }

  function toggleSelection(itemPath) {
    if (state.selected.has(itemPath)) state.selected.delete(itemPath);
    else state.selected.add(itemPath);
    updateSelectionBar();
    renderFiles();
  }

  function updateSelectionBar() {
    const bar = $('selectionBar');
    if (state.selectMode) {
      bar.classList.remove('hidden');
      $('selectionCount').textContent = `${state.selected.size} selected`;
      $('btnDownloadZip').disabled = state.selected.size === 0;
      $('btnDeleteSelected').disabled = state.selected.size === 0;
    } else {
      bar.classList.add('hidden');
    }
  }

  function applyViewMode() {
    const grid = $('fileContainer');
    if (state.viewMode === 'list') {
      grid.classList.add('list-view');
    } else {
      grid.classList.remove('list-view');
    }
  }

  // Preview Lightbox
  async function openPreview(item) {
    const encoded = encodeURIComponent(item.path);
    const previewUrl = `/api/files/preview?path=${encoded}`;
    const downloadUrl = `/api/files/download?path=${encoded}`;

    $('previewTitle').textContent = item.name;
    $('previewMeta').textContent = `${formatBytes(item.size)} · ${item.mime || 'File'}`;
    $('previewDownloadBtn').href = downloadUrl;
    const body = $('previewBody');
    body.innerHTML = '<p class="muted">Loading preview...</p>';
    openModal('previewModal');

    if (item.category === 'image') {
      body.innerHTML = `<img src="${previewUrl}" alt="${escapeHtml(item.name)}" />`;
    } else if (item.category === 'video') {
      body.innerHTML = `<video src="${previewUrl}" controls playsinline autoplay></video>`;
    } else if (item.category === 'audio') {
      body.innerHTML = `<audio src="${previewUrl}" controls autoplay></audio>`;
    } else if (item.ext === '.pdf') {
      body.innerHTML = `<iframe src="${previewUrl}"></iframe>`;
    } else if ((item.category === 'code' || ['.txt', '.md', '.csv', '.log', '.json', '.xml'].includes(item.ext)) && item.size < 2 * 1024 * 1024) {
      try {
        const text = await fetch(previewUrl).then((r) => r.text());
        body.innerHTML = `<pre class="preview-text">${escapeHtml(text)}</pre>`;
      } catch (_) {
        body.innerHTML = `<p class="muted">Could not load text preview.</p>`;
      }
    } else {
      body.innerHTML = `
        <div class="center-text" style="padding: 28px 12px;">
          <div class="file-icon-big cat-${item.category}" style="margin: 0 auto 14px; width: 64px; height: 64px;">
            ${getCategoryIcon(item.category)}
          </div>
          <h3 style="margin: 0 0 6px;">${escapeHtml(item.name)}</h3>
          <p class="muted small-text">${formatBytes(item.size)} — Click Download above to save this file to your device.</p>
        </div>
      `;
    }
  }

  function scheduleFilesRefresh() {
    if (state.refreshTimer) clearTimeout(state.refreshTimer);
    // Defer heavy directory refresh slightly while active uploads are saturating Wi-Fi
    const delay = state.activeWorkers > 0 ? 1200 : 250;
    state.refreshTimer = setTimeout(() => {
      state.refreshTimer = null;
      loadFiles();
      loadInfo().catch(() => {});
    }, delay);
  }

  // Turbo Upload Queue (Parallel Chunked for >=8MB files + Concurrent Multi-File for smaller files)
  const CHUNK_THRESHOLD = 8 * 1024 * 1024; // 8 MB
  const CHUNK_SIZE = 8 * 1024 * 1024;      // 8 MB per parallel chunk

  function resolveEffectiveUploadTarget() {
    const selected = state.uploadTarget || 'auto';
    if (selected !== 'auto') return selected;
    if (state.scope === 'personal') return 'personal';
    if (state.scope === 'my_shared') return 'my_shared';
    if (state.scope === 'vault' && state.activeVaultId) return `vault:${state.activeVaultId}`;
    return 'auto';
  }

  function enqueueFiles(fileItems) {
    if (!fileItems || fileItems.length === 0) return;
    const effectiveTarget = resolveEffectiveUploadTarget();
    const useCurrentDir = Boolean(
      state.currentDir &&
      state.currentDir !== 'Received' &&
      state.currentDir !== 'Shared' &&
      state.currentDir !== 'Personal' &&
      state.scope !== 'all_storage' &&
      state.scope !== 'user_files' &&
      (state.uploadTarget === 'auto' || state.uploadTarget === state.scope || (state.scope === 'vault' && state.uploadTarget === `vault:${state.activeVaultId}`))
    );
    const targetDir = useCurrentDir ? state.currentDir : '';

    for (const entry of fileItems) {
      const file = entry.file || entry;
      const relPath = entry.relPath || file.webkitRelativePath || file.name;
      state.uploads.push({
        id: Math.random().toString(36).slice(2, 9),
        file,
        relPath,
        target: effectiveTarget,
        dir: targetDir,
        loaded: 0,
        total: file.size,
        speed: 0,
        eta: 0,
        startedAt: 0,
        status: 'queued', // queued | uploading | done | error | cancelled
        mode: file.size >= CHUNK_THRESHOLD ? 'turbo' : 'stream',
        xhrs: new Set(),
        uploadId: null,
        cancelled: false,
      });
    }
    renderUploadQueueFull();
    pumpUploadQueue();
  }

  function pumpUploadQueue() {
    const maxStreams = Math.max(1, Math.min(6, state.parallelStreams || 4));
    // If a large Turbo file is already saturating all parallel streams, wait before starting another big file
    const runningTurbo = state.uploads.some((u) => u.status === 'uploading' && u.mode === 'turbo');
    if (runningTurbo) return;

    while (state.activeWorkers < maxStreams) {
      const next = state.uploads.find((u) => u.status === 'queued');
      if (!next) break;
      if (next.mode === 'turbo' && state.activeWorkers > 0) {
        // Wait for current small-file workers to finish so the big file gets full parallel bandwidth
        break;
      }
      startUploadItem(next, maxStreams);
      if (next.mode === 'turbo') break;
    }
  }

  function startUploadItem(item, maxStreams) {
    state.activeWorkers++;
    item.status = 'uploading';
    item.startedAt = Date.now();
    renderUploadQueueFull();

    const promise = item.mode === 'turbo'
      ? uploadFileChunkedTurbo(item, maxStreams)
      : uploadFileDirectStream(item);

    promise
      .then(() => {
        if (!item.cancelled) {
          item.status = 'done';
          item.loaded = item.total;
          const t = item.target || 'auto';
          let destLabel = 'Laptop';
          let destTab = (state.info && state.info.isLocal) ? 'shared' : 'received';
          if (t === 'personal') { destLabel = 'Personal'; destTab = 'personal'; }
          else if (t === 'my_shared') { destLabel = 'My Vault'; destTab = 'my_shared'; }
          else if (t === 'received') { destLabel = 'Received'; destTab = 'received'; }
          else if (t === 'shared') { destLabel = 'Shared'; destTab = 'shared'; }
          else if (t.startsWith('peer:')) {
            const pid = t.slice(5);
            destLabel = `${getDeviceNameById(pid)} (${pid})`;
            destTab = 'home';
          } else if (t.startsWith('vault:')) {
            const vid = t.slice(6);
            destLabel = `${getDeviceNameById(vid)} Vault`;
            destTab = 'vault';
          } else if (state.info && state.info.isLocal) {
            destLabel = 'Shared'; destTab = 'shared';
          } else {
            destLabel = 'Received'; destTab = 'received';
          }
          pushNotification({
            type: 'send_ok',
            title: 'Send Successful',
            body: `${item.file.name} (${formatBytes(item.total)}) → ${destLabel}`,
            targetTab: destTab,
            dedupKey: `tx:${item.id}`,
          });
          scheduleFilesRefresh();
        }
      })
      .catch((err) => {
        if (item.cancelled) {
          item.status = 'cancelled';
        } else {
          item.status = 'error';
          if (err && (err.message === 'PIN required' || err.message === 'Authentication required')) {
            refreshAuthGate().catch(() => showLockScreen('auth'));
          } else {
            toast(`Failed to upload ${item.file.name}`, 'error');
          }
        }
      })
      .finally(() => {
        item.xhrs.clear();
        state.activeWorkers = Math.max(0, state.activeWorkers - 1);
        renderUploadQueueFull();
        pumpUploadQueue();
      });
  }

  function uploadFileDirectStream(item) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      item.xhrs.add(xhr);

      const params = new URLSearchParams({
        target: item.target || 'auto',
        dir: item.dir || '',
        name: item.file.name,
        relpath: item.relPath,
      });
      xhr.open('POST', `/api/upload?${params.toString()}`);
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');

      xhr.upload.onprogress = (e) => {
        if (!e.lengthComputable) return;
        item.loaded = e.loaded;
        item.total = e.total;
        updateItemSpeed(item);
        scheduleProgressPaint();
      };

      xhr.onload = () => {
        item.xhrs.delete(xhr);
        if (xhr.status >= 200 && xhr.status < 300) resolve();
        else if (xhr.status === 401) reject(new Error('PIN required'));
        else reject(new Error(`HTTP ${xhr.status}`));
      };
      xhr.onerror = () => { item.xhrs.delete(xhr); reject(new Error('Network error')); };
      xhr.onabort = () => { item.xhrs.delete(xhr); reject(new Error('Cancelled')); };

      xhr.send(item.file);
    });
  }

  async function uploadFileChunkedTurbo(item, concurrency) {
    const initRes = await apiFetch('/api/upload/init', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target: item.target || 'auto',
        dir: item.dir || '',
        name: item.file.name,
        relpath: item.relPath,
        size: item.file.size,
      }),
    });
    item.uploadId = initRes.uploadId;
    if (item.cancelled) {
      abortChunkedSession(item.uploadId);
      throw new Error('Cancelled');
    }

    const totalSize = item.file.size;
    const chunks = [];
    for (let offset = 0; offset < totalSize; offset += CHUNK_SIZE) {
      const end = Math.min(offset + CHUNK_SIZE, totalSize);
      chunks.push({ offset, end, size: end - offset });
    }

    const chunkProgress = new Map();
    let nextChunkIdx = 0;

    const sendSingleChunk = (chunk) => new Promise((resolve, reject) => {
      if (item.cancelled) return reject(new Error('Cancelled'));
      const xhr = new XMLHttpRequest();
      item.xhrs.add(xhr);

      const url = `/api/upload/chunk?id=${encodeURIComponent(item.uploadId)}&offset=${chunk.offset}`;
      xhr.open('POST', url);
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');

      xhr.upload.onprogress = (e) => {
        if (!e.lengthComputable) return;
        chunkProgress.set(chunk.offset, Math.min(e.loaded, chunk.size));
        let sum = 0;
        for (const v of chunkProgress.values()) sum += v;
        item.loaded = Math.min(sum, totalSize);
        updateItemSpeed(item);
        scheduleProgressPaint();
      };

      xhr.onload = () => {
        item.xhrs.delete(xhr);
        if (xhr.status >= 200 && xhr.status < 300) {
          chunkProgress.set(chunk.offset, chunk.size);
          let sum = 0;
          for (const v of chunkProgress.values()) sum += v;
          item.loaded = Math.min(sum, totalSize);
          updateItemSpeed(item);
          scheduleProgressPaint();
          resolve();
        } else if (xhr.status === 401) {
          reject(new Error('PIN required'));
        } else {
          reject(new Error(`Chunk HTTP ${xhr.status}`));
        }
      };
      xhr.onerror = () => { item.xhrs.delete(xhr); reject(new Error('Network error')); };
      xhr.onabort = () => { item.xhrs.delete(xhr); reject(new Error('Cancelled')); };

      xhr.send(item.file.slice(chunk.offset, chunk.end));
    });

    const worker = async () => {
      while (nextChunkIdx < chunks.length) {
        if (item.cancelled) throw new Error('Cancelled');
        const chunk = chunks[nextChunkIdx++];
        let attempt = 0;
        while (true) {
          try {
            await sendSingleChunk(chunk);
            break;
          } catch (err) {
            if (item.cancelled || err.message === 'PIN required' || ++attempt >= 3) {
              throw err;
            }
            chunkProgress.set(chunk.offset, 0);
            await new Promise((r) => setTimeout(r, 400 * attempt));
          }
        }
      }
    };

    const workerCount = Math.min(concurrency, chunks.length);
    try {
      await Promise.all(Array.from({ length: workerCount }, () => worker()));
      if (item.cancelled) throw new Error('Cancelled');
      await apiFetch('/api/upload/complete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ uploadId: item.uploadId }),
      });
    } catch (err) {
      abortChunkedSession(item.uploadId);
      throw err;
    }
  }

  function abortChunkedSession(uploadId) {
    if (!uploadId) return;
    fetch('/api/upload/abort', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ uploadId }),
    }).catch(() => {});
  }

  function updateItemSpeed(item) {
    const elapsed = Math.max((Date.now() - item.startedAt) / 1000, 0.15);
    item.speed = item.loaded / elapsed;
    item.eta = item.speed > 0 ? Math.max(0, (item.total - item.loaded) / item.speed) : 0;
  }

  function formatUploadMeta(u) {
    const pct = u.total > 0 ? Math.min(100, Math.round((u.loaded / u.total) * 100)) : (u.status === 'done' ? 100 : 0);
    if (u.status === 'uploading') {
      const turboTag = u.mode === 'turbo' ? '⚡ ' : '';
      return `${turboTag}${pct}% · ${formatBytes(u.speed)}/s${formatEta(u.eta) ? ' · ' + formatEta(u.eta) : ''}`;
    }
    if (u.status === 'queued') return `Waiting · ${formatBytes(u.total)}`;
    if (u.status === 'done') return `Done · ${formatBytes(u.total)}`;
    if (u.status === 'cancelled') return 'Cancelled';
    return 'Failed';
  }

  // Lightweight throttled progress update (never rebuilds DOM innerHTML during upload!)
  function scheduleProgressPaint() {
    if (state.progressRafScheduled) return;
    const now = Date.now();
    const wait = Math.max(0, 180 - (now - state.lastProgressPaint));
    state.progressRafScheduled = true;
    setTimeout(() => {
      state.progressRafScheduled = false;
      state.lastProgressPaint = Date.now();
      paintProgressOnly();
    }, wait);
  }

  function paintProgressOnly() {
    let totalSpeed = 0;
    let activeUploading = 0;

    for (const u of state.uploads) {
      if (u.status === 'uploading') {
        activeUploading++;
        totalSpeed += u.speed || 0;
        const pct = u.total > 0 ? Math.min(100, Math.round((u.loaded / u.total) * 100)) : 0;
        const fill = document.getElementById(`qfill-${u.id}`);
        const meta = document.getElementById(`qmeta-${u.id}`);
        if (fill) fill.style.width = `${pct}%`;
        if (meta) meta.textContent = formatUploadMeta(u);
      }
    }

    const badge = $('liveSpeedBadge');
    if (activeUploading > 0 && totalSpeed > 0) {
      badge.textContent = `⚡ ${formatBytes(totalSpeed)}/s`;
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }
  }

  function renderUploadQueueFull() {
    const card = $('uploadQueueCard');
    if (state.uploads.length === 0) {
      card.classList.add('hidden');
      return;
    }
    card.classList.remove('hidden');

    const activeCount = state.uploads.filter((u) => u.status === 'uploading' || u.status === 'queued').length;
    const doneCount = state.uploads.filter((u) => u.status === 'done').length;
    $('queueSummary').textContent = activeCount > 0
      ? `Uploading (${doneCount}/${state.uploads.length} done)`
      : `Transfers complete (${doneCount} uploaded)`;

    $('uploadQueueList').innerHTML = state.uploads.map((u) => {
      const pct = u.total > 0 ? Math.min(100, Math.round((u.loaded / u.total) * 100)) : (u.status === 'done' ? 100 : 0);
      const cancelBtn = (u.status === 'uploading' || u.status === 'queued')
        ? `<button class="btn btn-xs btn-ghost" data-cancel="${u.id}">Cancel</button>`
        : '';

      return `
        <div class="queue-item">
          <div class="queue-item-top">
            <span class="queue-name" title="${escapeHtml(u.relPath)}">${escapeHtml(u.relPath)}</span>
            <div style="display:flex;align-items:center;gap:6px;">
              <span class="queue-meta" id="qmeta-${u.id}">${escapeHtml(formatUploadMeta(u))}</span>
              ${cancelBtn}
            </div>
          </div>
          <div class="progress-track">
            <div class="progress-fill ${u.status}" id="qfill-${u.id}" style="width:${pct}%"></div>
          </div>
        </div>
      `;
    }).join('');

    $('uploadQueueList').querySelectorAll('[data-cancel]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const u = state.uploads.find((x) => x.id === btn.dataset.cancel);
        if (!u) return;
        u.cancelled = true;
        if (u.status === 'uploading') {
          for (const xhr of u.xhrs) {
            try { xhr.abort(); } catch (_) {}
          }
          if (u.uploadId) abortChunkedSession(u.uploadId);
        } else {
          u.status = 'cancelled';
        }
        renderUploadQueueFull();
      });
    });

    paintProgressOnly();
  }

  // Recursive Drag & Drop (supports dropping whole folders from desktop!)
  async function extractDroppedItems(dataTransfer) {
    const items = Array.from(dataTransfer.items || []);
    const collected = [];

    async function readEntry(entry, prefix = '') {
      if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        collected.push({ file, relPath: prefix ? `${prefix}/${file.name}` : file.name });
      } else if (entry.isDirectory) {
        const reader = entry.createReader();
        const dirPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
        const readAll = () => new Promise((resolve, reject) => {
          const all = [];
          function batch() {
            reader.readEntries((entries) => {
              if (!entries.length) resolve(all);
              else {
                all.push(...entries);
                batch();
              }
            }, reject);
          }
          batch();
        });
        const children = await readAll();
        for (const child of children) {
          await readEntry(child, dirPrefix);
        }
      }
    }

    const entries = items
      .map((i) => (typeof i.webkitGetAsEntry === 'function' ? i.webkitGetAsEntry() : null))
      .filter(Boolean);

    if (entries.length > 0) {
      for (const e of entries) await readEntry(e, '');
      return collected;
    }

    return Array.from(dataTransfer.files || []).map((file) => ({ file, relPath: file.name }));
  }

  // File Actions
  async function promptRename(item) {
    const nextName = window.prompt('Enter new name:', item.name);
    if (!nextName || nextName.trim() === item.name) return;
    try {
      await apiFetch('/api/files/rename', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: item.path, newName: nextName.trim() }),
      });
      toast('Renamed successfully', 'success');
      loadFiles();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function confirmDelete(paths, label) {
    const msg = paths.length === 1
      ? `Delete "${label}" permanently?`
      : `Delete ${paths.length} selected items permanently?`;
    if (!window.confirm(msg)) return;
    try {
      await apiFetch('/api/files/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ paths }),
      });
      toast('Deleted', 'success');
      state.selectMode = false;
      loadFiles();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function downloadSelectedZip() {
    const paths = Array.from(state.selected);
    if (paths.length === 0) return;
    toast('Preparing ZIP download...', 'info');
    try {
      const res = await fetch('/api/files/zip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ paths }),
      });
      if (!res.ok) throw new Error('ZIP download failed');
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `LocalDrop-${paths.length}-items.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // Clipboard / Notes
  async function loadNotes() {
    const data = await apiFetch('/api/notes');
    state.notes = data.notes || [];
    const badge = $('notesCountBadge');
    if (state.notes.length > 0) {
      badge.textContent = state.notes.length;
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }
    renderNotes();
  }

  function renderNotes() {
    const list = $('notesList');
    if (state.notes.length === 0) {
      list.innerHTML = '';
      $('notesEmpty').classList.remove('hidden');
      return;
    }
    $('notesEmpty').classList.add('hidden');

    list.innerHTML = state.notes.map((n) => `
      <div class="note-card">
        <p class="note-text">${linkify(n.text)}</p>
        <div class="note-footer">
          <span>${escapeHtml(n.sender)} · ${formatTime(n.createdAt)}</span>
          <div class="note-actions">
            <button class="btn btn-xs btn-secondary" data-copy-note="${n.id}">Copy</button>
            <button class="btn btn-xs btn-danger" data-del-note="${n.id}">Delete</button>
          </div>
        </div>
      </div>
    `).join('');

    list.querySelectorAll('[data-copy-note]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const note = state.notes.find((n) => n.id === btn.dataset.copyNote);
        if (note) copyText(note.text);
      });
    });

    list.querySelectorAll('[data-del-note]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/notes/${encodeURIComponent(btn.dataset.delNote)}`, { method: 'DELETE' });
          loadNotes();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });
  }

  async function sendNote() {
    const input = $('noteInput');
    const text = input.value.trim();
    if (!text) return;
    try {
      await apiFetch('/api/notes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text }),
      });
      input.value = '';
      toast('Text shared to all devices', 'success');
      loadNotes();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // =========================================================
  // All-Storage Filters, Permission Gate & Admin Server Monitor
  // =========================================================

  function populateAllStorageOwnerFilter() {
    const sel = $('allStorageOwnerFilter');
    if (!sel) return;
    const prev = state.allStorageOwnerFilter || 'all';
    const map = new Map();
    map.set('ADMIN', 'ADMIN (Laptop Host)');

    const sources = (state.adminDashboard && Array.isArray(state.adminDashboard.users))
      ? state.adminDashboard.users
      : (state.peers.registered || []);
    for (const u of sources) {
      if (u && u.id && u.id !== 'ADMIN') {
        const label = u.name && u.name !== u.id ? `${u.id} (${u.name})` : u.id;
        map.set(u.id, label);
      }
    }

    let html = '<option value="all">All Users</option>';
    for (const [id, label] of map.entries()) {
      html += `<option value="${escapeHtml(id)}">${escapeHtml(label)}</option>`;
    }
    sel.innerHTML = html;
    state.allStorageOwnerFilter = (prev === 'all' || map.has(prev)) ? prev : 'all';
    sel.value = state.allStorageOwnerFilter;
    $('allStorageSectionFilter').value = state.allStorageSectionFilter || 'all';
  }

  function updateAllStorageFilterSummary() {
    const el = $('allStorageFilterSummary');
    if (!el) return;
    const owner = state.allStorageOwnerFilter === 'all' ? 'All IDs' : state.allStorageOwnerFilter;
    const sec = state.allStorageSectionFilter === 'all' ? 'All Sections' : state.allStorageSectionFilter;
    const count = (state.items || []).length;
    el.textContent = `${count} ${count === 1 ? 'item' : 'items'} · Owner: ${owner} · Section: ${sec}`;
  }

  async function requestAllStoragePermission() {
    const btn = $('btnRequestAllStorage');
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch('/api/storage/request-all', { method: 'POST' });
      if (res.status === 'granted') {
        state.allStorageGranted = true;
        state.allStoragePending = false;
        toast('🗄️ All-Storage access granted!', 'success');
        syncFilePanelVisibility();
        await loadFiles('');
      } else {
        state.allStoragePending = true;
        toast('⏳ Permission request sent to Admin on laptop', 'info');
        syncFilePanelVisibility();
      }
    } catch (err) {
      toast(err.message || 'Failed to request permission', 'error');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function grantAllStoragePermission(deviceId, grant) {
    try {
      await apiFetch('/api/storage/grant-all', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId, grant: Boolean(grant) }),
      });
      toast(
        grant
          ? `✓ Granted All-Storage access to ${deviceId}`
          : `Revoked All-Storage access for ${deviceId}`,
        grant ? 'success' : 'info'
      );
      await loadAdminDashboard();
    } catch (err) {
      toast(err.message || 'Failed to update permission', 'error');
    }
  }

  async function terminateAdminPeerSession(aId, bId) {
    if (!window.confirm(`Terminate active peer session between ${aId} and ${bId}?`)) return;
    try {
      await apiFetch('/api/admin/terminate-peer', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ aId, bId }),
      });
      toast(`Terminated peer session ${aId} ⇄ ${bId}`, 'info');
      await Promise.all([loadAdminDashboard(), loadPeers()]);
    } catch (err) {
      toast(err.message || 'Failed to terminate peer session', 'error');
    }
  }

  function scheduleAdminDashboardRefresh() {
    if (!state.info || !state.info.isLocal) return;
    if (state.adminRefreshTimer) clearTimeout(state.adminRefreshTimer);
    state.adminRefreshTimer = setTimeout(() => {
      state.adminRefreshTimer = null;
      loadAdminDashboard().catch(() => {});
    }, 220);
  }

  async function loadAdminDashboard() {
    if (!state.info || !state.info.isLocal) return;
    const data = await apiFetch('/api/admin/dashboard');
    state.adminDashboard = data;

    const pending = Array.isArray(data.allStoragePending) ? data.allStoragePending : [];
    renderAllStorageAlertBar(pending);

    const badge = $('adminMonitorBadge');
    if (badge) {
      if (pending.length > 0) {
        badge.textContent = String(pending.length);
        badge.classList.remove('hidden');
      } else {
        badge.classList.add('hidden');
      }
    }

    for (const u of (data.users || [])) {
      if (u && u.id && u.name) state.vaultNames[u.id] = u.name;
    }

    if (state.scope === 'all_storage') {
      populateAllStorageOwnerFilter();
    }
    renderAdminMonitor();
    updateNotifBadge();
    if (state.notifOpen) renderNotificationCenter();
  }

  function renderAllStorageAlertBar(pending) {
    const bar = $('allStorageAlertBar');
    if (!bar) return;
    if (!state.info || !state.info.isLocal || !pending || pending.length === 0) {
      bar.classList.add('hidden');
      bar.innerHTML = '';
      return;
    }
    bar.classList.remove('hidden');
    bar.innerHTML = pending.map((req) => {
      const name = req.deviceName || getDeviceNameById(req.deviceId);
      return `
        <div class="all-storage-alert-row">
          <div class="all-storage-alert-text">
            🗄️ <strong>All-Storage Access Request:</strong> Device <code>${escapeHtml(req.deviceId)}</code> (${escapeHtml(name)}${req.ip ? ` · ${escapeHtml(req.ip)}` : ''}) wants to browse full server storage.
          </div>
          <div class="sec-dev-actions">
            <button type="button" class="btn btn-xs btn-primary" data-grant-storage="true" data-device-id="${escapeHtml(req.deviceId)}">✓ Grant Access</button>
            <button type="button" class="btn btn-xs btn-danger" data-grant-storage="false" data-device-id="${escapeHtml(req.deviceId)}">✕ Deny</button>
          </div>
        </div>
      `;
    }).join('');

    bar.querySelectorAll('[data-grant-storage]').forEach((btn) => {
      btn.addEventListener('click', () => {
        grantAllStoragePermission(btn.dataset.deviceId, btn.dataset.grantStorage === 'true');
      });
    });
  }

  function openUserFilesInspector(userId, section = 'all') {
    state.inspectUserId = userId;
    state.inspectSection = section || 'all';
    state.scope = 'user_files';
    state.category = 'all';
    state.currentDir = '';
    state.activeTab = 'admin_monitor';

    document.querySelectorAll('.side-nav-item[data-tab]').forEach((b) => {
      const active = b.dataset.tab === 'admin_monitor';
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', String(active));
    });

    $('tabHome').classList.add('hidden');
    $('tabAdminMonitor').classList.add('hidden');
    $('tabClipboard').classList.add('hidden');
    $('tabMessages').classList.add('hidden');
    $('tabFiles').classList.remove('hidden');
    renderUnlockedVaultsBar();
    renderUserFilesInspectorBar();
    syncFilePanelVisibility();
    loadFiles('');
  }

  function renderUserFilesInspectorBar() {
    const bar = $('userFilesInspectorBar');
    if (!bar) return;
    if (state.scope !== 'user_files' || !state.inspectUserId) {
      bar.classList.add('hidden');
      bar.innerHTML = '';
      return;
    }
    const uid = state.inspectUserId;
    const name = getDeviceNameById(uid);
    const label = name && name !== uid ? `${uid} (${name})` : uid;
    const sections = [
      { key: 'all', label: 'All' },
      { key: 'Shared', label: 'Shared' },
      { key: 'Received', label: 'Received' },
      { key: 'Personal', label: 'Personal' },
    ];

    bar.classList.remove('hidden');
    bar.innerHTML = `
      <div class="inspector-bar-left">
        <button type="button" id="btnBackToMonitor" class="btn btn-xs btn-secondary">← Back to Server Monitor</button>
        <strong>👁️ Inspecting User: <code>${escapeHtml(label)}</code></strong>
      </div>
      <div class="inspector-pills">
        ${sections.map((s) => `
          <button type="button" class="vault-pill ${state.inspectSection === s.key ? 'active' : ''}" data-inspect-sec="${escapeHtml(s.key)}">
            ${escapeHtml(s.label)}
          </button>
        `).join('')}
      </div>
    `;

    const backBtn = bar.querySelector('#btnBackToMonitor');
    if (backBtn) {
      backBtn.addEventListener('click', () => switchMainTab('admin_monitor'));
    }
    bar.querySelectorAll('[data-inspect-sec]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.inspectSection = btn.dataset.inspectSec;
        state.category = 'all';
        state.currentDir = '';
        renderUserFilesInspectorBar();
        loadFiles('');
      });
    });
  }

  function renderAdminMonitor() {
    const d = state.adminDashboard;
    if (!d) return;

    const users = Array.isArray(d.users) ? d.users : [];
    const interactions = d.interactions || {};
    const activeSessions = Array.isArray(interactions.activeSessions) ? interactions.activeSessions : [];
    const pendingReqs = Array.isArray(interactions.pendingRequests) ? interactions.pendingRequests : [];
    const vaultLinks = Array.isArray(interactions.vaultLinks) ? interactions.vaultLinks : [];
    const exchanges = Array.isArray(d.exchanges) ? d.exchanges : [];
    const storagePending = Array.isArray(d.allStoragePending) ? d.allStoragePending : [];
    const storageGranted = Array.isArray(d.allStorageGranted) ? d.allStorageGranted : [];

    // Summary Stats Header
    const onlineCount = users.filter((u) => u.online).length;
    $('adminMonitorStats').innerHTML = `
      <span class="stat-chip">${users.length} registered (${onlineCount} online)</span>
      <span class="stat-chip">${activeSessions.length} active peer ${activeSessions.length === 1 ? 'session' : 'sessions'}</span>
      <span class="stat-chip">${storagePending.length} pending storage ${storagePending.length === 1 ? 'request' : 'requests'}</span>
      <span class="stat-chip">${exchanges.length} logged ${exchanges.length === 1 ? 'exchange' : 'exchanges'}</span>
    `;

    // Section 1: All-Storage Permission Requests & Granted Devices
    const pendingList = $('adminStoragePendingList');
    if (storagePending.length === 0) {
      pendingList.innerHTML = '<div class="muted small-text">No pending All-Storage requests.</div>';
    } else {
      pendingList.innerHTML = storagePending.map((req) => {
        const name = req.deviceName || getDeviceNameById(req.deviceId);
        return `
          <div class="monitor-row highlight-pending">
            <div class="monitor-row-main">
              <div><code>${escapeHtml(req.deviceId)}</code> · <strong>${escapeHtml(name)}</strong></div>
              <div class="muted" style="font-size:0.74rem;">${escapeHtml(req.ip || 'LAN')}${req.requestedAt ? ` · ${formatTime(req.requestedAt)}` : ''}</div>
            </div>
            <div class="monitor-row-actions">
              <button type="button" class="btn btn-xs btn-primary" data-admin-grant="true" data-device-id="${escapeHtml(req.deviceId)}">Grant</button>
              <button type="button" class="btn btn-xs btn-danger" data-admin-grant="false" data-device-id="${escapeHtml(req.deviceId)}">Deny</button>
            </div>
          </div>
        `;
      }).join('');
      pendingList.querySelectorAll('[data-admin-grant]').forEach((btn) => {
        btn.addEventListener('click', () => {
          grantAllStoragePermission(btn.dataset.deviceId, btn.dataset.adminGrant === 'true');
        });
      });
    }

    const grantedList = $('adminStorageGrantedList');
    if (storageGranted.length === 0) {
      grantedList.innerHTML = '<div class="muted small-text">No LAN devices currently have All-Storage access.</div>';
    } else {
      grantedList.innerHTML = storageGranted.map((devId) => {
        const name = getDeviceNameById(devId);
        return `
          <div class="monitor-row">
            <div class="monitor-row-main">
              <div><code>${escapeHtml(devId)}</code>${name && name !== devId ? ` · <strong>${escapeHtml(name)}</strong>` : ''}</div>
              <div class="muted" style="font-size:0.74rem;">Full storage read access granted</div>
            </div>
            <div class="monitor-row-actions">
              <button type="button" class="btn btn-xs btn-danger" data-admin-revoke="${escapeHtml(devId)}">Revoke</button>
            </div>
          </div>
        `;
      }).join('');
      grantedList.querySelectorAll('[data-admin-revoke]').forEach((btn) => {
        btn.addEventListener('click', () => grantAllStoragePermission(btn.dataset.adminRevoke, false));
      });
    }

    // Section 2: Live User-to-User Interactions
    const sessList = $('adminActiveSessionsList');
    if (activeSessions.length === 0) {
      sessList.innerHTML = '<div class="muted small-text">No active peer-to-peer sessions.</div>';
    } else {
      sessList.innerHTML = activeSessions.map((s) => {
        const exCount = s.exchangeCount != null ? s.exchangeCount : 0;
        return `
          <div class="monitor-row">
            <div class="monitor-row-main">
              <div><code>${escapeHtml(s.aId)}</code> ⇄ <code>${escapeHtml(s.bId)}</code></div>
              <div class="muted" style="font-size:0.74rem;">${escapeHtml(s.aName || s.aId)} ⇄ ${escapeHtml(s.bName || s.bId)} · ${exCount} ${exCount === 1 ? 'file' : 'files'} exchanged</div>
            </div>
            <div class="monitor-row-actions">
              <button type="button" class="btn btn-xs btn-danger" data-term-a="${escapeHtml(s.aId)}" data-term-b="${escapeHtml(s.bId)}">Terminate</button>
            </div>
          </div>
        `;
      }).join('');
      sessList.querySelectorAll('[data-term-a]').forEach((btn) => {
        btn.addEventListener('click', () => terminateAdminPeerSession(btn.dataset.termA, btn.dataset.termB));
      });
    }

    const reqList = $('adminPendingPeerReqsList');
    if (pendingReqs.length === 0) {
      reqList.innerHTML = '<div class="muted small-text">No pending peer share requests.</div>';
    } else {
      reqList.innerHTML = pendingReqs.map((r) => `
        <div class="monitor-row">
          <div class="monitor-row-main">
            <div><code>${escapeHtml(r.fromId)}</code> ⏳→ <code>${escapeHtml(r.targetId)}</code></div>
            <div class="muted" style="font-size:0.74rem;">${escapeHtml(r.fromName || r.fromId)} → ${escapeHtml(r.targetName || r.targetId)}${r.requestedAt ? ` · ${formatTime(r.requestedAt)}` : ''}</div>
          </div>
        </div>
      `).join('');
    }

    const vaultList = $('adminVaultLinksList');
    if (vaultLinks.length === 0) {
      vaultList.innerHTML = '<div class="muted small-text">No unlocked cross-device vault links.</div>';
    } else {
      vaultList.innerHTML = vaultLinks.map((v) => `
        <div class="monitor-row">
          <div class="monitor-row-main">
            <div><code>${escapeHtml(v.viewerId)}</code> 🔑→ <code>${escapeHtml(v.vaultId)}</code> Vault</div>
            <div class="muted" style="font-size:0.74rem;">${escapeHtml(v.viewerName || v.viewerId)} viewing ${escapeHtml(v.vaultName || v.vaultId)}</div>
          </div>
        </div>
      `).join('');
    }

    // Section 3: All Registered Users & Per-User Files Inspector
    $('adminUsersCount').textContent = `${users.length} ${users.length === 1 ? 'user' : 'users'}`;
    const usersGrid = $('adminUsersGrid');
    if (users.length === 0) {
      usersGrid.innerHTML = '<div class="muted small-text">No registered users yet.</div>';
    } else {
      usersGrid.innerHTML = users.map((u) => {
        const isAdmin = u.id === 'ADMIN' || u.role === 'admin';
        const permRow = isAdmin
          ? `<div class="admin-user-perm-row"><span class="muted">All-Storage Access</span><span class="peer-status-badge admin">Always Granted</span></div>`
          : `<div class="admin-user-perm-row">
               <span class="muted">All-Storage: <strong>${u.allStorageGranted ? 'Granted' : 'Locked'}</strong></span>
               <div style="display:flex;gap:6px;align-items:center;">
                 <button type="button" class="btn btn-xs ${u.allStorageGranted ? 'btn-danger' : 'btn-primary'}" data-user-grant="${u.allStorageGranted ? 'false' : 'true'}" data-user-id="${escapeHtml(u.id)}">
                   ${u.allStorageGranted ? 'Revoke' : 'Grant'}
                 </button>
                 <button type="button" class="btn btn-xs btn-danger" data-admin-delete-user="${escapeHtml(u.id)}" data-admin-delete-name="${escapeHtml(u.name || u.id)}" title="Delete user and hide everywhere">Delete</button>
               </div>
             </div>`;
        return `
          <div class="admin-user-card ${u.online ? 'is-online' : ''}">
            <div class="admin-user-top">
              <div class="peer-id-wrap">
                <span class="peer-id-code ${isAdmin ? 'admin-code' : ''}">${escapeHtml(u.id)}</span>
                <span class="peer-meta" title="${escapeHtml(u.name || u.id)}">${escapeHtml(u.name || u.id)}</span>
              </div>
              <span class="admin-user-status ${u.online ? 'online' : 'offline'}">${u.online ? 'Online' : 'Offline'}</span>
            </div>
            <div class="peer-ip">${escapeHtml(u.ip || (isAdmin ? 'localhost' : 'LAN'))} · ${escapeHtml(u.role || (isAdmin ? 'admin' : 'device'))}</div>
            <div class="admin-user-stats">
              <div class="admin-stat-box"><span class="admin-stat-num">${u.sharedCount ?? 0}</span><span class="admin-stat-lbl">Shared</span></div>
              <div class="admin-stat-box"><span class="admin-stat-num">${u.receivedCount ?? 0}</span><span class="admin-stat-lbl">Received</span></div>
              <div class="admin-stat-box"><span class="admin-stat-num">${u.personalCount ?? 0}</span><span class="admin-stat-lbl">Personal</span></div>
            </div>
            <div class="admin-user-actions">
              <button type="button" class="btn btn-xs btn-secondary" data-inspect-user="${escapeHtml(u.id)}" data-inspect-section="Shared">View Shared</button>
              <button type="button" class="btn btn-xs btn-secondary" data-inspect-user="${escapeHtml(u.id)}" data-inspect-section="Received">View Received</button>
              <button type="button" class="btn btn-xs btn-secondary" data-inspect-user="${escapeHtml(u.id)}" data-inspect-section="Personal">View Personal</button>
            </div>
            ${permRow}
          </div>
        `;
      }).join('');

      usersGrid.querySelectorAll('[data-inspect-user]').forEach((btn) => {
        btn.addEventListener('click', () => {
          openUserFilesInspector(btn.dataset.inspectUser, btn.dataset.inspectSection);
        });
      });
      usersGrid.querySelectorAll('[data-user-grant]').forEach((btn) => {
        btn.addEventListener('click', () => {
          grantAllStoragePermission(btn.dataset.userId, btn.dataset.userGrant === 'true');
        });
      });
      usersGrid.querySelectorAll('[data-admin-delete-user]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const uid = btn.dataset.adminDeleteUser;
          const uname = btn.dataset.adminDeleteName || uid;
          if (!window.confirm(`Permanently delete user ${uname} (${uid}) and remove their vault, sessions, and logs from Admin view?`)) return;
          try {
            await apiFetch('/api/admin/delete-user', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ deviceId: uid }),
            });
            toast(`Deleted user ${uname} (${uid})`, 'info');
            await Promise.all([loadAdminDashboard(), loadPeers(), loadContacts(), loadMessagesSummary(false)]);
          } catch (err) {
            toast(err.message || 'Failed to delete user', 'error');
          }
        });
      });
    }

    // Section 4: Full File Exchange Logs Filter Dropdown + Render
    const devSel = $('adminExchangeDeviceFilter');
    const prevFilter = state.adminExchangeDeviceFilter || 'all';
    const idMap = new Map();
    idMap.set('ADMIN', 'ADMIN (Laptop Host)');
    for (const u of users) {
      if (u && u.id && u.id !== 'ADMIN') {
        idMap.set(u.id, u.name && u.name !== u.id ? `${u.id} (${u.name})` : u.id);
      }
    }
    let optsHtml = '<option value="all">All Device IDs</option>';
    for (const [id, label] of idMap.entries()) {
      optsHtml += `<option value="${escapeHtml(id)}">${escapeHtml(label)}</option>`;
    }
    devSel.innerHTML = optsHtml;
    state.adminExchangeDeviceFilter = (prevFilter === 'all' || idMap.has(prevFilter)) ? prevFilter : 'all';
    devSel.value = state.adminExchangeDeviceFilter;

    renderAdminExchanges();
  }

  function renderAdminExchanges() {
    const listEl = $('adminExchangesList');
    const countEl = $('adminExchangeCount');
    if (!listEl) return;

    const all = (state.adminDashboard && Array.isArray(state.adminDashboard.exchanges))
      ? state.adminDashboard.exchanges
      : [];
    const devFilter = state.adminExchangeDeviceFilter || 'all';
    const q = (state.adminExchangeSearch || '').trim().toLowerCase();

    const filtered = all.filter((ex) => {
      if (devFilter !== 'all' && ex.fromId !== devFilter && ex.toId !== devFilter) {
        return false;
      }
      if (q) {
        const hay = `${ex.fileName || ''} ${ex.fromId || ''} ${ex.fromName || ''} ${ex.toId || ''} ${ex.toName || ''} ${ex.category || ''} ${ex.direction || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (countEl) countEl.textContent = `${filtered.length} ${filtered.length === 1 ? 'log' : 'logs'}`;

    if (filtered.length === 0) {
      listEl.innerHTML = '<div class="muted small-text">No file exchanges match the current filter.</div>';
      return;
    }

    listEl.innerHTML = filtered.map((ex) => {
      const fromLabel = ex.fromName && ex.fromName !== ex.fromId ? `${ex.fromId} (${ex.fromName})` : (ex.fromId || 'Unknown');
      const toLabel = ex.toName && ex.toName !== ex.toId ? `${ex.toId} (${ex.toName})` : (ex.toId || 'Server');
      const dirLower = String(ex.direction || '').toLowerCase();
      const rowCls = dirLower.includes('personal') ? 'dir-personal' : (dirLower.includes('peer') ? 'dir-peer' : '');
      const dlBtn = ex.path
        ? `<a class="btn btn-xs btn-secondary" href="/api/files/download?path=${encodeURIComponent(ex.path)}" download>Download</a>`
        : '';

      return `
        <div class="exchange-log-row ${rowCls}">
          <div class="exchange-log-left">
            <div class="exchange-log-top">
              <span class="exchange-time">[${escapeHtml(formatLogTimestamp(ex.time))}]</span>
              <span class="exchange-route">${escapeHtml(fromLabel)} → ${escapeHtml(toLabel)}</span>
            </div>
            <div class="exchange-file">
              ${escapeHtml(ex.fileName || 'File')} <span class="muted">(${formatBytes(ex.size || 0)})</span>
            </div>
          </div>
          <div class="exchange-log-right">
            ${ex.category ? `<span class="folder-tag-pill">${escapeHtml(ex.category)}</span>` : ''}
            ${ex.direction ? `<span class="exchange-dir-badge">${escapeHtml(ex.direction)}</span>` : ''}
            ${dlBtn}
          </div>
        </div>
      `;
    }).join('');
  }

  // ================================================================
  // Profile & Settings + Contacts + Private 1-to-1 Chat
  // ================================================================
  function getInitials(name, id) {
    const src = String(name || id || '?').trim();
    const parts = src.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
    return src.slice(0, 2).toUpperCase();
  }

  function renderAvatarHtml(id, name, hasAvatar, sizeClass = 'avatar-sm', elementId = '') {
    const idAttr = elementId ? ` id="${escapeHtml(elementId)}"` : '';
    const initials = escapeHtml(getInitials(name, id));
    if (hasAvatar && id) {
      const url = `/api/profile/${encodeURIComponent(id)}/avatar?v=${state.avatarVersion}`;
      return `<span${idAttr} class="avatar-circle ${escapeHtml(sizeClass)}"><img src="${escapeHtml(url)}" alt="${initials}" data-initials="${initials}" /></span>`;
    }
    return `<span${idAttr} class="avatar-circle ${escapeHtml(sizeClass)}">${initials}</span>`;
  }

  // Delegate image load fallback cleanly without inline onerror (CSP script-src 'self' safe!)
  document.addEventListener('error', (e) => {
    const img = e.target;
    if (img && img.tagName === 'IMG' && img.dataset && img.dataset.initials && img.parentElement && img.parentElement.classList.contains('avatar-circle')) {
      img.parentElement.textContent = img.dataset.initials;
    }
  }, true);

  let sharedAudioCtx = null;
  let lastNotifSoundAt = 0;

  function ensureAudioContext() {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return null;
    if (!sharedAudioCtx || sharedAudioCtx.state === 'closed') {
      sharedAudioCtx = new AudioCtx();
    }
    return sharedAudioCtx;
  }

  function unlockAudioContext() {
    try {
      const ctx = ensureAudioContext();
      if (ctx && ctx.state === 'suspended') {
        ctx.resume().catch(() => {});
      }
    } catch (_) {}
  }

  function scheduleTone(ctx, freq, startOffset, duration, peakGain = 0.06, type = 'sine') {
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    const start = ctx.currentTime + startOffset;
    osc.type = type;
    osc.frequency.setValueAtTime(freq, start);
    gain.gain.setValueAtTime(0.0001, start);
    gain.gain.exponentialRampToValueAtTime(peakGain, start + 0.015);
    gain.gain.exponentialRampToValueAtTime(0.0001, start + duration);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(start);
    osc.stop(start + duration + 0.02);
  }

  function playNotificationSound(kind = 'info', force = false) {
    if (!force && (!state.settings || !state.settings.messageSounds)) return;
    const now = Date.now();
    if (!force && now - lastNotifSoundAt < 250) return;
    lastNotifSoundAt = now;
    try {
      const ctx = ensureAudioContext();
      if (!ctx) return;
      if (ctx.state === 'suspended') {
        ctx.resume().catch(() => {});
      }
      if (kind === 'file_received') {
        // Uplifting 3-note arpeggio: C5 -> E5 -> G5
        scheduleTone(ctx, 523.25, 0.0, 0.22, 0.065, 'sine');
        scheduleTone(ctx, 659.25, 0.075, 0.22, 0.06, 'sine');
        scheduleTone(ctx, 783.99, 0.15, 0.30, 0.055, 'sine');
      } else if (kind === 'send_ok' || kind === 'file_sent') {
        // Crisp gentle confirmation: D5 -> A5
        scheduleTone(ctx, 587.33, 0.0, 0.16, 0.045, 'sine');
        scheduleTone(ctx, 880.0, 0.07, 0.22, 0.04, 'sine');
      } else if (kind === 'approval') {
        // Attentive two-pulse bell chime: F#5 -> B5
        scheduleTone(ctx, 739.99, 0.0, 0.18, 0.06, 'triangle');
        scheduleTone(ctx, 987.77, 0.11, 0.28, 0.055, 'triangle');
      } else {
        // Warm rising chime for private messages / general notices: E5 -> A5
        scheduleTone(ctx, 659.25, 0.0, 0.16, 0.055, 'sine');
        scheduleTone(ctx, 880.0, 0.08, 0.24, 0.05, 'sine');
      }
    } catch (_) {}
  }

  function playMessageChime() {
    playNotificationSound('message');
  }

  function updateSoundToggleUI() {
    const enabled = Boolean(state.settings && state.settings.messageSounds);
    const btn = $('btnNotifSoundToggle');
    if (btn) {
      btn.textContent = enabled ? '🔊 On' : '🔇 Off';
      btn.setAttribute('aria-pressed', String(enabled));
      btn.title = enabled ? 'Notification sounds ON — click to mute' : 'Notification sounds OFF — click to unmute';
    }
    if ($('setMessageSounds')) {
      $('setMessageSounds').checked = enabled;
    }
  }

  function applySettingsToUI(settings) {
    if (!settings) return;
    if (settings.viewMode === 'grid' || settings.viewMode === 'list') {
      state.viewMode = settings.viewMode;
      localStorage.setItem('ld_view', settings.viewMode);
      applyViewMode();
      if ($('setViewMode')) $('setViewMode').value = settings.viewMode;
    }
    if (settings.parallelStreams) {
      const ps = Math.max(1, Math.min(6, Number(settings.parallelStreams) || 4));
      state.parallelStreams = ps;
      localStorage.setItem('ld_streams', String(ps));
      if ($('turboSelect')) $('turboSelect').value = String(ps);
      if ($('setParallelStreams')) $('setParallelStreams').value = String(ps);
    }
    if ($('setAutoAcceptContacts')) $('setAutoAcceptContacts').checked = Boolean(settings.autoAcceptContacts);
    if ($('setMessageSounds')) $('setMessageSounds').checked = Boolean(settings.messageSounds);
    updateSoundToggleUI();
  }

  async function loadProfile() {
    try {
      const p = await apiFetch('/api/profile');
      state.profile = p;
      if (state.me && state.me.id === p.id) {
        state.me.name = p.name;
      }
      if (p.settings) {
        state.settings = Object.assign({}, state.settings, p.settings);
        applySettingsToUI(state.settings);
      }
      renderProfileModalFields();
      updateIdentityUI();
    } catch (_) {}
  }

  function renderProfileModalFields() {
    const p = state.profile;
    if (!p) return;
    const prev = $('profAvatarPreview');
    if (prev) {
      prev.outerHTML = renderAvatarHtml(p.id, p.name, Boolean(p.hasAvatar), 'avatar-lg', 'profAvatarPreview');
    }
    $('profDeviceId').textContent = p.id;
    $('profName').value = p.name || '';
    $('profBio').value = p.bio || '';
    $('profDeviceModel').value = p.deviceModel || '';
    $('btnProfRemoveAvatar').classList.toggle('hidden', !p.hasAvatar);
    const isLocal = Boolean(p.isLocal || (state.info && state.info.isLocal));
    $('profCurrentPwGroup').classList.toggle('hidden', isLocal);
    $('profCurrentPw').required = !isLocal;
  }

  function setProfileTab(tab) {
    state.activeProfileTab = tab;
    const isLocal = Boolean(state.info && state.info.isLocal);
    if (tab === 'security' && !isLocal) tab = 'profile';

    document.querySelectorAll('.profile-tab').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.profileTab === tab);
    });
    $('profPanelProfile').classList.toggle('hidden', tab !== 'profile');
    $('profPanelSettings').classList.toggle('hidden', tab !== 'settings');
    $('profPanelSecurity').classList.toggle('hidden', tab !== 'security');
    $('profPanelContacts').classList.toggle('hidden', tab !== 'contacts');

    if (tab === 'profile' || tab === 'settings') {
      loadProfile();
    } else if (tab === 'security') {
      $('pinConfigInput').value = '';
      refreshSecurityOverviewIfHost();
    } else if (tab === 'contacts') {
      loadContacts();
    }
  }

  async function openProfileModal(tab = 'profile') {
    openModal('profileModal');
    setProfileTab(tab);
  }

  async function saveProfileSettings(patch, showToastMsg = true) {
    try {
      const res = await apiFetch('/api/profile/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      if (res.settings) {
        state.settings = Object.assign({}, state.settings, res.settings);
        applySettingsToUI(state.settings);
      }
      if (showToastMsg) toast('Settings saved to your profile', 'success');
    } catch (err) {
      if (showToastMsg) toast(err.message || 'Could not save settings', 'error');
    }
  }

  async function downscaleAvatarToBlob(file) {
    const imgUrl = URL.createObjectURL(file);
    try {
      const img = await new Promise((resolve, reject) => {
        const el = new Image();
        el.onload = () => resolve(el);
        el.onerror = reject;
        el.src = imgUrl;
      });
      const size = 256;
      const canvas = document.createElement('canvas');
      canvas.width = size;
      canvas.height = size;
      const ctx = canvas.getContext('2d');
      const minSide = Math.min(img.naturalWidth || img.width, img.naturalHeight || img.height);
      const sx = ((img.naturalWidth || img.width) - minSide) / 2;
      const sy = ((img.naturalHeight || img.height) - minSide) / 2;
      ctx.drawImage(img, sx, sy, minSide, minSide, 0, 0, size, size);

      const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/webp', 0.86));
      if (blob && blob.size > 0 && blob.size <= 512 * 1024) return blob;
      return await new Promise((resolve) => canvas.toBlob(resolve, 'image/jpeg', 0.86));
    } finally {
      URL.revokeObjectURL(imgUrl);
    }
  }

  async function uploadAvatarFile(file) {
    if (!file) return;
    if (!file.type || !file.type.startsWith('image/')) {
      toast('Please choose a PNG, JPEG, GIF, or WebP image', 'error');
      return;
    }
    try {
      const blob = await downscaleAvatarToBlob(file);
      if (!blob || blob.size > 512 * 1024) {
        toast('Image is too large (max 512 KB after resize)', 'error');
        return;
      }
      await apiFetch('/api/profile/avatar', {
        method: 'POST',
        headers: { 'Content-Type': blob.type || 'image/webp' },
        body: blob,
      });
      state.avatarVersion = Date.now();
      toast('Profile photo updated', 'success');
      await loadProfile();
      loadPeers().catch(() => {});
    } catch (err) {
      toast(err.message || 'Avatar upload failed', 'error');
    }
  }

  function isContactId(id) {
    return (state.contacts.contacts || []).some((c) => c.id === id);
  }

  async function loadContacts(fromSse = false) {
    try {
      const prevIncoming = (state.contacts && Array.isArray(state.contacts.incoming))
        ? state.contacts.incoming.length
        : 0;
      const data = await apiFetch('/api/contacts');
      state.contacts = {
        contacts: Array.isArray(data.contacts) ? data.contacts : [],
        incoming: Array.isArray(data.incoming) ? data.incoming : [],
        outgoing: Array.isArray(data.outgoing) ? data.outgoing : [],
      };
      const pendBadge = $('contactsPendingBadge');
      const incCount = state.contacts.incoming.length;
      if (fromSse && incCount > prevIncoming) {
        playNotificationSound('approval');
      }
      if (pendBadge) {
        pendBadge.textContent = String(incCount);
        pendBadge.classList.toggle('hidden', incCount === 0);
      }
      renderContactsPanel();
      renderPeerDevicesMesh();
      updateNotifBadge();
      if (state.notifOpen) renderNotificationCenter();
    } catch (_) {}
  }

  function renderContactsPanel() {
    const incomingBox = $('contactsIncomingList');
    const contactsBox = $('contactsList');
    const outgoingBox = $('contactsOutgoingList');
    const addBox = $('contactsAddList');
    if (!incomingBox || !contactsBox || !outgoingBox || !addBox) return;

    const myId = state.profile ? state.profile.id : (state.me ? state.me.id : '');

    // Incoming Requests
    if (state.contacts.incoming.length === 0) {
      incomingBox.innerHTML = '<div class="muted small-text">No pending contact requests.</div>';
    } else {
      incomingBox.innerHTML = state.contacts.incoming.map((r) => `
        <div class="contact-row">
          <div class="contact-row-main">
            ${renderAvatarHtml(r.fromId, r.fromName, Boolean(r.hasAvatar), 'avatar-sm')}
            <div class="contact-row-info">
              <div class="contact-row-name">${escapeHtml(r.fromName || r.fromId)}</div>
              <div class="contact-row-sub"><span class="peer-id-code">${escapeHtml(r.fromId)}</span><span>${formatTime(r.requestedAt)}</span></div>
            </div>
          </div>
          <div class="sec-dev-actions">
            <button type="button" class="btn btn-xs btn-primary" data-contact-respond="accept" data-from-id="${escapeHtml(r.fromId)}">Accept</button>
            <button type="button" class="btn btn-xs btn-danger" data-contact-respond="decline" data-from-id="${escapeHtml(r.fromId)}">Decline</button>
          </div>
        </div>
      `).join('');
    }

    // Current Contacts
    if (state.contacts.contacts.length === 0) {
      contactsBox.innerHTML = '<div class="muted small-text">No contacts yet. Add devices below to start chatting privately.</div>';
    } else {
      contactsBox.innerHTML = state.contacts.contacts.map((c) => {
        const isAdmin = c.id === 'ADMIN';
        return `
          <div class="contact-row">
            <div class="contact-row-main">
              ${renderAvatarHtml(c.id, c.name, Boolean(c.hasAvatar), 'avatar-sm')}
              <div class="contact-row-info">
                <div class="contact-row-name">${escapeHtml(c.name || c.id)} ${isAdmin ? '<span class="peer-status-badge admin">Admin</span>' : ''}</div>
                <div class="contact-row-sub"><span class="peer-id-code">${escapeHtml(c.id)}</span><span>${c.online ? '🟢 Online' : '⚪ Offline'}</span></div>
              </div>
            </div>
            <div class="sec-dev-actions">
              <button type="button" class="btn btn-xs btn-primary" data-contact-chat="${escapeHtml(c.id)}">Message</button>
              <button type="button" class="btn btn-xs btn-secondary" data-contact-profile="${escapeHtml(c.id)}">Profile</button>
              ${!isAdmin ? `<button type="button" class="btn btn-xs btn-danger" data-contact-remove="${escapeHtml(c.id)}">Remove</button>` : ''}
            </div>
          </div>
        `;
      }).join('');
    }

    // Outgoing Requests
    if (state.contacts.outgoing.length === 0) {
      outgoingBox.innerHTML = '<div class="muted small-text">No outgoing requests waiting.</div>';
    } else {
      outgoingBox.innerHTML = state.contacts.outgoing.map((o) => `
        <div class="contact-row">
          <div class="contact-row-main">
            ${renderAvatarHtml(o.targetId, o.targetName || o.targetId, false, 'avatar-sm')}
            <div class="contact-row-info">
              <div class="contact-row-name">${escapeHtml(o.targetName || o.targetId)}</div>
              <div class="contact-row-sub"><span class="peer-id-code">${escapeHtml(o.targetId)}</span><span>⏳ Waiting · ${formatTime(o.requestedAt)}</span></div>
            </div>
          </div>
        </div>
      `).join('');
    }

    // Searchable Add Contact list from registered devices
    const q = state.contactSearch.trim().toLowerCase();
    const existingIds = new Set(state.contacts.contacts.map((c) => c.id));
    const outgoingIds = new Set(state.contacts.outgoing.map((o) => o.targetId));
    const incomingIds = new Set(state.contacts.incoming.map((r) => r.fromId));
    const candidates = (state.peers.registered || []).filter((d) => {
      if (!d.id || d.id === myId || d.id === 'ADMIN') return false;
      if (existingIds.has(d.id) || incomingIds.has(d.id)) return false;
      if (q && !d.id.toLowerCase().includes(q) && !(d.name || '').toLowerCase().includes(q)) return false;
      return true;
    });

    if (candidates.length === 0) {
      addBox.innerHTML = '<div class="muted small-text">No more registered devices to add.</div>';
    } else {
      addBox.innerHTML = candidates.map((d) => {
        const isPending = outgoingIds.has(d.id);
        return `
          <div class="contact-row">
            <div class="contact-row-main">
              ${renderAvatarHtml(d.id, d.name, Boolean(d.hasAvatar), 'avatar-sm')}
              <div class="contact-row-info">
                <div class="contact-row-name">${escapeHtml(d.name || d.id)}</div>
                <div class="contact-row-sub"><span class="peer-id-code">${escapeHtml(d.id)}</span><span>${d.online ? '🟢 Online' : '⚪ Offline'}</span></div>
              </div>
            </div>
            <div class="sec-dev-actions">
              <button type="button" class="btn btn-xs btn-secondary" data-contact-profile="${escapeHtml(d.id)}">Profile</button>
              ${isPending
                ? '<span class="peer-status-badge pending">Pending</span>'
                : `<button type="button" class="btn btn-xs btn-primary" data-contact-add="${escapeHtml(d.id)}">Add</button>`}
            </div>
          </div>
        `;
      }).join('');
    }

    // Bind handlers
    incomingBox.querySelectorAll('[data-contact-respond]').forEach((btn) => {
      btn.addEventListener('click', () => respondContact(btn.dataset.fromId, btn.dataset.contactRespond === 'accept'));
    });
    contactsBox.querySelectorAll('[data-contact-chat]').forEach((btn) => {
      btn.addEventListener('click', () => {
        closeModal('profileModal');
        openChatWith(btn.dataset.contactChat);
      });
    });
    contactsBox.querySelectorAll('[data-contact-profile]').forEach((btn) => {
      btn.addEventListener('click', () => openUserProfile(btn.dataset.contactProfile));
    });
    contactsBox.querySelectorAll('[data-contact-remove]').forEach((btn) => {
      btn.addEventListener('click', () => removeContact(btn.dataset.contactRemove));
    });
    addBox.querySelectorAll('[data-contact-profile]').forEach((btn) => {
      btn.addEventListener('click', () => openUserProfile(btn.dataset.contactProfile));
    });
    addBox.querySelectorAll('[data-contact-add]').forEach((btn) => {
      btn.addEventListener('click', () => requestContact(btn.dataset.contactAdd));
    });
  }

  async function requestContact(targetId) {
    try {
      const res = await apiFetch('/api/contacts/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetId }),
      });
      if (res.status === 'added' || res.status === 'active') {
        toast(`✓ ${targetId} added to your contacts`, 'success');
      } else {
        toast(`Contact request sent to ${targetId}`, 'info');
      }
      await Promise.all([loadContacts(), loadMessagesSummary()]);
      if (state.messages.activePeerId === targetId) {
        loadChatThread(targetId).catch(() => {});
      }
    } catch (err) {
      toast(err.message || 'Could not send contact request', 'error');
    }
  }

  async function respondContact(fromId, accept) {
    try {
      await apiFetch('/api/contacts/respond', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fromId, accept }),
      });
      toast(accept ? `✓ Accepted ${fromId} as a contact` : `Declined request from ${fromId}`, accept ? 'success' : 'info');
      await Promise.all([loadContacts(), loadMessagesSummary()]);
    } catch (err) {
      toast(err.message || 'Could not respond to request', 'error');
    }
  }

  async function removeContact(contactId) {
    if (!window.confirm(`Remove ${contactId} from your contacts? Chat history is kept safely.`)) return;
    try {
      await apiFetch('/api/contacts/remove', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contactId }),
      });
      toast(`Removed ${contactId} from contacts`, 'info');
      await Promise.all([loadContacts(), loadMessagesSummary()]);
      if (state.messages.activePeerId === contactId) {
        loadChatThread(contactId).catch(() => {});
      }
    } catch (err) {
      toast(err.message || 'Could not remove contact', 'error');
    }
  }

  async function loadMessagesSummary(fromSse = false) {
    try {
      const prevUnread = state.messages.totalUnread || 0;
      const data = await apiFetch('/api/messages/summary');
      state.messages.threads = Array.isArray(data.threads) ? data.threads : [];
      state.messages.totalUnread = Number(data.totalUnread || 0);

      const badge = $('messagesUnreadBadge');
      if (badge) {
        badge.textContent = String(state.messages.totalUnread);
        badge.classList.toggle('hidden', state.messages.totalUnread === 0);
      }

      let pushedMsgNotif = false;
      const nextUnreads = {};
      for (const t of state.messages.threads) {
        const prevT = state.prevThreadUnreads[t.id] || 0;
        nextUnreads[t.id] = t.unread || 0;
        if (fromSse && (t.unread || 0) > prevT) {
          pushedMsgNotif = true;
          const fromLabel = t.name && t.name !== t.id ? `${t.name} (${t.id})` : t.id;
          pushNotification({
            type: 'message',
            title: `Message from ${fromLabel}`,
            body: t.lastText || 'New private message',
            targetTab: 'messages',
            peerId: t.id,
            dedupKey: `msg:${t.id}:${t.lastTime}`,
          });
        }
      }
      if (fromSse && !pushedMsgNotif && state.messages.totalUnread > prevUnread) {
        playMessageChime();
      }
      state.prevThreadUnreads = nextUnreads;
      renderChatThreads();
      renderHomeQuickCards();
    } catch (_) {}
  }

  function renderChatThreads() {
    const list = $('chatThreadsList');
    if (!list) return;
    const q = state.chatThreadSearch.trim().toLowerCase();
    const threads = state.messages.threads.filter((t) => {
      if (!q) return true;
      return (t.name || '').toLowerCase().includes(q) || (t.id || '').toLowerCase().includes(q);
    });

    if (threads.length === 0) {
      list.innerHTML = '<div class="muted small-text" style="padding:12px;">No conversations yet. Click "+ Contacts" to add a device.</div>';
      return;
    }

    list.innerHTML = threads.map((t) => {
      const active = t.id === state.messages.activePeerId;
      const preview = t.lastText ? `${t.lastFromMe ? 'You: ' : ''}${t.lastText}` : (t.online ? '🟢 Online — say hi' : 'No messages yet');
      const timeStr = t.lastTime ? formatTime(t.lastTime) : '';
      const unreadHtml = t.unread > 0 ? `<span class="tab-badge danger-badge">${t.unread}</span>` : '';
      return `
        <button type="button" class="chat-thread-item ${active ? 'active' : ''}" data-thread-id="${escapeHtml(t.id)}">
          ${renderAvatarHtml(t.id, t.name, Boolean(t.hasAvatar), 'avatar-sm')}
          <div class="chat-thread-body">
            <div class="chat-thread-top">
              <span class="chat-thread-name">${escapeHtml(t.name || t.id)}</span>
              <span class="chat-thread-time">${escapeHtml(timeStr)}</span>
            </div>
            <div class="chat-thread-preview-row">
              <span class="chat-thread-preview">${escapeHtml(preview)}</span>
              ${unreadHtml}
            </div>
          </div>
        </button>
      `;
    }).join('');

    list.querySelectorAll('[data-thread-id]').forEach((btn) => {
      btn.addEventListener('click', () => loadChatThread(btn.dataset.threadId));
    });
  }

  async function loadChatThread(peerId) {
    if (!peerId) return;
    state.messages.activePeerId = peerId;
    $('chatLayout').classList.add('has-active-thread');
    $('chatEmptyState').classList.add('hidden');
    $('chatActiveBox').classList.remove('hidden');
    renderChatThreads();

    try {
      const data = await apiFetch(`/api/messages?with=${encodeURIComponent(peerId)}`);
      state.messages.activePeer = data.peer || { id: peerId, name: peerId, online: false, hasAvatar: false };
      state.messages.activeMessages = Array.isArray(data.messages) ? data.messages : [];
      state.messages.isContact = data.isContact !== false;
      renderActiveConversation();
      loadMessagesSummary(false).catch(() => {});
    } catch (err) {
      toast(err.message || 'Could not load messages', 'error');
    }
  }

  function renderActiveConversation() {
    const peer = state.messages.activePeer;
    if (!peer) return;
    const prevAv = $('chatPeerAvatar');
    if (prevAv) {
      prevAv.outerHTML = renderAvatarHtml(peer.id, peer.name, Boolean(peer.hasAvatar), 'avatar-sm', 'chatPeerAvatar');
    }
    $('chatPeerName').textContent = peer.name || peer.id;
    $('chatPeerIdBadge').textContent = peer.id;
    $('chatPeerStatus').innerHTML = peer.online
      ? '<span class="status-dot online"></span>Online'
      : '<span class="status-dot offline"></span>Offline';
    const emptyTextEl = $('chatEmptyText');
    if (emptyTextEl) {
      emptyTextEl.textContent = (state.info && state.info.isLocal)
        ? 'Chat privately with any connected or registered device on this network.'
        : 'Chat privately with the Laptop Admin or any accepted contact on this network.';
    }

    const canSend = Boolean(state.messages.isContact);
    $('chatNotContactBar').classList.toggle('hidden', canSend);
    $('chatComposerForm').classList.toggle('hidden', !canSend);

    const box = $('chatMessagesList');
    const myId = state.profile ? state.profile.id : (state.me ? state.me.id : (state.info && state.info.isLocal ? 'ADMIN' : ''));
    if (state.messages.activeMessages.length === 0) {
      box.innerHTML = '<div class="muted small-text" style="margin:auto;text-align:center;">No messages yet. Say hello 👋</div>';
    } else {
      box.innerHTML = state.messages.activeMessages.map((m) => {
        const isMe = m.fromId === myId;
        return `
          <div class="chat-bubble ${isMe ? 'me' : 'them'}">
            <div>${linkify(m.text)}</div>
            <div class="chat-bubble-time">${escapeHtml(formatLogTimestamp(m.time))}</div>
          </div>
        `;
      }).join('');
      box.scrollTop = box.scrollHeight;
    }
  }

  async function sendChatMessage() {
    const peerId = state.messages.activePeerId;
    const input = $('chatMessageInput');
    const text = input.value.trim();
    if (!peerId || !text) return;
    const btn = $('btnChatSend');
    btn.disabled = true;
    try {
      await apiFetch('/api/messages/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ toId: peerId, text }),
      });
      input.value = '';
      input.style.height = '';
      await loadChatThread(peerId);
    } catch (err) {
      toast(err.message || 'Could not send message', 'error');
    } finally {
      btn.disabled = false;
      input.focus();
    }
  }

  function openChatWith(peerId) {
    if (!peerId) return;
    switchMainTab('messages');
    loadChatThread(peerId);
  }

  async function openUserProfile(id) {
    if (!id) return;
    try {
      const p = await apiFetch(`/api/profile/${encodeURIComponent(id)}`);
      state.publicProfileTarget = p;
      const av = $('pubProfAvatar');
      if (av) {
        av.outerHTML = renderAvatarHtml(p.id, p.name, Boolean(p.hasAvatar), 'avatar-lg', 'pubProfAvatar');
      }
      $('pubProfName').textContent = p.name || p.id;
      $('pubProfId').textContent = p.id;
      $('pubProfOnline').innerHTML = p.online
        ? '<span class="status-dot online"></span>Online'
        : '<span class="status-dot offline"></span>Offline';
      $('pubProfOnline').className = `peer-status-badge ${p.online ? 'active' : ''}`;
      $('pubProfModel').textContent = p.deviceModel ? `Device: ${p.deviceModel}` : (p.role === 'admin' ? 'Laptop Host (Admin)' : '');
      $('pubProfBio').textContent = p.bio || 'No bio added yet.';

      const isSelf = Boolean(p.isSelf);
      const isAdminTarget = p.id === 'ADMIN';
      const isContact = isAdminTarget || (state.info && state.info.isLocal) || isContactId(p.id);
      $('btnPubProfMessage').classList.toggle('hidden', isSelf);
      $('btnPubProfContact').classList.toggle('hidden', isSelf || isAdminTarget || isContactId(p.id));
      $('btnPubProfMessage').textContent = isContact ? '💬 Message' : '💬 Open Chat';
      openModal('userProfileModal');
    } catch (err) {
      toast(err.message || 'Could not load user profile', 'error');
    }
  }

  function scheduleDmRefresh(fromSse = false) {
    if (state.dmRefreshTimer) clearTimeout(state.dmRefreshTimer);
    state.dmRefreshTimer = setTimeout(() => {
      state.dmRefreshTimer = null;
      loadMessagesSummary(fromSse);
      if (state.activeTab === 'messages' && state.messages.activePeerId) {
        loadChatThread(state.messages.activePeerId);
      }
    }, 200);
  }

  function scheduleContactsRefresh() {
    if (state.contactRefreshTimer) clearTimeout(state.contactRefreshTimer);
    state.contactRefreshTimer = setTimeout(() => {
      state.contactRefreshTimer = null;
      loadContacts(true);
      loadMessagesSummary(false);
    }, 200);
  }

  function scheduleProfileRefresh() {
    if (state.profileRefreshTimer) clearTimeout(state.profileRefreshTimer);
    state.profileRefreshTimer = setTimeout(() => {
      state.profileRefreshTimer = null;
      state.avatarVersion = Date.now();
      loadProfile();
      loadPeers();
      loadContacts();
      loadMessagesSummary(false);
    }, 250);
  }

  // ================================================================
  // Sidebar Drawer + Home Dashboard + Notification Bell Center
  // ================================================================
  function notifStorageKey() {
    const id = (state.profile && state.profile.id) || (state.me && state.me.id) || ((state.info && state.info.isLocal) ? 'ADMIN' : 'anon');
    return `ld_notifs_${id}`;
  }

  function loadStoredNotifications() {
    try {
      const raw = localStorage.getItem(notifStorageKey());
      const arr = raw ? JSON.parse(raw) : [];
      state.notifications = Array.isArray(arr) ? arr.slice(0, 40) : [];
    } catch (_) {
      state.notifications = [];
    }
    updateNotifBadge();
    renderHomeRecentActivity();
  }

  function saveStoredNotifications() {
    try {
      localStorage.setItem(notifStorageKey(), JSON.stringify(state.notifications.slice(0, 40)));
    } catch (_) {}
  }

  function pushNotification({ type, title, body, targetTab = 'home', peerId = '', dedupKey = '', silent = false }) {
    const now = Date.now();
    if (dedupKey) {
      const prevTs = state.recentNotifKeys.get(dedupKey);
      if (prevTs && now - prevTs < 2500) return;
      state.recentNotifKeys.set(dedupKey, now);
      if (state.recentNotifKeys.size > 100) {
        const cutoff = now - 10000;
        for (const [k, ts] of state.recentNotifKeys.entries()) {
          if (ts < cutoff) state.recentNotifKeys.delete(k);
        }
      }
    }
    state.notifications.unshift({
      id: Math.random().toString(36).slice(2, 10),
      type: type || 'info',
      title: String(title || 'Notification'),
      body: String(body || ''),
      targetTab,
      peerId,
      time: now,
      read: false,
    });
    if (state.notifications.length > 40) state.notifications.length = 40;
    saveStoredNotifications();
    updateNotifBadge();
    renderHomeRecentActivity();
    if (state.notifOpen) renderNotificationCenter();
    if (!silent) {
      playNotificationSound(type || 'info');
    }
  }

  function getLivePendingApprovals() {
    const items = [];
    for (const r of (state.peers.incomingRequests || [])) {
      items.push({
        kind: 'peer',
        key: `peer:${r.fromId}`,
        id: r.fromId,
        title: `Share request from ${r.fromName || r.fromId} (${r.fromId})`,
        body: 'Wants to share files with you in this session',
        time: r.requestedAt || Date.now(),
      });
    }
    for (const c of (state.contacts.incoming || [])) {
      items.push({
        kind: 'contact',
        key: `contact:${c.fromId}`,
        id: c.fromId,
        title: `Contact request from ${c.fromName || c.fromId} (${c.fromId})`,
        body: 'Wants to add you for private chat',
        time: c.requestedAt || Date.now(),
      });
    }
    if (state.info && state.info.isLocal) {
      for (const d of (state.hostPendingDevices || [])) {
        items.push({
          kind: 'device',
          key: `dev:${d.ip}`,
          ip: d.ip,
          title: `Device approval: ${d.name || d.ip}`,
          body: `IP ${d.ip} is waiting for LAN access`,
          time: d.requestedAt || Date.now(),
        });
      }
      const storageReqs = (state.adminDashboard && Array.isArray(state.adminDashboard.allStoragePending))
        ? state.adminDashboard.allStoragePending
        : [];
      for (const s of storageReqs) {
        items.push({
          kind: 'storage',
          key: `storage:${s.deviceId}`,
          id: s.deviceId,
          title: `All-Storage request: ${s.deviceName || s.deviceId} (${s.deviceId})`,
          body: 'Requests permission to browse all server files',
          time: s.requestedAt || Date.now(),
        });
      }
    }
    return items;
  }

  function updateNotifBadge() {
    const badge = $('notifBellBadge');
    if (!badge) return;
    const approvalCount = getLivePendingApprovals().length;
    const unreadCount = state.notifications.filter((n) => !n.read).length;
    const total = approvalCount + unreadCount;
    badge.textContent = total > 99 ? '99+' : String(total);
    badge.classList.toggle('hidden', total === 0);
  }

  function notifIconMeta(type) {
    switch (type) {
      case 'approval': return { cls: 'approval', icon: '⏳' };
      case 'message': return { cls: 'message', icon: '💬' };
      case 'send_ok': return { cls: 'send_ok', icon: '✅' };
      case 'file_received': return { cls: 'file_received', icon: '📥' };
      default: return { cls: 'message', icon: '🔔' };
    }
  }

  function bindNotifApprovalButtons(root) {
    root.querySelectorAll('[data-na-kind]').forEach((btn) => {
      btn.addEventListener('click', async (e) => {
        e.stopPropagation();
        const kind = btn.dataset.naKind;
        const ok = btn.dataset.naOk === 'true';
        if (kind === 'peer') {
          await respondToPeerRequest(btn.dataset.naId, ok);
        } else if (kind === 'contact') {
          await respondContact(btn.dataset.naId, ok);
        } else if (kind === 'storage') {
          await grantAllStoragePermission(btn.dataset.naId, ok);
        } else if (kind === 'device') {
          try {
            await apiFetch('/api/security/device', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ action: ok ? 'approve' : 'block', ip: btn.dataset.naIp }),
            });
            toast(`Device ${btn.dataset.naIp}: ${ok ? 'approved' : 'blocked'}`, ok ? 'success' : 'info');
            await refreshSecurityOverviewIfHost();
          } catch (err) {
            toast(err.message || 'Action failed', 'error');
          }
        }
        renderNotificationCenter();
      });
    });
  }

  function renderNotificationCenter() {
    const appBox = $('notifApprovalsSection');
    const listBox = $('notifList');
    const emptyBox = $('notifEmpty');
    if (!appBox || !listBox || !emptyBox) return;

    const filter = state.notifFilter || 'all';
    const approvals = (filter === 'all' || filter === 'approval') ? getLivePendingApprovals() : [];

    if (approvals.length > 0) {
      appBox.classList.remove('hidden');
      appBox.innerHTML = approvals.map((a) => {
        const btns = a.kind === 'device'
          ? `<button type="button" class="btn btn-xs btn-primary" data-na-kind="device" data-na-ok="true" data-na-ip="${escapeHtml(a.ip)}">Approve</button>
             <button type="button" class="btn btn-xs btn-danger" data-na-kind="device" data-na-ok="false" data-na-ip="${escapeHtml(a.ip)}">Block</button>`
          : a.kind === 'storage'
            ? `<button type="button" class="btn btn-xs btn-primary" data-na-kind="storage" data-na-ok="true" data-na-id="${escapeHtml(a.id)}">Grant Access</button>
               <button type="button" class="btn btn-xs btn-danger" data-na-kind="storage" data-na-ok="false" data-na-id="${escapeHtml(a.id)}">Deny</button>`
            : `<button type="button" class="btn btn-xs btn-primary" data-na-kind="${escapeHtml(a.kind)}" data-na-ok="true" data-na-id="${escapeHtml(a.id)}">Accept</button>
               <button type="button" class="btn btn-xs btn-danger" data-na-kind="${escapeHtml(a.kind)}" data-na-ok="false" data-na-id="${escapeHtml(a.id)}">Decline</button>`;
        return `
          <div class="notif-item approval-card">
            <div class="notif-icon approval">⏳</div>
            <div class="notif-body">
              <div class="notif-title">${escapeHtml(a.title)}</div>
              <div class="notif-text">${escapeHtml(a.body)}</div>
              <div class="notif-actions">${btns}</div>
            </div>
          </div>
        `;
      }).join('');
      bindNotifApprovalButtons(appBox);
    } else {
      appBox.classList.add('hidden');
      appBox.innerHTML = '';
    }

    const filtered = state.notifications.filter((n) => {
      if (filter === 'all') return true;
      if (filter === 'approval') return n.type === 'approval';
      if (filter === 'message') return n.type === 'message';
      if (filter === 'transfer') return n.type === 'send_ok' || n.type === 'file_received';
      return true;
    });

    if (filtered.length > 0) {
      listBox.innerHTML = filtered.map((n) => {
        const meta = notifIconMeta(n.type);
        return `
          <button type="button" class="notif-item ${n.read ? '' : 'unread'}" data-notif-id="${escapeHtml(n.id)}">
            <span class="notif-icon ${meta.cls}">${meta.icon}</span>
            <div class="notif-body">
              <div class="notif-title">${escapeHtml(n.title)}</div>
              ${n.body ? `<div class="notif-text">${escapeHtml(n.body)}</div>` : ''}
              <div class="notif-time">${escapeHtml(formatTime(n.time))}</div>
            </div>
          </button>
        `;
      }).join('');
      listBox.querySelectorAll('[data-notif-id]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const item = state.notifications.find((x) => x.id === btn.dataset.notifId);
          if (!item) return;
          item.read = true;
          saveStoredNotifications();
          updateNotifBadge();
          setNotifDropdownOpen(false);
          if (item.peerId && item.targetTab === 'messages') {
            openChatWith(item.peerId);
          } else if (item.targetTab) {
            switchMainTab(item.targetTab);
          }
        });
      });
    } else {
      listBox.innerHTML = '';
    }

    emptyBox.classList.toggle('hidden', approvals.length > 0 || filtered.length > 0);
  }

  function setNotifDropdownOpen(open) {
    state.notifOpen = Boolean(open);
    const dd = $('notifDropdown');
    if (dd) dd.classList.toggle('hidden', !state.notifOpen);
    if (state.notifOpen) renderNotificationCenter();
  }

  function openSidebar() {
    $('sidePanel').classList.add('open');
    $('sidebarBackdrop').classList.remove('hidden');
  }

  function closeSidebar() {
    $('sidePanel').classList.remove('open');
    $('sidebarBackdrop').classList.add('hidden');
  }

  function renderHomeQuickCards() {
    const grid = $('homeQuickGrid');
    if (!grid) return;
    const recCnt = ($('receivedCountBadge') && $('receivedCountBadge').textContent) || '0';
    const shrCnt = ($('sharedCountBadge') && $('sharedCountBadge').textContent) || '0';
    const perCnt = ($('personalCountBadge') && $('personalCountBadge').textContent) || '0';
    const libCnt = ($('allStorageCountBadge') && $('allStorageCountBadge').textContent) || '0';
    const vaultCnt = String((state.unlockedVaults || []).length);
    const msgCnt = state.messages.totalUnread || 0;
    const isAdmin = Boolean(state.info && state.info.isLocal);
    const notesCnt = state.notes.length || 0;

    const cards = [
      { tab: 'received', icon: '📥', title: 'Received', sub: 'Incoming files', count: recCnt },
      { tab: 'shared', icon: '📤', title: 'Shared', sub: 'Shared on LAN', count: shrCnt },
      { tab: 'vault', icon: '🔓', title: 'Vaults', sub: 'Unlocked IDs', count: vaultCnt },
      { tab: 'personal', icon: '🔒', title: 'Personal', sub: 'Private folder', count: perCnt },
      { tab: 'all_storage', icon: '📚', title: 'Library', sub: canAccessAllStorage() ? 'All server files' : 'Needs Admin approval', count: canAccessAllStorage() ? libCnt : '🔒' },
      { tab: 'messages', icon: '💬', title: 'Messages', sub: 'Private 1-to-1 chat', count: msgCnt > 0 ? String(msgCnt) : '' },
      isAdmin
        ? { tab: 'admin_monitor', icon: '📡', title: 'Monitor', sub: 'Users & live logs', count: '' }
        : { tab: 'clipboard', icon: '📋', title: 'Quick Text', sub: 'Shared links & notes', count: notesCnt > 0 ? String(notesCnt) : '' },
      { settings: true, icon: '⚙️', title: 'Settings', sub: 'Profile, PIN & prefs', count: '' },
    ];

    grid.innerHTML = cards.map((c) => `
      <button type="button" class="home-quick-card" ${c.settings ? 'data-hq-settings="1"' : `data-hq-tab="${escapeHtml(c.tab)}"`}>
        <div class="home-quick-top">
          <span class="home-quick-icon">${c.icon}</span>
          ${c.count !== '' ? `<span class="home-quick-count">${escapeHtml(String(c.count))}</span>` : ''}
        </div>
        <div class="home-quick-title">${escapeHtml(c.title)}</div>
        <div class="home-quick-sub">${escapeHtml(c.sub)}</div>
      </button>
    `).join('');

    grid.querySelectorAll('[data-hq-tab]').forEach((btn) => {
      btn.addEventListener('click', () => switchMainTab(btn.dataset.hqTab));
    });
    grid.querySelectorAll('[data-hq-settings]').forEach((btn) => {
      btn.addEventListener('click', () => openProfileModal('settings'));
    });
  }

  function renderHomeRecentActivity() {
    const box = $('homeRecentList');
    if (!box) return;
    const recent = state.notifications.slice(0, 5);
    if (recent.length === 0) {
      box.innerHTML = '<div class="muted small-text">No recent activity yet. Uploads, downloads, messages &amp; approvals will appear here.</div>';
      return;
    }
    box.innerHTML = recent.map((n) => {
      const meta = notifIconMeta(n.type);
      return `
        <button type="button" class="notif-item ${n.read ? '' : 'unread'}" data-hr-id="${escapeHtml(n.id)}">
          <span class="notif-icon ${meta.cls}">${meta.icon}</span>
          <div class="notif-body">
            <div class="notif-title">${escapeHtml(n.title)}</div>
            ${n.body ? `<div class="notif-text">${escapeHtml(n.body)}</div>` : ''}
            <div class="notif-time">${escapeHtml(formatTime(n.time))}</div>
          </div>
        </button>
      `;
    }).join('');
    box.querySelectorAll('[data-hr-id]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const item = state.notifications.find((x) => x.id === btn.dataset.hrId);
        if (!item) return;
        item.read = true;
        saveStoredNotifications();
        updateNotifBadge();
        if (item.peerId && item.targetTab === 'messages') openChatWith(item.peerId);
        else if (item.targetTab) switchMainTab(item.targetTab);
      });
    });
  }

  // Modals
  function openModal(id) {
    $(id).classList.remove('hidden');
  }
  function closeModal(id) {
    const modal = $(id);
    if (!modal) return;
    modal.classList.add('hidden');
    if (id === 'previewModal') {
      $('previewBody').innerHTML = ''; // stop playing video/audio
    }
  }

  function switchMainTab(tab) {
    state.activeTab = tab;
    closeSidebar();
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
      renderUnlockedVaultsBar();
      renderHomeQuickCards();
      renderHomeRecentActivity();
      return;
    }

    if (isMonitor) {
      renderUnlockedVaultsBar();
      loadAdminDashboard().catch(() => {});
      return;
    }

    if (isMessages) {
      const emptyTextEl = $('chatEmptyText');
      if (emptyTextEl) {
        emptyTextEl.textContent = (state.info && state.info.isLocal)
          ? 'Chat privately with any connected or registered device on this network.'
          : 'Chat privately with the Laptop Admin or any accepted contact on this network.';
      }
      renderUnlockedVaultsBar();
      loadMessagesSummary(false).catch(() => {});
      if (state.messages.activePeerId) {
        loadChatThread(state.messages.activePeerId).catch(() => {});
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
      renderUnlockedVaultsBar();
      syncFilePanelVisibility();
      loadFiles('');
    } else {
      renderUnlockedVaultsBar();
    }
  }

  // Event Binding
  function bindEvents() {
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
      el.addEventListener('click', () => closeModal(el.dataset.close));
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        setNotifDropdownOpen(false);
        closeSidebar();
        ['qrModal', 'profileModal', 'userProfileModal', 'previewModal', 'unlockVaultModal'].forEach(closeModal);
      }
    });

    // Side Panel Drawer Controls
    $('btnSidebarToggle').addEventListener('click', openSidebar);
    $('btnSidebarClose').addEventListener('click', closeSidebar);
    $('sidebarBackdrop').addEventListener('click', closeSidebar);
    $('navBtnProfile').addEventListener('click', () => { closeSidebar(); openProfileModal('profile'); });
    $('navBtnSettings').addEventListener('click', () => { closeSidebar(); openProfileModal('settings'); });
    $('btnHomeOpenNotifs').addEventListener('click', (e) => {
      e.stopPropagation();
      setNotifDropdownOpen(true);
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    // Notification Bell Center Controls
    $('notifBellBtn').addEventListener('click', (e) => {
      e.stopPropagation();
      setNotifDropdownOpen(!state.notifOpen);
    });
    $('notifDropdown').addEventListener('click', (e) => e.stopPropagation());
    document.addEventListener('click', () => {
      if (state.notifOpen) setNotifDropdownOpen(false);
    });
    // Unlock Web Audio API on first user interaction so SSE chimes play reliably
    ['pointerdown', 'keydown', 'touchstart'].forEach((evt) => {
      document.addEventListener(evt, unlockAudioContext, { passive: true });
    });
    updateSoundToggleUI();
    if ($('btnNotifSoundToggle')) {
      $('btnNotifSoundToggle').addEventListener('click', async (e) => {
        e.stopPropagation();
        const nextVal = !(state.settings && state.settings.messageSounds);
        state.settings.messageSounds = nextVal;
        updateSoundToggleUI();
        if (nextVal) {
          unlockAudioContext();
          playNotificationSound('send_ok', true);
          toast('Notification sounds enabled', 'info');
        } else {
          toast('Notification sounds muted', 'info');
        }
        await saveProfileSettings({ messageSounds: nextVal }, false);
      });
    }
    if ($('btnTestSound')) {
      $('btnTestSound').addEventListener('click', () => {
        unlockAudioContext();
        playNotificationSound('file_received', true);
        toast('Notification sound preview', 'info');
      });
    }
    $('btnNotifMarkRead').addEventListener('click', () => {
      state.notifications.forEach((n) => { n.read = true; });
      saveStoredNotifications();
      updateNotifBadge();
      renderNotificationCenter();
      renderHomeRecentActivity();
    });
    $('btnNotifClear').addEventListener('click', () => {
      state.notifications = [];
      saveStoredNotifications();
      updateNotifBadge();
      renderNotificationCenter();
      renderHomeRecentActivity();
    });
    $('notifFilterBar').querySelectorAll('[data-notif-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.notifFilter = btn.dataset.notifFilter;
        $('notifFilterBar').querySelectorAll('[data-notif-filter]').forEach((b) => {
          b.classList.toggle('active', b === btn);
        });
        renderNotificationCenter();
      });
    });

    // Topbar Identity Badge -> Profile & Settings Modal
    $('myIdentityBadge').addEventListener('click', () => openProfileModal('profile'));

    // Profile & Settings inner tab switcher
    document.querySelectorAll('.profile-tab').forEach((btn) => {
      btn.addEventListener('click', () => setProfileTab(btn.dataset.profileTab));
    });
    $('btnProfCopyId').addEventListener('click', () => {
      const id = (state.profile && state.profile.id) || (state.me && state.me.id) || '';
      if (id) copyText(id);
    });
    $('btnProfUploadAvatar').addEventListener('click', () => $('profAvatarInput').click());
    $('profAvatarInput').addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) uploadAvatarFile(file);
      e.target.value = '';
    });
    $('btnProfRemoveAvatar').addEventListener('click', async () => {
      try {
        await apiFetch('/api/profile/avatar', { method: 'DELETE' });
        state.avatarVersion = Date.now();
        toast('Profile photo removed', 'info');
        await loadProfile();
        loadPeers().catch(() => {});
      } catch (err) {
        toast(err.message || 'Could not remove photo', 'error');
      }
    });
    $('profileEditForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = $('btnProfSave');
      btn.disabled = true;
      try {
        await apiFetch('/api/profile', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: $('profName').value.trim(),
            bio: $('profBio').value.trim(),
            deviceModel: $('profDeviceModel').value.trim(),
          }),
        });
        toast('Profile saved', 'success');
        await loadProfile();
        loadPeers().catch(() => {});
      } catch (err) {
        toast(err.message || 'Could not save profile', 'error');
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
      if (newPassword.length < 4) {
        errEl.textContent = 'New password must be at least 4 characters.';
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
        toast(`Password updated${data.revokedSessions ? ` (${data.revokedSessions} other session(s) signed out)` : ''}`, 'success');
      } catch (_) {
        errEl.textContent = 'Connection error';
        errEl.classList.remove('hidden');
      } finally {
        btn.disabled = false;
      }
    });
    $('settingsForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      await saveProfileSettings({
        viewMode: $('setViewMode').value,
        parallelStreams: parseInt($('setParallelStreams').value, 10) || 4,
        autoAcceptContacts: $('setAutoAcceptContacts').checked,
        messageSounds: $('setMessageSounds').checked,
      }, true);
      updateSoundToggleUI();
    });
    $('contactSearchInput').addEventListener('input', (e) => {
      state.contactSearch = e.target.value;
      renderContactsPanel();
    });

    // Public User Profile Modal actions
    $('btnPubProfCopyId').addEventListener('click', () => {
      if (state.publicProfileTarget && state.publicProfileTarget.id) {
        copyText(state.publicProfileTarget.id);
      }
    });
    $('btnPubProfMessage').addEventListener('click', () => {
      if (state.publicProfileTarget && state.publicProfileTarget.id) {
        closeModal('userProfileModal');
        openChatWith(state.publicProfileTarget.id);
      }
    });
    $('btnPubProfContact').addEventListener('click', async () => {
      if (state.publicProfileTarget && state.publicProfileTarget.id) {
        await requestContact(state.publicProfileTarget.id);
        closeModal('userProfileModal');
      }
    });

    // Private Messages Chat controls
    $('btnChatOpenContacts').addEventListener('click', () => openProfileModal('contacts'));
    $('btnChatStartFromEmpty').addEventListener('click', () => openProfileModal('contacts'));
    $('chatThreadSearch').addEventListener('input', (e) => {
      state.chatThreadSearch = e.target.value;
      renderChatThreads();
    });
    $('btnChatBack').addEventListener('click', () => {
      $('chatLayout').classList.remove('has-active-thread');
    });
    $('chatPeerHeader').addEventListener('click', () => {
      if (state.messages.activePeerId) openUserProfile(state.messages.activePeerId);
    });
    $('btnChatRequestContact').addEventListener('click', () => {
      if (state.messages.activePeerId) requestContact(state.messages.activePeerId);
    });
    $('chatComposerForm').addEventListener('submit', (e) => {
      e.preventDefault();
      sendChatMessage();
    });
    $('chatMessageInput').addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendChatMessage();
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
    $('btnOpenUnlockVault').addEventListener('click', () => openUnlockVaultModal(''));
    $('btnMeshUnlockVault').addEventListener('click', () => openUnlockVaultModal(''));

    $('btnLogout').addEventListener('click', async () => {
      if (!window.confirm('Log out of this Device ID and end active peer sessions?')) return;
      try {
        await fetch('/api/auth/logout', { method: 'POST' });
      } catch (_) {}
      if (state.eventSource) {
        try { state.eventSource.close(); } catch (_) {}
        state.eventSource = null;
      }
      try { localStorage.removeItem(notifStorageKey()); } catch (_) {}
      state.notifications = [];
      state.me = null;
      state.unlockedVaults = [];
      state.activeVaultId = '';
      state.uploadTarget = 'auto';
      state.allStorageGranted = false;
      state.allStoragePending = false;
      state.inspectUserId = '';
      state.adminDashboard = null;
      toast('Logged out cleanly', 'info');
      refreshAuthGate().catch(() => showLockScreen('auth'));
    });

    // Unlock Another Device Vault by Password Form
    $('unlockVaultForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = $('vaultUnlockError');
      errEl.classList.add('hidden');
      const deviceId = $('vaultUnlockId').value.trim().toUpperCase();
      const password = $('vaultUnlockPassword').value;
      if (!password) return;
      const btn = $('btnUnlockVaultSubmit');
      btn.disabled = true;
      try {
        const res = await fetch('/api/auth/unlock-vault', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId, password }),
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
        closeModal('unlockVaultModal');
        $('vaultUnlockId').value = '';
        $('vaultUnlockPassword').value = '';
        const label = data.unlockedName ? `${data.unlockedId} (${data.unlockedName})` : data.unlockedId;
        toast(`🔓 Unlocked ${label} Vault!`, 'success');
        await loadPeers();
        if (data.unlockedId) {
          openVaultTab(data.unlockedId);
        }
      } catch (_) {
        errEl.textContent = 'Connection error';
        errEl.classList.remove('hidden');
      } finally {
        btn.disabled = false;
      }
    });

    // Auth Gate 2-Tab Switcher
    $('authGateTabs').querySelectorAll('.auth-tab').forEach((btn) => {
      btn.addEventListener('click', () => setAuthTab(btn.dataset.authTab));
    });

    // Auth Gate Tab 1: New Device Registration
    $('registerForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = $('pinVerifyError');
      errEl.classList.add('hidden');
      const name = $('regDeviceName').value.trim() || guessDefaultDeviceName();
      const password = $('regPassword').value;
      const joinPin = $('regJoinPin').value.trim();
      if (password.length < 4) {
        errEl.textContent = 'Password must be at least 4 characters.';
        errEl.classList.remove('hidden');
        return;
      }
      const btn = $('btnRegisterSubmit');
      btn.disabled = true;
      try {
        const res = await fetch('/api/auth/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name, password, joinPin }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          errEl.textContent = data.error || 'Registration failed';
          errEl.classList.remove('hidden');
          return;
        }
        $('regPassword').value = '';
        $('regJoinPin').value = '';
        if (data.device) {
          state.me = data.device;
          toast(`🎉 Your Unique ID: ${data.device.id}`, 'success');
        }
        if (data.approvalRequired) {
          showLockScreen('approval');
          return;
        }
        showAppShell();
        updateIdentityUI();
        await loadAll();
        connectSSE();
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
      const deviceId = $('loginDeviceId').value.trim().toUpperCase();
      const password = $('loginPassword').value;
      if (!password) return;
      const btn = $('btnLoginSubmit');
      btn.disabled = true;
      try {
        const res = await fetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId, password }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          errEl.textContent = data.error || 'Invalid Device ID or password';
          errEl.classList.remove('hidden');
          return;
        }
        $('loginPassword').value = '';
        if (data.device) {
          state.me = data.device;
          toast(`🔓 Unlocked ${data.device.id} (${data.device.name})`, 'success');
        }
        if (data.approvalRequired) {
          showLockScreen('approval');
          return;
        }
        showAppShell();
        updateIdentityUI();
        await loadAll();
        connectSSE();
      } catch (_) {
        errEl.textContent = 'Connection error';
        errEl.classList.remove('hidden');
      } finally {
        btn.disabled = false;
      }
    });

    // QR & URL
    $('btnQrModal').addEventListener('click', () => openModal('qrModal'));
    $('qrPreviewBtn').addEventListener('click', () => openModal('qrModal'));
    $('btnCopyUrl').addEventListener('click', () => copyText(state.activeUrl));
    $('btnCopyModalUrl').addEventListener('click', () => copyText(state.activeUrl));
    $('ifaceSelect').addEventListener('change', (e) => updateActiveUrlUI(e.target.value));

    // Host actions
    $('btnOpenFolder').addEventListener('click', async () => {
      try {
        const meta = getScopeRootMeta();
        const openTarget = state.currentDir
          ? state.currentDir
          : (state.category !== 'all' && meta.rootPrefix ? `${meta.rootPrefix}/${state.category}` : meta.rootPrefix);
        await apiFetch('/api/open-folder', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ path: openTarget }),
        });
        toast(`Opened ${openTarget || 'LocalDrop root'} on laptop`, 'success');
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('btnPinSettings').addEventListener('click', () => openProfileModal('security'));

    $('pinConfigForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const pin = $('pinConfigInput').value.trim();
      if (!pin) return;
      await updateSecurityPolicy({ pin });
      $('pinConfigInput').value = '';
    });

    $('btnRegenPin').addEventListener('click', () => updateSecurityPolicy({ regeneratePin: true }));
    $('btnRotateQr').addEventListener('click', () => updateSecurityPolicy({ rotatePair: true }));
    $('btnRevokeAll').addEventListener('click', () => {
      if (window.confirm('Kick all connected mobile devices? They will need to scan QR or unlock again.')) {
        updateSecurityPolicy({ revokeAllSessions: true });
      }
    });

    $('chkPinEnabled').addEventListener('change', (e) => updateSecurityPolicy({ pinEnabled: e.target.checked }));
    $('chkRequireApproval').addEventListener('change', (e) => updateSecurityPolicy({ requireApproval: e.target.checked }));
    $('chkProtectDelete').addEventListener('change', (e) => updateSecurityPolicy({ protectDelete: e.target.checked }));
    $('chkReadOnlyLan').addEventListener('change', (e) => updateSecurityPolicy({ readOnlyLan: e.target.checked }));

    // Sidebar Navigation Items
    document.querySelectorAll('.side-nav-item[data-tab]').forEach((btn) => {
      btn.addEventListener('click', () => switchMainTab(btn.dataset.tab));
    });

    // All-Storage Permission Gate & Filters
    $('btnRequestAllStorage').addEventListener('click', requestAllStoragePermission);
    $('btnCheckAllStorageStatus').addEventListener('click', async () => {
      try {
        const st = await fetch('/api/auth/status').then((r) => r.json());
        syncAuthStorageFlags(st);
        syncFilePanelVisibility();
        if (canAccessAllStorage()) {
          toast('🗄️ All-Storage access is granted!', 'success');
          loadFiles('');
        } else {
          toast('Still waiting for Admin approval on laptop...', 'info');
        }
      } catch (_) {
        toast('Could not check status', 'error');
      }
    });
    $('allStorageOwnerFilter').addEventListener('change', (e) => {
      state.allStorageOwnerFilter = e.target.value;
      state.currentDir = '';
      loadFiles('');
    });
    $('allStorageSectionFilter').addEventListener('change', (e) => {
      state.allStorageSectionFilter = e.target.value;
      state.currentDir = '';
      loadFiles('');
    });

    // Admin Server Monitor Controls
    $('btnRefreshAdminMonitor').addEventListener('click', async () => {
      try {
        await loadAdminDashboard();
        toast('Server Monitor refreshed', 'success');
      } catch (err) {
        toast(err.message || 'Refresh failed', 'error');
      }
    });
    $('adminExchangeDeviceFilter').addEventListener('change', (e) => {
      state.adminExchangeDeviceFilter = e.target.value;
      renderAdminExchanges();
    });
    $('adminExchangeSearch').addEventListener('input', (e) => {
      state.adminExchangeSearch = e.target.value;
      renderAdminExchanges();
    });

    $('uploadTargetSelect').addEventListener('change', (e) => {
      state.uploadTarget = e.target.value;
      updateDropzoneDestinationLabel();
    });

    // File pickers & new folder
    $('btnPickFiles').addEventListener('click', () => $('fileInput').click());
    $('btnPickFolder').addEventListener('click', () => $('folderInput').click());
    $('fileInput').addEventListener('change', (e) => {
      enqueueFiles(Array.from(e.target.files || []));
      e.target.value = '';
    });
    $('folderInput').addEventListener('change', (e) => {
      enqueueFiles(Array.from(e.target.files || []));
      e.target.value = '';
    });
    $('btnNewFolder').addEventListener('click', async () => {
      const name = window.prompt('New folder name:');
      if (!name || !name.trim()) return;
      const meta = getScopeRootMeta();
      const parentDir = state.currentDir
        ? state.currentDir
        : (state.category !== 'all' ? `${meta.rootPrefix}/${state.category}` : meta.rootPrefix);
      try {
        await apiFetch('/api/folders', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ dir: parentDir, name: name.trim() }),
        });
        toast(`Folder "${name.trim()}" created in ${parentDir}`, 'success');
        loadFiles();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('btnClearFinished').addEventListener('click', () => {
      state.uploads = state.uploads.filter((u) => u.status === 'uploading' || u.status === 'queued');
      renderUploadQueueFull();
    });

    const turboSel = $('turboSelect');
    if (turboSel) {
      turboSel.value = String(state.parallelStreams || 4);
      turboSel.addEventListener('change', (e) => {
        state.parallelStreams = parseInt(e.target.value, 10) || 4;
        localStorage.setItem('ld_streams', String(state.parallelStreams));
        saveProfileSettings({ parallelStreams: state.parallelStreams }, false);
        toast(`Upload speed mode: ${state.parallelStreams}x parallel streams`, 'info');
      });
    }

    // Search, Sort, Filters, View Mode, Multi-select
    $('searchInput').addEventListener('input', (e) => {
      state.search = e.target.value;
      renderFiles();
    });
    $('sortSelect').addEventListener('change', (e) => {
      state.sort = e.target.value;
      renderFiles();
    });
    $('categoryChips').querySelectorAll('.chip').forEach((chip) => {
      chip.addEventListener('click', () => {
        state.category = chip.dataset.cat;
        state.currentDir = '';
        loadFiles('');
      });
    });
    $('btnViewToggle').addEventListener('click', () => {
      state.viewMode = state.viewMode === 'grid' ? 'list' : 'grid';
      localStorage.setItem('ld_view', state.viewMode);
      applyViewMode();
      saveProfileSettings({ viewMode: state.viewMode }, false);
    });
    $('btnSelectMode').addEventListener('click', () => {
      state.selectMode = !state.selectMode;
      state.selected.clear();
      updateSelectionBar();
      renderFiles();
    });
    $('btnCancelSelect').addEventListener('click', () => {
      state.selectMode = false;
      state.selected.clear();
      updateSelectionBar();
      renderFiles();
    });
    $('btnSelectAll').addEventListener('click', () => {
      getFilteredItems().forEach((item) => state.selected.add(item.path));
      updateSelectionBar();
      renderFiles();
    });
    $('btnDownloadZip').addEventListener('click', downloadSelectedZip);
    $('btnDeleteSelected').addEventListener('click', () => {
      confirmDelete(Array.from(state.selected), '');
    });

    // Notes
    $('btnSendNote').addEventListener('click', sendNote);
    $('noteInput').addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        sendNote();
      }
    });

    // Global Drag & Drop
    let dragCounter = 0;
    window.addEventListener('dragenter', (e) => {
      if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes('Files')) return;
      e.preventDefault();
      dragCounter++;
      $('dragOverlay').classList.remove('hidden');
      $('dropzone').classList.add('dragover');
    });
    window.addEventListener('dragover', (e) => {
      if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes('Files')) return;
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
      if (!e.dataTransfer) return;
      const extracted = await extractDroppedItems(e.dataTransfer);
      if (extracted.length > 0) {
        enqueueFiles(extracted);
      }
    });
  }

  init();
})();
