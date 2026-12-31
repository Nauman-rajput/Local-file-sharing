import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../../core/state.js';
import { app } from '../../core/registry.js';

export function updateIdentityUI() {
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
      avatarEl.outerHTML = app.renderAvatarHtml(me.id, displayName, Boolean(me.hasAvatar), 'avatar-xs', 'myTopbarAvatar');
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

export function renderUnlockedVaultTabs() {
  const myId = state.me && state.me.id ? state.me.id : '';
  const otherVaults = (state.unlockedVaults || []).filter((vid) => vid !== myId);
  const tabBtn = $('tabBtnVaults');
  const badge = $('vaultsCountBadge');
  // Keep Other Vaults nav item always visible in the sidebar
  tabBtn.classList.remove('hidden');
  badge.textContent = String(otherVaults.length);
  renderUnlockedVaultsBar();
  app.renderHomeQuickCards();
}

export function renderUnlockedVaultsBar() {
  const bar = $('unlockedVaultsBar');
  const myId = state.me && state.me.id ? state.me.id : '';
  const vaults = (state.unlockedVaults || []).filter((vid) => vid !== myId);
  if (state.activeTab !== 'vault') {
    bar.classList.add('hidden');
    bar.innerHTML = '';
    return;
  }
  if (vaults.length === 0) {
    bar.classList.remove('hidden');
    bar.innerHTML =
      `<span class="muted small-text">No other vaults unlocked yet. Unlock another Device ID with its ID &amp; password.</span>` +
      `<button type="button" class="btn btn-xs btn-primary" id="btnBarUnlockVault">🔑 Unlock Other Vault</button>`;
    const ub = document.getElementById('btnBarUnlockVault');
    if (ub) ub.addEventListener('click', () => openUnlockVaultModal(''));
    return;
  }
  if (!state.activeVaultId || !vaults.includes(state.activeVaultId)) {
    state.activeVaultId = vaults[0];
  }
  bar.classList.remove('hidden');
  bar.innerHTML =
    `<span class="muted small-text" style="font-weight:700;">🔑 Other Unlocked Vaults:</span>` +
    vaults.map((vid) => {
      const name = app.getDeviceNameById(vid);
      const label = name && name !== vid ? `${vid} (${name})` : vid;
      const active = vid === state.activeVaultId ? 'active' : '';
      return `<button type="button" class="vault-pill ${active}" data-vault-pill="${app.escapeHtml(vid)}">🔓 ${app.escapeHtml(label)}</button>`;
    }).join('');

  bar.querySelectorAll('[data-vault-pill]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const vid = btn.dataset.vaultPill;
      state.activeVaultId = vid;
      state.scope = 'vault';
      state.category = 'all';
      state.currentDir = '';
      renderUnlockedVaultsBar();
      app.loadFiles('');
    });
  });
}

// Peer-to-Peer Mesh & Consent Management
export function schedulePeersRefresh() {
  if (state.peersRefreshTimer) clearTimeout(state.peersRefreshTimer);
  state.peersRefreshTimer = setTimeout(() => {
    state.peersRefreshTimer = null;
    loadPeers().catch(() => {});
  }, 200);
}

export async function loadPeers() {
  const data = await app.apiFetch('/api/peers');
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
      app.switchMainTab('received');
    }
  }

  updateIdentityUI();
  renderPeerConsentBanner();
  renderPeerDevicesMesh();
  app.renderUploadTargetOptions();
  app.updateDropzoneDestinationLabel();
  app.updateNotifBadge();
  app.renderHomeQuickCards();
  if (state.notifOpen) app.renderNotificationCenter();
}

export function renderPeerConsentBanner() {
  const banner = $('peerConsentBanner');
  const reqs = state.peers.incomingRequests || [];
  if (reqs.length === 0) {
    banner.classList.add('hidden');
    banner.innerHTML = '';
    return;
  }
  banner.classList.remove('hidden');
  banner.innerHTML = reqs.map((req) => {
    const fromName = req.fromName || app.getDeviceNameById(req.fromId);
    return `
      <div class="peer-consent-row">
        <div class="peer-consent-text">
          📨 Device <code>${app.escapeHtml(req.fromId)}</code> (${app.escapeHtml(fromName)}) wants to share files with you <em>(this session only)</em>.
        </div>
        <div class="peer-consent-actions">
          <button type="button" class="btn btn-xs btn-primary" data-peer-respond="accept" data-from-id="${app.escapeHtml(req.fromId)}">✓ Accept for Session</button>
          <button type="button" class="btn btn-xs btn-danger" data-peer-respond="decline" data-from-id="${app.escapeHtml(req.fromId)}">✕ Decline</button>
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

export function renderPeerDevicesMesh() {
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
        actionsHtml = `<button type="button" class="btn btn-xs btn-secondary" data-copy-id="${app.escapeHtml(d.id)}">Copy My ID</button>`;
      } else if (isAdmin) {
        badgeHtml = '<span class="peer-status-badge admin">Admin Host</span>';
        actionsHtml = `<button type="button" class="btn btn-xs btn-primary" data-send-target="received">Send to Admin</button>`;
        actionsHtml += `<button type="button" class="btn btn-xs btn-secondary" data-chat-id="${app.escapeHtml(d.id)}">💬 Message</button>`;
      } else {
        if (isActivePeer) {
          badgeHtml = '<span class="peer-status-badge active">✓ Session Active</span>';
          actionsHtml += `<button type="button" class="btn btn-xs btn-primary" data-send-target="peer:${app.escapeHtml(d.id)}">Send Files</button>`;
          actionsHtml += `<button type="button" class="btn btn-xs btn-danger" data-peer-revoke="${app.escapeHtml(d.id)}">End Session</button>`;
        } else if (isPendingOut) {
          badgeHtml = '<span class="peer-status-badge pending">⏳ Waiting Approval...</span>';
        } else if (isPendingIn) {
          badgeHtml = '<span class="peer-status-badge pending">📨 Requested You</span>';
          actionsHtml += `<button type="button" class="btn btn-xs btn-primary" data-peer-respond="accept" data-from-id="${app.escapeHtml(d.id)}">✓ Accept</button>`;
          actionsHtml += `<button type="button" class="btn btn-xs btn-danger" data-peer-respond="decline" data-from-id="${app.escapeHtml(d.id)}">✕ Decline</button>`;
        } else {
          actionsHtml += `<button type="button" class="btn btn-xs btn-primary" data-peer-request="${app.escapeHtml(d.id)}">Request Share</button>`;
        }

        if (isUnlocked) {
          actionsHtml += `<button type="button" class="btn btn-xs btn-secondary" data-open-vault="${app.escapeHtml(d.id)}">🔓 Browse Vault</button>`;
        } else {
          actionsHtml += `<button type="button" class="btn btn-xs btn-secondary" data-unlock-id="${app.escapeHtml(d.id)}">🔑 Password</button>`;
        }

        const isContact = (state.info && state.info.isLocal) || app.isContactId(d.id);
        if (isContact) {
          actionsHtml += `<button type="button" class="btn btn-xs btn-secondary" data-chat-id="${app.escapeHtml(d.id)}">💬 Message</button>`;
        } else {
          actionsHtml += `<button type="button" class="btn btn-xs btn-ghost" data-add-contact="${app.escapeHtml(d.id)}">+ Contact</button>`;
        }
      }

      const cardCls = isMe ? 'is-me' : (isActivePeer ? 'is-active-peer' : '');
      const avHtml = app.renderAvatarHtml(d.id, d.name || d.id, Boolean(d.hasAvatar), 'avatar-sm');
      return `
        <div class="peer-card ${cardCls}">
          <div class="peer-card-top">
            <div class="peer-id-wrap">
              <button type="button" class="peer-avatar-btn" data-open-profile="${app.escapeHtml(d.id)}" title="View profile of ${app.escapeHtml(d.name || d.id)}">${avHtml}</button>
              <span class="peer-online-dot"></span>
              <span class="peer-id-code ${isAdmin ? 'admin-code' : ''}">${app.escapeHtml(d.id)}</span>
              <span class="peer-meta" title="${app.escapeHtml(d.name || d.id)}">${app.escapeHtml(d.name || d.id)}</span>
            </div>
            ${badgeHtml}
          </div>
          <div class="peer-ip">${app.escapeHtml(d.ip || 'LAN')}${d.deviceModel ? ` · ${app.escapeHtml(d.deviceModel)}` : ''}</div>
          ${actionsHtml ? `<div class="peer-card-actions">${actionsHtml}</div>` : ''}
        </div>
      `;
    }).join('');
  }

  // Bind mesh card actions
  grid.querySelectorAll('[data-copy-id]').forEach((btn) => {
    btn.addEventListener('click', () => app.copyText(btn.dataset.copyId));
  });
  grid.querySelectorAll('[data-open-profile]').forEach((btn) => {
    btn.addEventListener('click', () => app.openUserProfile(btn.dataset.openProfile));
  });
  grid.querySelectorAll('[data-chat-id]').forEach((btn) => {
    btn.addEventListener('click', () => app.openChatWith(btn.dataset.chatId));
  });
  grid.querySelectorAll('[data-add-contact]').forEach((btn) => {
    btn.addEventListener('click', () => app.requestContact(btn.dataset.addContact));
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
    footer.innerHTML = `<span>${offlineReg.length} offline registered device ${offlineReg.length === 1 ? 'ID' : 'IDs'} (${offlineReg.map((r) => app.escapeHtml(r.id)).slice(0, 4).join(', ')}${offlineReg.length > 4 ? '…' : ''}) — unlock anytime by password.</span>`;
  } else {
    footer.classList.add('hidden');
    footer.innerHTML = '';
  }
}

export async function sendPeerRequest(targetId) {
  try {
    const res = await app.apiFetch('/api/peer/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetId }),
    });
    const name = app.getDeviceNameById(targetId);
    if (res.status === 'active') {
      app.toast(`✓ Share session active with ${targetId} (${name})`, 'success');
    } else {
      app.toast(`📨 Share request sent to ${targetId} (${name}) — waiting approval`, 'info');
    }
    await loadPeers();
  } catch (err) {
    app.toast(err.message, 'error');
  }
}

export async function respondToPeerRequest(fromId, accept) {
  try {
    await app.apiFetch('/api/peer/respond', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fromId, accept }),
    });
    const name = app.getDeviceNameById(fromId);
    if (accept) {
      app.toast(`✓ Session active with ${fromId} (${name})`, 'success');
    } else {
      app.toast(`Declined share request from ${fromId}`, 'info');
    }
    await loadPeers();
  } catch (err) {
    app.toast(err.message, 'error');
  }
}

export async function revokePeerSession(peerId) {
  try {
    await app.apiFetch('/api/peer/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ peerId }),
    });
    if (state.uploadTarget === `peer:${peerId}`) {
      state.uploadTarget = 'auto';
    }
    app.toast(`Ended share session with ${peerId}`, 'info');
    await loadPeers();
  } catch (err) {
    app.toast(err.message, 'error');
  }
}

export function openUnlockVaultModal(prefillId = '') {
  $('vaultUnlockId').value = prefillId || '';
  $('vaultUnlockPassword').value = '';
  $('vaultUnlockError').classList.add('hidden');
  app.openModal('unlockVaultModal');
  setTimeout(() => {
    if (prefillId) $('vaultUnlockPassword').focus();
    else $('vaultUnlockId').focus();
  }, 60);
}

export function openVaultTab(vaultId) {
  state.activeVaultId = vaultId;
  app.switchMainTab('vault');
}

export function focusUploadForTarget(target) {
  if (state.activeTab === 'clipboard' || state.activeTab === 'admin_monitor' || state.scope === 'user_files' || state.scope === 'received' || state.scope === 'my_received') {
    app.switchMainTab('personal');
  }
  state.uploadTarget = target;
  app.renderUploadTargetOptions();
  const sel = $('uploadTargetSelect');
  if (sel) sel.value = target;
  app.updateDropzoneDestinationLabel();
  const dz = $('dropzone');
  if (dz) {
    dz.scrollIntoView({ behavior: 'smooth', block: 'center' });
    dz.classList.add('pulse-highlight');
    setTimeout(() => dz.classList.remove('pulse-highlight'), 1400);
  }
}


export function updateActiveUrlUI(url) {
  state.activeUrl = url;
  $('lanUrlText').textContent = url;
  $('qrModalUrl').textContent = url;
  const qrSrc = `/api/qr?url=${encodeURIComponent(url)}&_=${Date.now()}`;
  $('qrThumbImg').src = qrSrc;
  $('qrLargeImg').src = qrSrc;
}

export function updateDevicesUI(stats) {
  if (!stats) return;
  const isLocal = Boolean(state.info && state.info.isLocal);
  const box = $('connectedDevicesList');
  if (!isLocal) {
    $('deviceCountLabel').textContent = 'Connected to LocalDrop';
    if (box) {
      box.innerHTML = '';
      box.classList.add('hidden');
    }
    return;
  }
  const count = stats.count || 1;
  $('deviceCountLabel').textContent = `${count} ${count === 1 ? 'device' : 'devices'} connected`;
  if (box) {
    box.classList.remove('hidden');
    if (stats.devices && stats.devices.length > 0) {
      box.innerHTML =
        `<div class="muted" style="margin-bottom:4px">Active devices on LAN:</div>` +
        stats.devices
          .map((d) => `<div class="device-pill"><span>${app.escapeHtml(d.name)}</span><span class="muted">${app.escapeHtml(d.ip)}</span></div>`)
          .join('');
    } else {
      box.innerHTML = '';
    }
  }
}

// SSE Live Sync

Object.assign(app, {
  updateIdentityUI,
  renderUnlockedVaultTabs,
  renderUnlockedVaultsBar,
  schedulePeersRefresh,
  loadPeers,
  renderPeerConsentBanner,
  renderPeerDevicesMesh,
  sendPeerRequest,
  respondToPeerRequest,
  revokePeerSession,
  openUnlockVaultModal,
  openVaultTab,
  focusUploadForTarget,
  updateActiveUrlUI,
  updateDevicesUI,
});
