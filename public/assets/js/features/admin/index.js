import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../../core/state.js';
import { app } from '../../core/registry.js';

export async function loadInfo() {
  const info = await app.apiFetch('/api/info');
  state.info = info;
  state.activeUrl = state.activeUrl || info.primaryUrl;

  $('hostNameText').textContent = `${info.hostname} · Port ${info.port}`;
  app.updateActiveUrlUI(state.activeUrl);

  // Interfaces dropdown if multiple IPs exist
  const sel = $('ifaceSelect');
  if (info.interfaces && info.interfaces.length > 1) {
    sel.innerHTML = info.interfaces
      .map((i) => `<option value="${app.escapeHtml(i.url)}" ${i.url === state.activeUrl ? 'selected' : ''}>${app.escapeHtml(i.name)} (${app.escapeHtml(i.ip)})</option>`)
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
  $('statSize').textContent = `${app.formatBytes(info.totalSize)} total`;
  if (info.receivedCount != null) $('receivedCountBadge').textContent = info.receivedCount;
  if (info.sharedCount != null) $('sharedCountBadge').textContent = info.sharedCount;
  if (info.personalCount != null) $('personalCountBadge').textContent = info.personalCount;
  updateAllStorageBadge(info.allStorageCount != null ? info.allStorageCount : info.fileCount);
  if (info.diskFree != null) {
    $('statDisk').textContent = `${app.formatBytes(info.diskFree)} free on disk`;
    $('statDisk').classList.remove('hidden');
    const sideNote = $('sidebarStorageNote');
    if (sideNote) sideNote.textContent = `${app.formatBytes(info.totalSize)} used · ${app.formatBytes(info.diskFree)} free`;
  }
  renderHomeQuickCards();
  app.updateDropzoneDestinationLabel();

  if (info.policy) state.policy = info.policy;

  // Host-only controls (Open Folder + Security Center + PIN chip + Server Monitor + Connected Devices Mesh)
  const pinChip = $('statPinChip');
  const peerPanel = $('peerDevicesPanel');
  const connListBox = $('connectedDevicesList');
  if (info.isLocal) {
    $('btnOpenFolder').classList.remove('hidden');
    $('btnPinSettings').classList.remove('hidden');
    $('tabBtnAdminMonitor').classList.remove('hidden');
    if (peerPanel) peerPanel.classList.remove('hidden');
    if (connListBox) connListBox.classList.remove('hidden');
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
    if (peerPanel) peerPanel.classList.add('hidden');
    if (connListBox) {
      connListBox.innerHTML = '';
      connListBox.classList.add('hidden');
    }
    pinChip.classList.add('hidden');
  }

  app.applyLanSafetyUI();
  app.updateIdentityUI();
  app.updateDevicesUI(info.devices);
}

export function updateAllStorageBadge(count) {
  const badge = $('allStorageCountBadge');
  if (!badge) return;
  if (!canAccessAllStorage()) {
    badge.textContent = '🔒';
  } else if (count != null) {
    badge.textContent = String(count);
  }
}


export async function refreshSecurityOverviewIfHost() {
  if (!state.info || !state.info.isLocal) return;
  try {
    const ov = await app.apiFetch('/api/security/overview');
    state.hostPendingDevices = Array.isArray(ov.pending) ? ov.pending : [];
    renderPendingAlertBar(state.hostPendingDevices);
    app.updateNotifBadge();
    if (state.notifOpen) app.renderNotificationCenter();
    if (!$('profileModal').classList.contains('hidden') && state.activeProfileTab === 'security') {
      renderSecurityModal(ov);
    }
  } catch (_) {}
}

export function renderPendingAlertBar(pending) {
  const bar = $('pendingAlertBar');
  if (!pending || pending.length === 0) {
    bar.classList.add('hidden');
    bar.innerHTML = '';
    return;
  }
  bar.classList.remove('hidden');
  bar.innerHTML = pending.map((p) => `
    <div class="pending-alert-row">
      <div><strong>⚠️ New LAN Device Request:</strong> ${app.escapeHtml(p.name)} (<code>${app.escapeHtml(p.ip)}</code>)</div>
      <div class="sec-dev-actions">
        <button class="btn btn-xs btn-primary" data-dev-act="approve" data-ip="${app.escapeHtml(p.ip)}">Approve</button>
        <button class="btn btn-xs btn-danger" data-dev-act="block" data-ip="${app.escapeHtml(p.ip)}">Block</button>
      </div>
    </div>
  `).join('');
  bindDeviceActionButtons(bar);
}

export function renderSecurityModal(ov) {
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
        <div><strong>${app.escapeHtml(p.name)}</strong> <span class="muted">${app.escapeHtml(p.ip)} · Pending</span></div>
        <div class="sec-dev-actions">
          <button class="btn btn-xs btn-primary" data-dev-act="approve" data-ip="${app.escapeHtml(p.ip)}">Approve</button>
          <button class="btn btn-xs btn-danger" data-dev-act="block" data-ip="${app.escapeHtml(p.ip)}">Block</button>
        </div>
      </div>
    `);
  }
  for (const d of ((ov.devices && ov.devices.devices) || [])) {
    if (d.isLocal) continue;
    rows.push(`
      <div class="sec-dev-row">
        <div><strong>${app.escapeHtml(d.name)}</strong> <span class="muted">${app.escapeHtml(d.ip)} · Connected</span></div>
        <div class="sec-dev-actions">
          <button class="btn btn-xs btn-secondary" data-dev-act="kick" data-ip="${app.escapeHtml(d.ip)}">Kick</button>
          <button class="btn btn-xs btn-danger" data-dev-act="block" data-ip="${app.escapeHtml(d.ip)}">Block</button>
        </div>
      </div>
    `);
  }
  for (const bip of (ov.blocked || [])) {
    rows.push(`
      <div class="sec-dev-row">
        <div><strong>Blocked Device</strong> <span class="muted">${app.escapeHtml(bip)}</span></div>
        <div class="sec-dev-actions">
          <button class="btn btn-xs btn-secondary" data-dev-act="unblock" data-ip="${app.escapeHtml(bip)}">Unblock</button>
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
        <div class="audit-row ${app.escapeHtml(e.level)}">
          <span><strong>${app.escapeHtml(e.action)}</strong> · ${app.escapeHtml(e.detail)} <span class="muted">(${app.escapeHtml(e.ip)})</span></span>
          <span class="muted">${app.formatTime(e.time)}</span>
        </div>
      `).join('')
    : '<div class="muted small-text">No security events yet.</div>';
}

export function bindDeviceActionButtons(root) {
  root.querySelectorAll('[data-dev-act]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const action = btn.dataset.devAct;
      const ip = btn.dataset.ip;
      try {
        await app.apiFetch('/api/security/device', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action, ip }),
        });
        app.toast(`Device ${ip}: ${action}d`, 'success');
        loadInfo();
      } catch (err) {
        app.toast(err.message, 'error');
      }
    });
  });
}

export async function updateSecurityPolicy(payload) {
  try {
    await app.apiFetch('/api/security/policy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    await loadInfo();
    // Refresh QR image cache-buster if pair token rotated
    if (payload.rotatePair) {
      app.updateActiveUrlUI(state.activeUrl);
    }
    app.toast('LAN security updated', 'success');
  } catch (err) {
    app.toast(err.message, 'error');
  }
}


export function populateAllStorageOwnerFilter() {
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
    html += `<option value="${app.escapeHtml(id)}">${app.escapeHtml(label)}</option>`;
  }
  sel.innerHTML = html;
  state.allStorageOwnerFilter = (prev === 'all' || map.has(prev)) ? prev : 'all';
  sel.value = state.allStorageOwnerFilter;
  $('allStorageSectionFilter').value = state.allStorageSectionFilter || 'all';
}

export function updateAllStorageFilterSummary() {
  const el = $('allStorageFilterSummary');
  if (!el) return;
  const owner = state.allStorageOwnerFilter === 'all' ? 'All IDs' : state.allStorageOwnerFilter;
  const sec = state.allStorageSectionFilter === 'all' ? 'All Sections' : state.allStorageSectionFilter;
  const count = (state.items || []).length;
  el.textContent = `${count} ${count === 1 ? 'item' : 'items'} · Owner: ${owner} · Section: ${sec}`;
}

export async function requestAllStoragePermission() {
  const btn = $('btnRequestAllStorage');
  if (btn) btn.disabled = true;
  try {
    const res = await app.apiFetch('/api/storage/request-all', { method: 'POST' });
    if (res.status === 'granted') {
      state.allStorageGranted = true;
      state.allStoragePending = false;
      app.toast('🗄️ All-Storage access granted!', 'success');
      app.syncFilePanelVisibility();
      await app.loadFiles('');
    } else {
      state.allStoragePending = true;
      app.toast('⏳ Permission request sent to Admin on laptop', 'info');
      app.syncFilePanelVisibility();
    }
  } catch (err) {
    app.toast(err.message || 'Failed to request permission', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

export async function grantAllStoragePermission(deviceId, grant) {
  try {
    await app.apiFetch('/api/storage/grant-all', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceId, grant: Boolean(grant) }),
    });
    app.toast(
      grant
        ? `✓ Granted All-Storage access to ${deviceId}`
        : `Revoked All-Storage access for ${deviceId}`,
      grant ? 'success' : 'info'
    );
    await loadAdminDashboard();
  } catch (err) {
    app.toast(err.message || 'Failed to update permission', 'error');
  }
}

export async function terminateAdminPeerSession(aId, bId) {
  if (!window.confirm(`Terminate active peer session between ${aId} and ${bId}?`)) return;
  try {
    await app.apiFetch('/api/admin/terminate-peer', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ aId, bId }),
    });
    app.toast(`Terminated peer session ${aId} ⇄ ${bId}`, 'info');
    await Promise.all([loadAdminDashboard(), app.loadPeers()]);
  } catch (err) {
    app.toast(err.message || 'Failed to terminate peer session', 'error');
  }
}

export function scheduleAdminDashboardRefresh() {
  if (!state.info || !state.info.isLocal) return;
  if (state.adminRefreshTimer) clearTimeout(state.adminRefreshTimer);
  state.adminRefreshTimer = setTimeout(() => {
    state.adminRefreshTimer = null;
    loadAdminDashboard().catch(() => {});
  }, 220);
}

export async function loadAdminDashboard() {
  if (!state.info || !state.info.isLocal) return;
  const data = await app.apiFetch('/api/admin/dashboard');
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
  app.updateNotifBadge();
  if (state.notifOpen) app.renderNotificationCenter();
}

export function renderAllStorageAlertBar(pending) {
  const bar = $('allStorageAlertBar');
  if (!bar) return;
  if (!state.info || !state.info.isLocal || !pending || pending.length === 0) {
    bar.classList.add('hidden');
    bar.innerHTML = '';
    return;
  }
  bar.classList.remove('hidden');
  bar.innerHTML = pending.map((req) => {
    const name = req.deviceName || app.getDeviceNameById(req.deviceId);
    return `
      <div class="all-storage-alert-row">
        <div class="all-storage-alert-text">
          🗄️ <strong>All-Storage Access Request:</strong> Device <code>${app.escapeHtml(req.deviceId)}</code> (${app.escapeHtml(name)}${req.ip ? ` · ${app.escapeHtml(req.ip)}` : ''}) wants to browse full server storage.
        </div>
        <div class="sec-dev-actions">
          <button type="button" class="btn btn-xs btn-primary" data-grant-storage="true" data-device-id="${app.escapeHtml(req.deviceId)}">✓ Grant Access</button>
          <button type="button" class="btn btn-xs btn-danger" data-grant-storage="false" data-device-id="${app.escapeHtml(req.deviceId)}">✕ Deny</button>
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

export function openUserFilesInspector(userId, section = 'all') {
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
  app.renderUnlockedVaultsBar();
  renderUserFilesInspectorBar();
  app.syncFilePanelVisibility();
  app.loadFiles('');
}

export function renderUserFilesInspectorBar() {
  const bar = $('userFilesInspectorBar');
  if (!bar) return;
  if (state.scope !== 'user_files' || !state.inspectUserId) {
    bar.classList.add('hidden');
    bar.innerHTML = '';
    return;
  }
  const uid = state.inspectUserId;
  const name = app.getDeviceNameById(uid);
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
      <strong>👁️ Inspecting User: <code>${app.escapeHtml(label)}</code></strong>
    </div>
    <div class="inspector-pills">
      ${sections.map((s) => `
        <button type="button" class="vault-pill ${state.inspectSection === s.key ? 'active' : ''}" data-inspect-sec="${app.escapeHtml(s.key)}">
          ${app.escapeHtml(s.label)}
        </button>
      `).join('')}
    </div>
  `;

  const backBtn = bar.querySelector('#btnBackToMonitor');
  if (backBtn) {
    backBtn.addEventListener('click', () => app.switchMainTab('admin_monitor'));
  }
  bar.querySelectorAll('[data-inspect-sec]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.inspectSection = btn.dataset.inspectSec;
      state.category = 'all';
      state.currentDir = '';
      renderUserFilesInspectorBar();
      app.loadFiles('');
    });
  });
}

export function renderAdminMonitor() {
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
      const name = req.deviceName || app.getDeviceNameById(req.deviceId);
      return `
        <div class="monitor-row highlight-pending">
          <div class="monitor-row-main">
            <div><code>${app.escapeHtml(req.deviceId)}</code> · <strong>${app.escapeHtml(name)}</strong></div>
            <div class="muted" style="font-size:0.74rem;">${app.escapeHtml(req.ip || 'LAN')}${req.requestedAt ? ` · ${app.formatTime(req.requestedAt)}` : ''}</div>
          </div>
          <div class="monitor-row-actions">
            <button type="button" class="btn btn-xs btn-primary" data-admin-grant="true" data-device-id="${app.escapeHtml(req.deviceId)}">Grant</button>
            <button type="button" class="btn btn-xs btn-danger" data-admin-grant="false" data-device-id="${app.escapeHtml(req.deviceId)}">Deny</button>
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
      const name = app.getDeviceNameById(devId);
      return `
        <div class="monitor-row">
          <div class="monitor-row-main">
            <div><code>${app.escapeHtml(devId)}</code>${name && name !== devId ? ` · <strong>${app.escapeHtml(name)}</strong>` : ''}</div>
            <div class="muted" style="font-size:0.74rem;">Full storage read access granted</div>
          </div>
          <div class="monitor-row-actions">
            <button type="button" class="btn btn-xs btn-danger" data-admin-revoke="${app.escapeHtml(devId)}">Revoke</button>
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
            <div><code>${app.escapeHtml(s.aId)}</code> ⇄ <code>${app.escapeHtml(s.bId)}</code></div>
            <div class="muted" style="font-size:0.74rem;">${app.escapeHtml(s.aName || s.aId)} ⇄ ${app.escapeHtml(s.bName || s.bId)} · ${exCount} ${exCount === 1 ? 'file' : 'files'} exchanged</div>
          </div>
          <div class="monitor-row-actions">
            <button type="button" class="btn btn-xs btn-danger" data-term-a="${app.escapeHtml(s.aId)}" data-term-b="${app.escapeHtml(s.bId)}">Terminate</button>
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
          <div><code>${app.escapeHtml(r.fromId)}</code> ⏳→ <code>${app.escapeHtml(r.targetId)}</code></div>
          <div class="muted" style="font-size:0.74rem;">${app.escapeHtml(r.fromName || r.fromId)} → ${app.escapeHtml(r.targetName || r.targetId)}${r.requestedAt ? ` · ${app.formatTime(r.requestedAt)}` : ''}</div>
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
          <div><code>${app.escapeHtml(v.viewerId)}</code> 🔑→ <code>${app.escapeHtml(v.vaultId)}</code> Vault</div>
          <div class="muted" style="font-size:0.74rem;">${app.escapeHtml(v.viewerName || v.viewerId)} viewing ${app.escapeHtml(v.vaultName || v.vaultId)}</div>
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
               <button type="button" class="btn btn-xs ${u.allStorageGranted ? 'btn-danger' : 'btn-primary'}" data-user-grant="${u.allStorageGranted ? 'false' : 'true'}" data-user-id="${app.escapeHtml(u.id)}">
                 ${u.allStorageGranted ? 'Revoke' : 'Grant'}
               </button>
               <button type="button" class="btn btn-xs btn-danger" data-admin-delete-user="${app.escapeHtml(u.id)}" data-admin-delete-name="${app.escapeHtml(u.name || u.id)}" title="Delete user and hide everywhere">Delete</button>
             </div>
           </div>`;
      return `
        <div class="admin-user-card ${u.online ? 'is-online' : ''}">
          <div class="admin-user-top">
            <div class="peer-id-wrap">
              <span class="peer-id-code ${isAdmin ? 'admin-code' : ''}">${app.escapeHtml(u.id)}</span>
              <span class="peer-meta" title="${app.escapeHtml(u.name || u.id)}">${app.escapeHtml(u.name || u.id)}</span>
            </div>
            <span class="admin-user-status ${u.online ? 'online' : 'offline'}">${u.online ? 'Online' : 'Offline'}</span>
          </div>
          <div class="peer-ip">${app.escapeHtml(u.ip || (isAdmin ? 'localhost' : 'LAN'))} · ${app.escapeHtml(u.role || (isAdmin ? 'admin' : 'device'))}</div>
          <div class="admin-user-stats">
            <div class="admin-stat-box"><span class="admin-stat-num">${u.sharedCount ?? 0}</span><span class="admin-stat-lbl">Shared</span></div>
            <div class="admin-stat-box"><span class="admin-stat-num">${u.receivedCount ?? 0}</span><span class="admin-stat-lbl">Received</span></div>
            <div class="admin-stat-box"><span class="admin-stat-num">${u.personalCount ?? 0}</span><span class="admin-stat-lbl">Personal</span></div>
          </div>
          <div class="admin-user-actions">
            <button type="button" class="btn btn-xs btn-secondary" data-inspect-user="${app.escapeHtml(u.id)}" data-inspect-section="Shared">View Shared</button>
            <button type="button" class="btn btn-xs btn-secondary" data-inspect-user="${app.escapeHtml(u.id)}" data-inspect-section="Received">View Received</button>
            <button type="button" class="btn btn-xs btn-secondary" data-inspect-user="${app.escapeHtml(u.id)}" data-inspect-section="Personal">View Personal</button>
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
          await app.apiFetch('/api/admin/delete-user', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ deviceId: uid }),
          });
          app.toast(`Deleted user ${uname} (${uid})`, 'info');
          await Promise.all([loadAdminDashboard(), app.loadPeers(), app.loadContacts(), app.loadMessagesSummary(false)]);
        } catch (err) {
          app.toast(err.message || 'Failed to delete user', 'error');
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
    optsHtml += `<option value="${app.escapeHtml(id)}">${app.escapeHtml(label)}</option>`;
  }
  devSel.innerHTML = optsHtml;
  state.adminExchangeDeviceFilter = (prevFilter === 'all' || idMap.has(prevFilter)) ? prevFilter : 'all';
  devSel.value = state.adminExchangeDeviceFilter;

  renderAdminExchanges();
}

export function renderAdminExchanges() {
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
            <span class="exchange-time">[${app.escapeHtml(app.formatLogTimestamp(ex.time))}]</span>
            <span class="exchange-route">${app.escapeHtml(fromLabel)} → ${app.escapeHtml(toLabel)}</span>
          </div>
          <div class="exchange-file">
            ${app.escapeHtml(ex.fileName || 'File')} <span class="muted">(${app.formatBytes(ex.size || 0)})</span>
          </div>
        </div>
        <div class="exchange-log-right">
          ${ex.category ? `<span class="folder-tag-pill">${app.escapeHtml(ex.category)}</span>` : ''}
          ${ex.direction ? `<span class="exchange-dir-badge">${app.escapeHtml(ex.direction)}</span>` : ''}
          ${dlBtn}
        </div>
      </div>
    `;
  }).join('');
}

// ================================================================
// Profile & Settings + Contacts + Private 1-to-1 Chat
// ================================================================

export function renderHomeQuickCards() {
  const grid = $('homeQuickGrid');
  if (!grid) return;
  const recCnt = ($('receivedCountBadge') && $('receivedCountBadge').textContent) || '0';
  const shrCnt = ($('sharedCountBadge') && $('sharedCountBadge').textContent) || '0';
  const perCnt = ($('personalCountBadge') && $('personalCountBadge').textContent) || '0';
  const libCnt = ($('allStorageCountBadge') && $('allStorageCountBadge').textContent) || '0';
  const myId = state.me && state.me.id ? state.me.id : '';
  const vaultCnt = String((state.unlockedVaults || []).filter((id) => id !== myId).length);
  const msgCnt = state.messages.totalUnread || 0;
  const isAdmin = Boolean(state.info && state.info.isLocal);
  const notesCnt = state.notes.length || 0;

  const cards = [
    { tab: 'received', icon: '📥', title: 'Received', sub: 'Incoming files only', count: recCnt },
    { tab: 'shared', icon: '📤', title: 'Shared', sub: 'Shared on LAN', count: shrCnt },
    { tab: 'vault', icon: '🔓', title: 'Other Vaults', sub: 'Other unlocked IDs', count: vaultCnt },
    { tab: 'personal', icon: '🔒', title: 'Personal', sub: 'Upload & private files', count: perCnt },
    { tab: 'all_storage', icon: '📚', title: 'Library', sub: canAccessAllStorage() ? 'All server files' : 'Needs Admin approval', count: canAccessAllStorage() ? libCnt : '🔒' },
    { tab: 'messages', icon: '💬', title: 'Messages', sub: 'Private 1-to-1 chat', count: msgCnt > 0 ? String(msgCnt) : '' },
    isAdmin
      ? { tab: 'admin_monitor', icon: '📡', title: 'Monitor', sub: 'Users & live logs', count: '' }
      : { tab: 'clipboard', icon: '📋', title: 'Quick Text', sub: 'Shared links & notes', count: notesCnt > 0 ? String(notesCnt) : '' },
    { settings: true, icon: '⚙️', title: 'Settings', sub: 'Profile, PIN & prefs', count: '' },
  ];

  grid.innerHTML = cards.map((c) => `
    <button type="button" class="home-quick-card" ${c.settings ? 'data-hq-settings="1"' : `data-hq-tab="${app.escapeHtml(c.tab)}"`}>
      <div class="home-quick-top">
        <span class="home-quick-icon">${c.icon}</span>
        ${c.count !== '' ? `<span class="home-quick-count">${app.escapeHtml(String(c.count))}</span>` : ''}
      </div>
      <div class="home-quick-title">${app.escapeHtml(c.title)}</div>
      <div class="home-quick-sub">${app.escapeHtml(c.sub)}</div>
    </button>
  `).join('');

  grid.querySelectorAll('[data-hq-tab]').forEach((btn) => {
    btn.addEventListener('click', () => app.switchMainTab(btn.dataset.hqTab));
  });
  grid.querySelectorAll('[data-hq-settings]').forEach((btn) => {
    btn.addEventListener('click', () => app.openProfileModal('settings'));
  });
}

export function renderHomeRecentActivity() {
  const box = $('homeRecentList');
  if (!box) return;
  const recent = state.notifications.slice(0, 5);
  if (recent.length === 0) {
    box.innerHTML = '<div class="muted small-text">No recent activity yet. Uploads, downloads, messages &amp; approvals will appear here.</div>';
    return;
  }
  box.innerHTML = recent.map((n) => {
    const meta = app.notifIconMeta(n.type);
    return `
      <button type="button" class="notif-item ${n.read ? '' : 'unread'}" data-hr-id="${app.escapeHtml(n.id)}">
        <span class="notif-icon ${meta.cls}">${meta.icon}</span>
        <div class="notif-body">
          <div class="notif-title">${app.escapeHtml(n.title)}</div>
          ${n.body ? `<div class="notif-text">${app.escapeHtml(n.body)}</div>` : ''}
          <div class="notif-time">${app.escapeHtml(app.formatTime(n.time))}</div>
        </div>
      </button>
    `;
  }).join('');
  box.querySelectorAll('[data-hr-id]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const item = state.notifications.find((x) => x.id === btn.dataset.hrId);
      if (!item) return;
      item.read = true;
      app.saveStoredNotifications();
      app.updateNotifBadge();
      if (item.peerId && item.targetTab === 'messages') app.openChatWith(item.peerId);
      else if (item.targetTab) app.switchMainTab(item.targetTab);
    });
  });
}

// Modals

Object.assign(app, {
  loadInfo,
  updateAllStorageBadge,
  refreshSecurityOverviewIfHost,
  renderPendingAlertBar,
  renderSecurityModal,
  bindDeviceActionButtons,
  updateSecurityPolicy,
  populateAllStorageOwnerFilter,
  updateAllStorageFilterSummary,
  requestAllStoragePermission,
  grantAllStoragePermission,
  terminateAdminPeerSession,
  scheduleAdminDashboardRefresh,
  loadAdminDashboard,
  renderAllStorageAlertBar,
  openUserFilesInspector,
  renderUserFilesInspectorBar,
  renderAdminMonitor,
  renderAdminExchanges,
  renderHomeQuickCards,
  renderHomeRecentActivity,
});
