import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../core/state.js';
import { app } from '../core/registry.js';

export function notifStorageKey() {
  const id = (state.profile && state.profile.id) || (state.me && state.me.id) || ((state.info && state.info.isLocal) ? 'ADMIN' : 'anon');
  return `ld_notifs_${id}`;
}

export function loadStoredNotifications() {
  try {
    const raw = localStorage.getItem(notifStorageKey());
    const arr = raw ? JSON.parse(raw) : [];
    state.notifications = Array.isArray(arr) ? arr.slice(0, 40) : [];
  } catch (_) {
    state.notifications = [];
  }
  updateNotifBadge();
  app.renderHomeRecentActivity();
}

export function saveStoredNotifications() {
  try {
    localStorage.setItem(notifStorageKey(), JSON.stringify(state.notifications.slice(0, 40)));
  } catch (_) {}
}

export function pushNotification({ type, title, body, targetTab = 'home', peerId = '', dedupKey = '', silent = false }) {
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
  app.renderHomeRecentActivity();
  if (state.notifOpen) renderNotificationCenter();
  if (!silent) {
    app.playNotificationSound(type || 'info');
  }
}

export function getLivePendingApprovals() {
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

export function updateNotifBadge() {
  const badge = $('notifBellBadge');
  if (!badge) return;
  const approvalCount = getLivePendingApprovals().length;
  const unreadCount = state.notifications.filter((n) => !n.read).length;
  const total = approvalCount + unreadCount;
  badge.textContent = total > 99 ? '99+' : String(total);
  badge.classList.toggle('hidden', total === 0);
}

export function notifIconMeta(type) {
  switch (type) {
    case 'approval': return { cls: 'approval', icon: '⏳' };
    case 'message': return { cls: 'message', icon: '💬' };
    case 'send_ok': return { cls: 'send_ok', icon: '✅' };
    case 'file_received': return { cls: 'file_received', icon: '📥' };
    default: return { cls: 'message', icon: '🔔' };
  }
}

export function bindNotifApprovalButtons(root) {
  root.querySelectorAll('[data-na-kind]').forEach((btn) => {
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      const kind = btn.dataset.naKind;
      const ok = btn.dataset.naOk === 'true';
      if (kind === 'peer') {
        await app.respondToPeerRequest(btn.dataset.naId, ok);
      } else if (kind === 'contact') {
        await app.respondContact(btn.dataset.naId, ok);
      } else if (kind === 'storage') {
        await app.grantAllStoragePermission(btn.dataset.naId, ok);
      } else if (kind === 'device') {
        try {
          await app.apiFetch('/api/security/device', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: ok ? 'approve' : 'block', ip: btn.dataset.naIp }),
          });
          app.toast(`Device ${btn.dataset.naIp}: ${ok ? 'approved' : 'blocked'}`, ok ? 'success' : 'info');
          await app.refreshSecurityOverviewIfHost();
        } catch (err) {
          app.toast(err.message || 'Action failed', 'error');
        }
      }
      renderNotificationCenter();
    });
  });
}

export function renderNotificationCenter() {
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
        ? `<button type="button" class="btn btn-xs btn-primary" data-na-kind="device" data-na-ok="true" data-na-ip="${app.escapeHtml(a.ip)}">Approve</button>
           <button type="button" class="btn btn-xs btn-danger" data-na-kind="device" data-na-ok="false" data-na-ip="${app.escapeHtml(a.ip)}">Block</button>`
        : a.kind === 'storage'
          ? `<button type="button" class="btn btn-xs btn-primary" data-na-kind="storage" data-na-ok="true" data-na-id="${app.escapeHtml(a.id)}">Grant Access</button>
             <button type="button" class="btn btn-xs btn-danger" data-na-kind="storage" data-na-ok="false" data-na-id="${app.escapeHtml(a.id)}">Deny</button>`
          : `<button type="button" class="btn btn-xs btn-primary" data-na-kind="${app.escapeHtml(a.kind)}" data-na-ok="true" data-na-id="${app.escapeHtml(a.id)}">Accept</button>
             <button type="button" class="btn btn-xs btn-danger" data-na-kind="${app.escapeHtml(a.kind)}" data-na-ok="false" data-na-id="${app.escapeHtml(a.id)}">Decline</button>`;
      return `
        <div class="notif-item approval-card">
          <div class="notif-icon approval">⏳</div>
          <div class="notif-body">
            <div class="notif-title">${app.escapeHtml(a.title)}</div>
            <div class="notif-text">${app.escapeHtml(a.body)}</div>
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
        <button type="button" class="notif-item ${n.read ? '' : 'unread'}" data-notif-id="${app.escapeHtml(n.id)}">
          <span class="notif-icon ${meta.cls}">${meta.icon}</span>
          <div class="notif-body">
            <div class="notif-title">${app.escapeHtml(n.title)}</div>
            ${n.body ? `<div class="notif-text">${app.escapeHtml(n.body)}</div>` : ''}
            <div class="notif-time">${app.escapeHtml(app.formatTime(n.time))}</div>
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
          app.openChatWith(item.peerId);
        } else if (item.targetTab) {
          app.switchMainTab(item.targetTab);
        }
      });
    });
  } else {
    listBox.innerHTML = '';
  }

  emptyBox.classList.toggle('hidden', approvals.length > 0 || filtered.length > 0);
}

export function setNotifDropdownOpen(open) {
  state.notifOpen = Boolean(open);
  const dd = $('notifDropdown');
  if (dd) dd.classList.toggle('hidden', !state.notifOpen);
  if (state.notifOpen) renderNotificationCenter();
}


Object.assign(app, {
  notifStorageKey,
  loadStoredNotifications,
  saveStoredNotifications,
  pushNotification,
  getLivePendingApprovals,
  updateNotifBadge,
  notifIconMeta,
  bindNotifApprovalButtons,
  renderNotificationCenter,
  setNotifDropdownOpen,
});
