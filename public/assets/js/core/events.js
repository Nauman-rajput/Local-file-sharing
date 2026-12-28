import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../core/state.js';
import { app } from '../core/registry.js';

export function connectSSE() {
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
    try { app.updateDevicesUI(JSON.parse(e.data)); } catch (_) {}
    app.schedulePeersRefresh();
    app.scheduleAdminDashboardRefresh();
  });
  es.addEventListener('peer', (e) => {
    app.schedulePeersRefresh();
    app.scheduleAdminDashboardRefresh();
    try {
      const ev = JSON.parse(e.data);
      const myId = state.me ? state.me.id : null;
      if (ev.action === 'request' && ev.targetId === myId) {
        app.playNotificationSound('approval');
        app.toast(`📨 ${ev.fromId} (${ev.fromName || ev.fromId}) wants to share files with you!`, 'info');
      } else if (ev.action === 'accepted') {
        const otherId = ev.fromId === myId ? ev.targetId : ev.fromId;
        const otherName = ev.fromId === myId ? (ev.targetName || otherId) : (ev.fromName || otherId);
        app.toast(`✓ Share session active with ${otherId} (${otherName})!`, 'success');
      } else if (ev.action === 'declined' && ev.targetId === myId) {
        app.toast(`${ev.fromId} (${ev.fromName || ev.fromId}) declined your share request`, 'error');
      } else if (ev.action === 'revoked') {
        const otherId = ev.fromId === myId ? ev.targetId : ev.fromId;
        app.toast(`Share session ended with ${otherId}`, 'info');
      }
    } catch (_) {}
  });
  es.addEventListener('peer_file', (e) => {
    try {
      const ev = JSON.parse(e.data);
      const myId = state.me ? state.me.id : (state.info && state.info.isLocal ? 'ADMIN' : null);
      if (myId && ev.targetId === myId && ev.fromId !== myId) {
        const fromLabel = ev.fromName && ev.fromName !== ev.fromId ? `${ev.fromName} (${ev.fromId})` : ev.fromId;
        app.toast(`📥 Received ${ev.name} from ${fromLabel}!`, 'success');
        app.pushNotification({
          type: 'file_received',
          title: `File received from ${fromLabel}`,
          body: ev.name || 'New file received',
          targetTab: (state.info && state.info.isLocal) ? 'received' : 'my_received',
          dedupKey: `rx:${ev.fromId}:${ev.name}`,
        });
      }
    } catch (_) {}
    app.scheduleFilesRefresh();
    app.scheduleAdminDashboardRefresh();
  });
  es.addEventListener('storage_perm', (e) => {
    try {
      const ev = JSON.parse(e.data);
      const isLocal = Boolean(state.info && state.info.isLocal);
      const myId = state.me ? state.me.id : null;
      if (isLocal) {
        app.scheduleAdminDashboardRefresh();
        if (ev.action === 'request') {
          app.playNotificationSound('approval');
          app.toast(`🗄️ ${ev.deviceId} (${ev.deviceName || ev.deviceId}) requested All-Storage access!`, 'info');
        }
      } else if (myId && ev.deviceId === myId) {
        if (ev.action === 'granted') {
          state.allStorageGranted = true;
          state.allStoragePending = false;
          app.playNotificationSound('approval');
          app.toast('🗄️ Admin granted All-Storage access!', 'success');
          app.syncFilePanelVisibility();
          if (state.scope === 'all_storage') {
            app.loadFiles('').catch(() => {});
          }
        } else if (ev.action === 'revoked') {
          state.allStorageGranted = false;
          state.allStoragePending = false;
          app.toast('🔒 Admin revoked All-Storage access', 'error');
          app.syncFilePanelVisibility();
        } else if (ev.action === 'request') {
          state.allStoragePending = true;
          app.syncFilePanelVisibility();
        }
      }
    } catch (_) {}
  });
  es.addEventListener('exchange', () => {
    app.scheduleAdminDashboardRefresh();
  });
  es.addEventListener('files', (e) => {
    try {
      const ev = e && e.data ? JSON.parse(e.data) : null;
      const myId = state.me ? state.me.id : (state.info && state.info.isLocal ? 'ADMIN' : null);
      const isLocal = Boolean(state.info && state.info.isLocal);
      if (ev && ev.action === 'upload' && ev.fromId && ev.fromId !== myId) {
        const fromLabel = ev.fromName && ev.fromName !== ev.fromId ? `${ev.fromName} (${ev.fromId})` : ev.fromId;
        const sizeTxt = ev.size ? ` (${app.formatBytes(ev.size)})` : '';
        if (isLocal && (ev.toId === 'ADMIN' || ev.section === 'received')) {
          app.pushNotification({
            type: 'file_received',
            title: `File received from ${fromLabel}`,
            body: `${ev.name || 'File'}${sizeTxt}`,
            targetTab: 'received',
            dedupKey: `rx:${ev.fromId}:${ev.name}`,
          });
        } else if (!isLocal && ev.section === 'shared') {
          app.pushNotification({
            type: 'file_received',
            title: `File received from ${fromLabel}`,
            body: `${ev.name || 'File'}${sizeTxt} → Shared`,
            targetTab: 'shared',
            dedupKey: `rx:${ev.fromId}:${ev.name}`,
          });
        }
      }
    } catch (_) {}
    app.scheduleFilesRefresh();
    app.scheduleAdminDashboardRefresh();
  });
  es.addEventListener('notes', () => {
    app.loadNotes();
  });
  es.addEventListener('dm', () => {
    app.scheduleDmRefresh(true);
  });
  es.addEventListener('contact', () => {
    app.scheduleContactsRefresh();
  });
  es.addEventListener('profile', () => {
    app.scheduleProfileRefresh();
  });
  es.addEventListener('security', async (e) => {
    try {
      const secEv = e && e.data ? JSON.parse(e.data) : null;
      if (secEv && secEv.pendingAdded && state.info && state.info.isLocal) {
        app.playNotificationSound('approval');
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
        app.showLockScreen('blocked');
      } else if (auth.approvalRequired) {
        app.showLockScreen('approval');
      } else if (!auth.authorized) {
        app.showLockScreen('auth');
      } else {
        app.loadInfo().catch(() => {});
        app.loadPeers().catch(() => {});
        app.syncFilePanelVisibility();
        app.renderFiles();
      }
    } catch (_) {}
  });
}


Object.assign(app, {
  connectSSE,
});
