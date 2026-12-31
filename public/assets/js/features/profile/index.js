import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../../core/state.js';
import { app } from '../../core/registry.js';

export function applySettingsToUI(settings) {
  if (!settings) return;
  if (settings.viewMode === 'grid' || settings.viewMode === 'list') {
    state.viewMode = settings.viewMode;
    localStorage.setItem('ld_view', settings.viewMode);
    app.applyViewMode();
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
  app.syncCookieConsentUI();
  app.updateSoundToggleUI();
}

export async function loadProfile() {
  try {
    const p = await app.apiFetch('/api/profile');
    state.profile = p;
    if (state.me && state.me.id === p.id) {
      state.me.name = p.name;
      state.me.username = p.username || '';
    }
    if (p.settings) {
      state.settings = Object.assign({}, state.settings, p.settings);
      applySettingsToUI(state.settings);
    }
    renderProfileModalFields();
    app.updateIdentityUI();
  } catch (_) {}
}

export function renderProfileModalFields() {
  const p = state.profile;
  if (!p) return;
  const prev = $('profAvatarPreview');
  if (prev) {
    prev.outerHTML = app.renderAvatarHtml(p.id, p.name, Boolean(p.hasAvatar), 'avatar-lg', 'profAvatarPreview');
  }
  $('profDeviceId').textContent = p.id;
  const uPill = $('profUsernamePill');
  if (uPill) {
    if (p.username) {
      uPill.textContent = `@${p.username}`;
      uPill.classList.remove('hidden');
    } else {
      uPill.classList.add('hidden');
    }
  }
  $('profName').value = p.name || '';
  if ($('profUsername')) $('profUsername').value = p.username || '';
  $('profBio').value = p.bio || '';
  $('profDeviceModel').value = p.deviceModel || '';
  $('btnProfRemoveAvatar').classList.toggle('hidden', !p.hasAvatar);
  const isLocal = Boolean(p.isLocal || (state.info && state.info.isLocal));
  if ($('profUsernameGroup')) $('profUsernameGroup').classList.toggle('hidden', isLocal);
  $('profCurrentPwGroup').classList.toggle('hidden', isLocal);
  $('profCurrentPw').required = !isLocal;
  app.syncCookieConsentUI();
}

export function setProfileTab(tab) {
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

  const modalBody = document.querySelector('#profileModal .modal-body');
  if (modalBody) modalBody.scrollTop = 0;

  if (tab === 'profile' || tab === 'settings') {
    loadProfile();
  } else if (tab === 'security') {
    $('pinConfigInput').value = '';
    app.refreshSecurityOverviewIfHost();
  } else if (tab === 'contacts') {
    app.loadContacts();
  }
}

export async function openProfileModal(tab = 'profile') {
  app.openModal('profileModal');
  setProfileTab(tab);
}

export async function saveProfileSettings(patch, showToastMsg = true) {
  try {
    const res = await app.apiFetch('/api/profile/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    if (res.settings) {
      state.settings = Object.assign({}, state.settings, res.settings);
      applySettingsToUI(state.settings);
    }
    if (showToastMsg) app.toast('Settings saved to your profile', 'success');
  } catch (err) {
    if (showToastMsg) app.toast(err.message || 'Could not save settings', 'error');
  }
}

export async function downscaleAvatarToBlob(file) {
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

export async function uploadAvatarFile(file) {
  if (!file) return;
  if (!file.type || !file.type.startsWith('image/')) {
    app.toast('Please choose a PNG, JPEG, GIF, or WebP image', 'error');
    return;
  }
  try {
    const blob = await downscaleAvatarToBlob(file);
    if (!blob || blob.size > 512 * 1024) {
      app.toast('Image is too large (max 512 KB after resize)', 'error');
      return;
    }
    await app.apiFetch('/api/profile/avatar', {
      method: 'POST',
      headers: { 'Content-Type': blob.type || 'image/webp' },
      body: blob,
    });
    state.avatarVersion = Date.now();
    app.toast('Profile photo updated', 'success');
    await loadProfile();
    app.loadPeers().catch(() => {});
  } catch (err) {
    app.toast(err.message || 'Avatar upload failed', 'error');
  }
}


export async function openUserProfile(id) {
  if (!id) return;
  try {
    const p = await app.apiFetch(`/api/profile/${encodeURIComponent(id)}`);
    state.publicProfileTarget = p;
    const av = $('pubProfAvatar');
    if (av) {
      av.outerHTML = app.renderAvatarHtml(p.id, p.name, Boolean(p.hasAvatar), 'avatar-lg', 'pubProfAvatar');
    }
    $('pubProfName').textContent = p.name || p.id;
    const pubU = $('pubProfUsername');
    if (pubU) {
      if (p.username) {
        pubU.textContent = `@${p.username}`;
        pubU.classList.remove('hidden');
      } else {
        pubU.classList.add('hidden');
      }
    }
    $('pubProfId').textContent = p.id;
    $('pubProfOnline').innerHTML = p.online
      ? '<span class="status-dot online"></span>Online'
      : '<span class="status-dot offline"></span>Offline';
    $('pubProfOnline').className = `peer-status-badge ${p.online ? 'active' : ''}`;
    $('pubProfModel').textContent = p.deviceModel ? `Device: ${p.deviceModel}` : (p.role === 'admin' ? 'Laptop Host (Admin)' : '');
    $('pubProfBio').textContent = p.bio || 'No bio added yet.';

    const isSelf = Boolean(p.isSelf);
    const isAdminTarget = p.id === 'ADMIN';
    const isContact = isAdminTarget || (state.info && state.info.isLocal) || app.isContactId(p.id);
    $('btnPubProfMessage').classList.toggle('hidden', isSelf);
    $('btnPubProfContact').classList.toggle('hidden', isSelf || isAdminTarget || app.isContactId(p.id));
    $('btnPubProfMessage').textContent = isContact ? '💬 Message' : '💬 Open Chat';
    app.openModal('userProfileModal');
  } catch (err) {
    app.toast(err.message || 'Could not load user profile', 'error');
  }
}


export function scheduleProfileRefresh() {
  if (state.profileRefreshTimer) clearTimeout(state.profileRefreshTimer);
  state.profileRefreshTimer = setTimeout(() => {
    state.profileRefreshTimer = null;
    state.avatarVersion = Date.now();
    loadProfile();
    app.loadPeers();
    app.loadContacts();
    app.loadMessagesSummary(false);
  }, 250);
}

// ================================================================
// Sidebar Drawer + Home Dashboard + Notification Bell Center
// ================================================================

Object.assign(app, {
  applySettingsToUI,
  loadProfile,
  renderProfileModalFields,
  setProfileTab,
  openProfileModal,
  saveProfileSettings,
  downscaleAvatarToBlob,
  uploadAvatarFile,
  openUserProfile,
  scheduleProfileRefresh,
});
