import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../../core/state.js';
import { app } from '../../core/registry.js';

export function renderUploadTargetOptions() {
  const sel = $('uploadTargetSelect');
  if (!sel) return;
  const prev = state.uploadTarget || 'personal';
  const myId = state.me && state.me.id ? state.me.id : '';
  const isDeviceUser = Boolean(myId && myId !== 'ADMIN' && state.me.role !== 'admin');
  const myVaultUnlocked = isDeviceUser && (state.unlockedVaults || []).includes(myId);

  const opts = [
    { value: 'personal', label: '🔒 My Personal Directory (Default)' },
    { value: 'shared', label: 'Laptop: Shared' },
  ];
  if (myVaultUnlocked) {
    opts.push({ value: 'my_shared', label: `My Vault (${myId}) 🔓` });
  }
  for (const peerId of (state.peers.activePeers || [])) {
    const name = app.getDeviceNameById(peerId);
    const label = name && name !== peerId ? `Send to ${peerId} (${name}) ✓` : `Send to ${peerId} ✓`;
    opts.push({ value: `peer:${peerId}`, label });
  }
  for (const vaultId of (state.unlockedVaults || [])) {
    if (vaultId === myId) continue;
    const name = app.getDeviceNameById(vaultId);
    const label = name && name !== vaultId ? `Send to ${vaultId} (${name}) Vault 🔑` : `Send to ${vaultId} Vault 🔑`;
    opts.push({ value: `vault:${vaultId}`, label });
  }

  sel.innerHTML = opts
    .map((o) => `<option value="${app.escapeHtml(o.value)}">${app.escapeHtml(o.label)}</option>`)
    .join('');

  const stillValid = opts.some((o) => o.value === prev);
  state.uploadTarget = stillValid ? prev : 'personal';
  sel.value = state.uploadTarget;
}

export function applyLanSafetyUI() {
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

export function syncFilePanelVisibility() {
  const myId = state.me && state.me.id ? state.me.id : '';
  const isDeviceUser = Boolean(myId && myId !== 'ADMIN' && state.me.role !== 'admin');
  const isGateActive = state.scope === 'all_storage' && !canAccessAllStorage();
  const isMyVaultLocked = state.scope === 'my_shared' && isDeviceUser && !(state.unlockedVaults || []).includes(myId);
  const isMyVaultUnlockedView = state.scope === 'my_shared' && isDeviceUser && !isMyVaultLocked;
  const isReceivedScope = state.scope === 'received' || state.scope === 'my_received';
  const isReadOnlyRemote = Boolean(state.info && !state.info.isLocal && state.policy.readOnlyLan);
  const isInspector = state.scope === 'user_files';

  $('allStorageGate').classList.toggle('hidden', !isGateActive);
  if (isGateActive) {
    $('allStorageGateRequestBox').classList.toggle('hidden', Boolean(state.allStoragePending));
    $('allStorageGatePendingBox').classList.toggle('hidden', !state.allStoragePending);
  }

  const vaultLockGate = $('myVaultLockGate');
  if (vaultLockGate) vaultLockGate.classList.toggle('hidden', !isMyVaultLocked);
  const vaultUnlockedBar = $('myVaultUnlockedBar');
  if (vaultUnlockedBar) vaultUnlockedBar.classList.toggle('hidden', !isMyVaultUnlockedView);

  $('allStorageFiltersBar').classList.toggle('hidden', state.scope !== 'all_storage' || isGateActive);
  $('userFilesInspectorBar').classList.toggle('hidden', !isInspector);
  $('dropzone').classList.toggle('hidden', isGateActive || isMyVaultLocked || isReadOnlyRemote || isInspector || isReceivedScope);
  $('btnNewFolder').classList.toggle('hidden', state.scope === 'all_storage' || isInspector || isReceivedScope || isMyVaultLocked);
  $('explorerToolbar').classList.toggle('hidden', isGateActive || isMyVaultLocked);
  $('categoryChips').classList.toggle('hidden', isGateActive || isMyVaultLocked);
  $('fileContainer').classList.toggle('hidden', isGateActive || isMyVaultLocked);
  if (isGateActive || isMyVaultLocked) {
    $('selectionBar').classList.add('hidden');
    $('emptyState').classList.add('hidden');
  }
  const emptyTitle = $('emptyState').querySelector('h3');
  const emptyDesc = $('emptyState').querySelector('p');
  if (emptyTitle && emptyDesc) {
    if (isReceivedScope) {
      emptyTitle.textContent = 'No received files yet';
      emptyDesc.textContent = 'Files sent to you by other devices will appear here.';
    } else if (state.scope === 'personal') {
      emptyTitle.textContent = 'Your Personal folder is empty';
      emptyDesc.textContent = 'Upload files here — you will be asked automatically who to share them with.';
    } else {
      emptyTitle.textContent = 'No files here yet';
      emptyDesc.textContent = 'Upload from your phone or drag & drop files from your laptop — they appear here immediately.';
    }
  }
  app.updateAllStorageBadge();
}


export function updateDropzoneDestinationLabel() {
  const isLocal = Boolean(state.info && state.info.isLocal);
  const targetMode = state.uploadTarget || 'personal';

  if (targetMode.startsWith('peer:')) {
    const peerId = targetMode.slice(5);
    const name = app.getDeviceNameById(peerId);
    const label = name && name !== peerId ? `${peerId} (${name})` : peerId;
    $('dropzoneTitle').textContent = `Send Directly to ${label}`;
    $('dropzoneSub').textContent = `Files will be delivered straight into ${peerId}'s private Inbox (session consent active).`;
    return;
  }

  if (targetMode.startsWith('vault:')) {
    const vaultId = targetMode.slice(6);
    const name = app.getDeviceNameById(vaultId);
    const label = name && name !== vaultId ? `${vaultId} (${name})` : vaultId;
    $('dropzoneTitle').textContent = `Upload to ${label}'s Shared Vault`;
    $('dropzoneSub').textContent = `Files will be saved into ${vaultId}'s password-unlocked Shared Vault.`;
    return;
  }

  if (targetMode === 'personal' || (targetMode === 'auto' && state.scope === 'personal')) {
    const myId = state.me ? state.me.id : (isLocal ? 'ADMIN' : 'My Device');
    $('dropzoneTitle').textContent = `Upload to 🔒 My Personal Directory (${myId}) — Auto-Sorted`;
    $('dropzoneSub').textContent = 'Files save in your Personal folder first, then you choose who to share them with.';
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
      : state.scope === 'shared' ? 'Shared (Laptop)'
      : 'Personal')
    : (targetMode === 'shared' ? 'Shared (Laptop)' : 'Personal');

  if (state.currentDir && state.currentDir !== 'Received' && state.currentDir !== 'Shared' && state.currentDir !== 'Personal' && targetMode === 'auto') {
    $('dropzoneTitle').textContent = `Upload into ${state.currentDir}`;
    $('dropzoneSub').textContent = 'Files will be saved directly inside this folder.';
  } else {
    $('dropzoneTitle').textContent = `Upload to ${resolvedSection} — Auto-Sorted`;
    $('dropzoneSub').textContent = `Auto-sorted into ${resolvedSection} by category`;
  }
}

// Files Loading & Rendering (Multi-Scope + Categories + All-Storage + User Inspector)
export async function loadFiles(dir = state.currentDir) {
  state.currentDir = dir;

  if (state.scope === 'all_storage' && !canAccessAllStorage()) {
    syncFilePanelVisibility();
    return;
  }

  const myId = state.me && state.me.id ? state.me.id : '';
  const isDeviceUser = Boolean(myId && myId !== 'ADMIN' && state.me.role !== 'admin');
  if (state.scope === 'my_shared' && isDeviceUser && !(state.unlockedVaults || []).includes(myId)) {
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
    data = await app.apiFetch(`/api/files?${params.toString()}`);
  } catch (err) {
    if (err && err.status === 403 && err.data && err.data.allStorageRequired) {
      state.allStorageGranted = false;
      if (typeof err.data.allStoragePending === 'boolean') {
        state.allStoragePending = err.data.allStoragePending;
      }
      syncFilePanelVisibility();
      return;
    }
    if (err && err.status === 403 && err.data && err.data.vaultLocked) {
      const lockedId = err.data.vaultId || myId;
      state.unlockedVaults = (state.unlockedVaults || []).filter((id) => id !== lockedId);
      app.renderUnlockedVaultTabs();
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
    app.populateAllStorageOwnerFilter();
    app.updateAllStorageFilterSummary();
  }
  if (state.scope === 'user_files') {
    app.renderUserFilesInspectorBar();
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
  if (counts.allStorage != null) app.updateAllStorageBadge(counts.allStorage);

  if (data.totalFiles != null) {
    $('statFiles').textContent = `${data.totalFiles} ${data.totalFiles === 1 ? 'file' : 'files'}`;
  }
  if (data.totalSize != null) {
    $('statSize').textContent = `${app.formatBytes(data.totalSize)} total`;
  }
}

export function renderCategoryChips() {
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
    chip.innerHTML = `${app.escapeHtml(labels[cat] || cat)}<span class="chip-count">${count}</span>`;
  });
}

export function getScopeRootMeta() {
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
    const vname = app.getDeviceNameById(vid);
    const label = vname && vname !== vid ? `Vault: ${vid} (${vname})` : `Vault: ${vid}`;
    return { label, rootPrefix: `Devices/${vid}/Shared`, stripSegments: 3 };
  }
  if (state.scope === 'all_storage') {
    return { label: '🗄️ All Storage', rootPrefix: '', stripSegments: 0 };
  }
  if (state.scope === 'user_files') {
    const uid = state.inspectUserId || 'ADMIN';
    const uname = app.getDeviceNameById(uid);
    const label = uname && uname !== uid ? `👤 ${uid} (${uname})` : `👤 ${uid}`;
    return { label, rootPrefix: uid === 'ADMIN' ? '' : `Devices/${uid}`, stripSegments: 0 };
  }
  return { label: 'Received (Laptop)', rootPrefix: 'Received', stripSegments: 1 };
}

export function renderBreadcrumbs() {
  const meta = getScopeRootMeta();
  let html = `<button class="crumb ${state.category === 'all' && !state.currentDir ? 'current' : ''}" data-crumb-root="1">${app.escapeHtml(meta.label)}</button>`;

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
      html += `<span class="crumb-sep">/</span><button class="crumb ${isLast ? 'current' : ''}" data-dir="${app.escapeHtml(acc)}">${app.escapeHtml(p)}</button>`;
    });
  } else if (state.category !== 'all') {
    html += `<span class="crumb-sep">/</span><button class="crumb current" data-cat-crumb="${app.escapeHtml(state.category)}">${app.escapeHtml(state.category)}</button>`;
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

export function getFilteredItems() {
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


export function renderIdRefBadges(item) {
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
      badges.push(`<span class="${chipClass}" title="${app.escapeHtml(refTitle)}">${app.escapeHtml(refText)}</span>`);
    }
  }

  if (showGlobalTags) {
    if (section) {
      const secCls = section === 'Personal' ? 'sec-personal' : (section === 'Shared' ? 'sec-shared' : 'sec-received');
      badges.push(`<span class="section-tag ${secCls}">${app.escapeHtml(section)}</span>`);
    }
    if (owner) {
      badges.push(`<span class="owner-tag" title="Storage Owner">${app.escapeHtml(owner)}</span>`);
    }
  }

  if (badges.length === 0) return '';
  return `<div class="file-id-badges">${badges.join('')}</div>`;
}

export function renderFiles() {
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
      ? `${item.childCount} ${item.childCount === 1 ? 'item' : 'items'} · ${app.formatTime(item.mtime)}`
      : `${app.formatBytes(item.size)} · ${app.formatTime(item.mtime)}`;

    const thumbHtml = isThumbImage
      ? `<img src="/api/files/preview?path=${encodedPath}" loading="lazy" alt="${app.escapeHtml(item.name)}" />`
      : `<div class="file-icon-big cat-${item.category}">${app.getCategoryIcon(item.category)}</div>`;

    const checkHtml = state.selectMode
      ? `<div class="select-check" data-action="toggle" data-path="${app.escapeHtml(item.path)}">${isSelected ? '✓' : ''}</div>`
      : '';

    const downloadUrl = `/api/files/download?path=${encodedPath}`;
    const isOwnDeviceScope = state.scope === 'my_shared' || state.scope === 'my_received' || state.scope === 'personal';
    const canModify = (state.info && state.info.isLocal) || (isOwnDeviceScope && !state.policy.readOnlyLan) || (!state.policy.protectDelete && !state.policy.readOnlyLan);
    const shareBtn = (!item.isDir && state.scope === 'personal')
      ? `<button class="btn btn-secondary btn-icon-only" data-action="share" data-path="${app.escapeHtml(item.path)}" title="Share this file">↗</button>`
      : '';
    const modifyBtns = canModify
      ? `<button class="btn btn-secondary btn-icon-only" data-action="rename" data-path="${app.escapeHtml(item.path)}" title="Rename">✎</button>
         <button class="btn btn-danger btn-icon-only" data-action="delete" data-path="${app.escapeHtml(item.path)}" title="Delete">✕</button>`
      : '';
    const folderTag = (!item.isDir && item.folder && state.category === 'all' && !state.currentDir)
      ? `<span class="folder-tag-pill">${app.escapeHtml(item.folder)}</span>`
      : '';
    const idRefHtml = renderIdRefBadges(item);
    return `
      <article class="file-card ${isSelected ? 'selected' : ''}" data-path="${app.escapeHtml(item.path)}">
        ${checkHtml}
        <div class="file-thumb" data-action="open" data-path="${app.escapeHtml(item.path)}">
          ${thumbHtml}
          <span class="file-type-badge">${app.escapeHtml(extLabel)}</span>
        </div>
        <div class="file-body">
          <div class="file-info-col">
            <div class="file-name" title="${app.escapeHtml(item.name)}" data-action="open" data-path="${app.escapeHtml(item.path)}">${app.escapeHtml(item.name)}</div>
            <div class="file-meta">${folderTag}${app.escapeHtml(metaText)}</div>
            ${idRefHtml}
          </div>
          <div class="file-actions">
            <a class="btn btn-primary" href="${downloadUrl}" download>${item.isDir ? 'ZIP' : 'Download'}</a>
            ${shareBtn}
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
      } else if (action === 'share') {
        e.stopPropagation();
        openShareUploadedModal([{ path: item.path, name: item.name, size: item.size }]);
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

export function toggleSelection(itemPath) {
  if (state.selected.has(itemPath)) state.selected.delete(itemPath);
  else state.selected.add(itemPath);
  updateSelectionBar();
  renderFiles();
}

export function updateSelectionBar() {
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

export function applyViewMode() {
  const grid = $('fileContainer');
  if (state.viewMode === 'list') {
    grid.classList.add('list-view');
  } else {
    grid.classList.remove('list-view');
  }
}

// Preview Lightbox
export async function openPreview(item) {
  const encoded = encodeURIComponent(item.path);
  const previewUrl = `/api/files/preview?path=${encoded}`;
  const downloadUrl = `/api/files/download?path=${encoded}`;

  $('previewTitle').textContent = item.name;
  $('previewMeta').textContent = `${app.formatBytes(item.size)} · ${item.mime || 'File'}`;
  $('previewDownloadBtn').href = downloadUrl;
  const body = $('previewBody');
  body.innerHTML = '<p class="muted">Loading preview...</p>';
  app.openModal('previewModal');

  if (item.category === 'image') {
    body.innerHTML = `<img src="${previewUrl}" alt="${app.escapeHtml(item.name)}" />`;
  } else if (item.category === 'video') {
    body.innerHTML = `<video src="${previewUrl}" controls playsinline autoplay></video>`;
  } else if (item.category === 'audio') {
    body.innerHTML = `<audio src="${previewUrl}" controls autoplay></audio>`;
  } else if (item.ext === '.pdf') {
    body.innerHTML = `<iframe src="${previewUrl}"></iframe>`;
  } else if ((item.category === 'code' || ['.txt', '.md', '.csv', '.log', '.json', '.xml'].includes(item.ext)) && item.size < 2 * 1024 * 1024) {
    try {
      const text = await fetch(previewUrl).then((r) => r.text());
      body.innerHTML = `<pre class="preview-text">${app.escapeHtml(text)}</pre>`;
    } catch (_) {
      body.innerHTML = `<p class="muted">Could not load text preview.</p>`;
    }
  } else {
    body.innerHTML = `
      <div class="center-text" style="padding: 28px 12px;">
        <div class="file-icon-big cat-${item.category}" style="margin: 0 auto 14px; width: 64px; height: 64px;">
          ${app.getCategoryIcon(item.category)}
        </div>
        <h3 style="margin: 0 0 6px;">${app.escapeHtml(item.name)}</h3>
        <p class="muted small-text">${app.formatBytes(item.size)} — Click Download above to save this file to your device.</p>
      </div>
    `;
  }
}

export function scheduleFilesRefresh() {
  if (state.refreshTimer) clearTimeout(state.refreshTimer);
  // Defer heavy directory refresh slightly while active uploads are saturating Wi-Fi
  const delay = state.activeWorkers > 0 ? 1200 : 250;
  state.refreshTimer = setTimeout(() => {
    state.refreshTimer = null;
    loadFiles();
    app.loadInfo().catch(() => {});
  }, delay);
}

// Turbo Upload Queue (Parallel Chunked for >=8MB files + Concurrent Multi-File for smaller files)

export async function promptRename(item) {
  const nextName = window.prompt('Enter new name:', item.name);
  if (!nextName || nextName.trim() === item.name) return;
  try {
    await app.apiFetch('/api/files/rename', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: item.path, newName: nextName.trim() }),
    });
    app.toast('Renamed successfully', 'success');
    loadFiles();
  } catch (err) {
    app.toast(err.message, 'error');
  }
}

export async function confirmDelete(paths, label) {
  const msg = paths.length === 1
    ? `Delete "${label}" permanently?`
    : `Delete ${paths.length} selected items permanently?`;
  if (!window.confirm(msg)) return;
  try {
    await app.apiFetch('/api/files/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ paths }),
    });
    app.toast('Deleted', 'success');
    state.selectMode = false;
    loadFiles();
  } catch (err) {
    app.toast(err.message, 'error');
  }
}

export async function downloadSelectedZip() {
  const paths = Array.from(state.selected);
  if (paths.length === 0) return;
  app.toast('Preparing ZIP download...', 'info');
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
    app.toast(err.message, 'error');
  }
}

// Clipboard / Notes

// Share Uploaded Files Modal
export function openShareUploadedModal(items) {
  if (!Array.isArray(items) || items.length === 0) return;
  state.shareModalPaths = items.map((x) => x.path).filter(Boolean);
  state.shareModalFileNames = items.map((x) => x.name || x.path);
  if (state.shareModalPaths.length === 0) return;

  const myId = state.me && state.me.id ? state.me.id : '';
  const isLocal = Boolean(state.info && state.info.isLocal);
  const isDeviceUser = Boolean(myId && myId !== 'ADMIN' && state.me.role !== 'admin');
  const activePeers = new Set(state.peers.activePeers || []);
  const outgoingPeers = new Set((state.peers.outgoingRequests || []).map((r) => (typeof r === 'string' ? r : r.targetId)));
  const myVaultUnlocked = isDeviceUser && (state.unlockedVaults || []).includes(myId);

  const summary = $('shareModalSummary');
  if (summary) {
    summary.textContent = items.length === 1
      ? `"${items[0].name}" saved in Personal — choose who to share with:`
      : `${items.length} files saved in Personal — choose who to share with:`;
  }

  const filesBox = $('shareModalFilesList');
  if (filesBox) {
    filesBox.innerHTML = items.map((f) => `
      <div class="sec-dev-row" style="padding:6px 10px;">
        <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${app.escapeHtml(f.name)}</span>
        <span class="muted small-text">${app.escapeHtml(app.formatBytes(f.size || 0))}</span>
      </div>
    `).join('');
  }

  const targetRows = [];
  targetRows.push(`
    <label class="sec-dev-row" style="cursor:pointer;">
      <div><strong>📢 Shared LAN</strong> <span class="muted small-text">Visible to all LAN users</span></div>
      <input type="checkbox" class="share-target-chk" value="shared" />
    </label>
  `);
  if (!isLocal) {
    targetRows.push(`
      <label class="sec-dev-row" style="cursor:pointer;">
        <div><strong>💻 Laptop Admin (Received)</strong> <span class="muted small-text">Send straight to Laptop Inbox</span></div>
        <input type="checkbox" class="share-target-chk" value="peer:ADMIN" />
      </label>
    `);
  }
  if (myVaultUnlocked) {
    targetRows.push(`
      <label class="sec-dev-row" style="cursor:pointer;">
        <div><strong>🔓 My Vault (${app.escapeHtml(myId)})</strong> <span class="muted small-text">Copy to your password-protected Vault</span></div>
        <input type="checkbox" class="share-target-chk" value="my_shared" />
      </label>
    `);
  }

  const otherUsers = (state.peers.registered || []).filter((u) => u && u.id && u.id !== myId && u.id !== 'ADMIN');
  for (const u of otherUsers) {
    const canSend = isLocal || activePeers.has(u.id) || (state.unlockedVaults || []).includes(u.id);
    const isPending = outgoingPeers.has(u.id);
    if (canSend) {
      targetRows.push(`
        <label class="sec-dev-row" style="cursor:pointer;">
          <div><strong>${app.escapeHtml(u.name || u.id)}</strong> <span class="peer-id-code">${app.escapeHtml(u.id)}</span></div>
          <input type="checkbox" class="share-target-chk" value="peer:${app.escapeHtml(u.id)}" />
        </label>
      `);
    } else if (isPending) {
      targetRows.push(`
        <div class="sec-dev-row">
          <div><strong>${app.escapeHtml(u.name || u.id)}</strong> <span class="peer-id-code">${app.escapeHtml(u.id)}</span></div>
          <span class="peer-status-badge pending">⏳ Requested</span>
        </div>
      `);
    } else {
      targetRows.push(`
        <div class="sec-dev-row">
          <div><strong>${app.escapeHtml(u.name || u.id)}</strong> <span class="peer-id-code">${app.escapeHtml(u.id)}</span></div>
          <button type="button" class="btn btn-xs btn-secondary" data-share-req-peer="${app.escapeHtml(u.id)}">Request Share</button>
        </div>
      `);
    }
  }

  const targetsBox = $('shareModalTargetsList');
  if (targetsBox) {
    targetsBox.innerHTML = targetRows.join('');
    targetsBox.querySelectorAll('[data-share-req-peer]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const pid = btn.dataset.shareReqPeer;
        btn.disabled = true;
        await app.sendPeerRequest(pid);
        btn.textContent = 'Requested';
      });
    });
  }

  const errEl = $('shareModalError');
  if (errEl) errEl.classList.add('hidden');
  app.openModal('shareUploadedModal');
}

export async function submitShareUploadedModal() {
  const errEl = $('shareModalError');
  if (errEl) errEl.classList.add('hidden');
  const checked = Array.from(document.querySelectorAll('#shareModalTargetsList .share-target-chk:checked'))
    .map((el) => el.value)
    .filter(Boolean);
  if (checked.length === 0) {
    if (errEl) {
      errEl.textContent = 'Select at least one recipient or click "Keep in Personal Only".';
      errEl.classList.remove('hidden');
    }
    return;
  }
  const btn = $('btnShareConfirm');
  if (btn) btn.disabled = true;
  try {
    const res = await app.apiFetch('/api/files/share', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        paths: state.shareModalPaths,
        targets: checked,
      }),
    });
    app.closeModal('shareUploadedModal');
    app.toast(`Shared ${res.sharedCount || state.shareModalPaths.length} item(s) successfully`, 'success');
    state.shareModalPaths = [];
    state.shareModalFileNames = [];
    app.scheduleFilesRefresh();
  } catch (err) {
    if (errEl) {
      errEl.textContent = err.message || 'Could not share file(s)';
      errEl.classList.remove('hidden');
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

Object.assign(app, {
  renderUploadTargetOptions,
  applyLanSafetyUI,
  syncFilePanelVisibility,
  updateDropzoneDestinationLabel,
  loadFiles,
  renderCategoryChips,
  getScopeRootMeta,
  renderBreadcrumbs,
  getFilteredItems,
  renderIdRefBadges,
  renderFiles,
  toggleSelection,
  updateSelectionBar,
  applyViewMode,
  openPreview,
  scheduleFilesRefresh,
  promptRename,
  confirmDelete,
  downloadSelectedZip,
  openShareUploadedModal,
  submitShareUploadedModal,
});
