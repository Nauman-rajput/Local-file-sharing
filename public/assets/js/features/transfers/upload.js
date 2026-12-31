import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../../core/state.js';
import { app } from '../../core/registry.js';

const CHUNK_THRESHOLD = 8 * 1024 * 1024; // 8 MB
const CHUNK_SIZE = 8 * 1024 * 1024;      // 8 MB per parallel chunk

export function resolveEffectiveUploadTarget() {
  const selected = state.uploadTarget || 'personal';
  if (selected !== 'auto') return selected;
  if (state.scope === 'my_shared') return 'my_shared';
  if (state.scope === 'shared') return 'shared';
  if (state.scope === 'vault' && state.activeVaultId) return `vault:${state.activeVaultId}`;
  return 'personal';
}

export function enqueueFiles(fileItems) {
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

export function pumpUploadQueue() {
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

export function startUploadItem(item, maxStreams) {
  state.activeWorkers++;
  item.status = 'uploading';
  item.startedAt = Date.now();
  renderUploadQueueFull();

  const promise = item.mode === 'turbo'
    ? uploadFileChunkedTurbo(item, maxStreams)
    : uploadFileDirectStream(item);

  promise
    .then((uploadRes) => {
      if (!item.cancelled) {
        item.status = 'done';
        item.loaded = item.total;
        const t = item.target || 'personal';
        if (t === 'personal' && uploadRes && uploadRes.path) {
          state.pendingShareBatch.push({
            path: uploadRes.path,
            name: uploadRes.name || item.file.name,
            size: uploadRes.size != null ? uploadRes.size : item.total,
          });
        }
        let destLabel = 'Personal';
        let destTab = 'personal';
        if (t === 'personal') { destLabel = 'Personal'; destTab = 'personal'; }
        else if (t === 'my_shared') { destLabel = 'My Vault'; destTab = 'my_shared'; }
        else if (t === 'received') { destLabel = 'Received'; destTab = 'received'; }
        else if (t === 'shared') { destLabel = 'Shared'; destTab = 'shared'; }
        else if (t.startsWith('peer:')) {
          const pid = t.slice(5);
          destLabel = `${app.getDeviceNameById(pid)} (${pid})`;
          destTab = 'home';
        } else if (t.startsWith('vault:')) {
          const vid = t.slice(6);
          destLabel = `${app.getDeviceNameById(vid)} Vault`;
          destTab = 'vault';
        }
        app.pushNotification({
          type: 'send_ok',
          title: 'Send Successful',
          body: `${item.file.name} (${app.formatBytes(item.total)}) → ${destLabel}`,
          targetTab: destTab,
          dedupKey: `tx:${item.id}`,
        });
        app.scheduleFilesRefresh();
      }
    })
    .catch((err) => {
      if (item.cancelled) {
        item.status = 'cancelled';
      } else {
        item.status = 'error';
        if (err && (err.message === 'PIN required' || err.message === 'Authentication required')) {
          app.refreshAuthGate().catch(() => app.showLockScreen('auth'));
        } else {
          app.toast(`Failed to upload ${item.file.name}`, 'error');
        }
      }
    })
    .finally(() => {
      item.xhrs.clear();
      state.activeWorkers = Math.max(0, state.activeWorkers - 1);
      renderUploadQueueFull();
      pumpUploadQueue();
      const hasMore = state.uploads.some((u) => u.status === 'uploading' || u.status === 'queued');
      if (state.activeWorkers === 0 && !hasMore && state.pendingShareBatch.length > 0) {
        const batch = state.pendingShareBatch.splice(0, state.pendingShareBatch.length);
        app.openShareUploadedModal(batch);
      }
    });
}

export function uploadFileDirectStream(item) {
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
      if (xhr.status >= 200 && xhr.status < 300) {
        let data = null;
        try { data = JSON.parse(xhr.responseText || 'null'); } catch (_) {}
        resolve(data);
      }
      else if (xhr.status === 401) reject(new Error('PIN required'));
      else reject(new Error(`HTTP ${xhr.status}`));
    };
    xhr.onerror = () => { item.xhrs.delete(xhr); reject(new Error('Network error')); };
    xhr.onabort = () => { item.xhrs.delete(xhr); reject(new Error('Cancelled')); };

    xhr.send(item.file);
  });
}

export async function uploadFileChunkedTurbo(item, concurrency) {
  const initRes = await app.apiFetch('/api/upload/init', {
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
    return await app.apiFetch('/api/upload/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ uploadId: item.uploadId }),
    });
  } catch (err) {
    abortChunkedSession(item.uploadId);
    throw err;
  }
}

export function abortChunkedSession(uploadId) {
  if (!uploadId) return;
  fetch('/api/upload/abort', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ uploadId }),
  }).catch(() => {});
}

export function updateItemSpeed(item) {
  const elapsed = Math.max((Date.now() - item.startedAt) / 1000, 0.15);
  item.speed = item.loaded / elapsed;
  item.eta = item.speed > 0 ? Math.max(0, (item.total - item.loaded) / item.speed) : 0;
}

export function formatUploadMeta(u) {
  const pct = u.total > 0 ? Math.min(100, Math.round((u.loaded / u.total) * 100)) : (u.status === 'done' ? 100 : 0);
  if (u.status === 'uploading') {
    const turboTag = u.mode === 'turbo' ? '⚡ ' : '';
    return `${turboTag}${pct}% · ${app.formatBytes(u.speed)}/s${app.formatEta(u.eta) ? ' · ' + app.formatEta(u.eta) : ''}`;
  }
  if (u.status === 'queued') return `Waiting · ${app.formatBytes(u.total)}`;
  if (u.status === 'done') return `Done · ${app.formatBytes(u.total)}`;
  if (u.status === 'cancelled') return 'Cancelled';
  return 'Failed';
}

// Lightweight throttled progress update (never rebuilds DOM innerHTML during upload!)
export function scheduleProgressPaint() {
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

export function paintProgressOnly() {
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
    badge.textContent = `⚡ ${app.formatBytes(totalSpeed)}/s`;
    badge.classList.remove('hidden');
  } else {
    badge.classList.add('hidden');
  }
}

export function renderUploadQueueFull() {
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
          <span class="queue-name" title="${app.escapeHtml(u.relPath)}">${app.escapeHtml(u.relPath)}</span>
          <div style="display:flex;align-items:center;gap:6px;">
            <span class="queue-meta" id="qmeta-${u.id}">${app.escapeHtml(formatUploadMeta(u))}</span>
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
export async function extractDroppedItems(dataTransfer) {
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

Object.assign(app, {
  resolveEffectiveUploadTarget,
  enqueueFiles,
  pumpUploadQueue,
  startUploadItem,
  uploadFileDirectStream,
  uploadFileChunkedTurbo,
  abortChunkedSession,
  updateItemSpeed,
  formatUploadMeta,
  scheduleProgressPaint,
  paintProgressOnly,
  renderUploadQueueFull,
  extractDroppedItems,
});
