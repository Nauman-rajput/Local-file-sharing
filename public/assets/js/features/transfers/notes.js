import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../../core/state.js';
import { app } from '../../core/registry.js';

export async function loadNotes() {
  const data = await app.apiFetch('/api/notes');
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

export function renderNotes() {
  const list = $('notesList');
  if (state.notes.length === 0) {
    list.innerHTML = '';
    $('notesEmpty').classList.remove('hidden');
    return;
  }
  $('notesEmpty').classList.add('hidden');

  list.innerHTML = state.notes.map((n) => `
    <div class="note-card">
      <p class="note-text">${app.linkify(n.text)}</p>
      <div class="note-footer">
        <span>${app.escapeHtml(n.sender)} · ${app.formatTime(n.createdAt)}</span>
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
      if (note) app.copyText(note.text);
    });
  });

  list.querySelectorAll('[data-del-note]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        await app.apiFetch(`/api/notes/${encodeURIComponent(btn.dataset.delNote)}`, { method: 'DELETE' });
        loadNotes();
      } catch (err) {
        app.toast(err.message, 'error');
      }
    });
  });
}

export async function sendNote() {
  const input = $('noteInput');
  const text = input.value.trim();
  if (!text) return;
  try {
    await app.apiFetch('/api/notes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    });
    input.value = '';
    app.toast('Text shared to all devices', 'success');
    loadNotes();
  } catch (err) {
    app.toast(err.message, 'error');
  }
}

// =========================================================
// All-Storage Filters, Permission Gate & Admin Server Monitor
// =========================================================


Object.assign(app, {
  loadNotes,
  renderNotes,
  sendNote,
});
