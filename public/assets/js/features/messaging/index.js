import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../../core/state.js';
import { app } from '../../core/registry.js';

export function isContactId(id) {
  return (state.contacts.contacts || []).some((c) => c.id === id);
}

export async function loadContacts(fromSse = false) {
  try {
    const prevIncoming = (state.contacts && Array.isArray(state.contacts.incoming))
      ? state.contacts.incoming.length
      : 0;
    const data = await app.apiFetch('/api/contacts');
    state.contacts = {
      contacts: Array.isArray(data.contacts) ? data.contacts : [],
      incoming: Array.isArray(data.incoming) ? data.incoming : [],
      outgoing: Array.isArray(data.outgoing) ? data.outgoing : [],
    };
    const pendBadge = $('contactsPendingBadge');
    const incCount = state.contacts.incoming.length;
    if (fromSse && incCount > prevIncoming) {
      app.playNotificationSound('approval');
    }
    if (pendBadge) {
      pendBadge.textContent = String(incCount);
      pendBadge.classList.toggle('hidden', incCount === 0);
    }
    renderContactsPanel();
    app.renderPeerDevicesMesh();
    app.updateNotifBadge();
    if (state.notifOpen) app.renderNotificationCenter();
  } catch (_) {}
}

export function renderContactsPanel() {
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
          ${app.renderAvatarHtml(r.fromId, r.fromName, Boolean(r.hasAvatar), 'avatar-sm')}
          <div class="contact-row-info">
            <div class="contact-row-name">${app.escapeHtml(r.fromName || r.fromId)}</div>
            <div class="contact-row-sub"><span class="peer-id-code">${app.escapeHtml(r.fromId)}</span><span>${app.formatTime(r.requestedAt)}</span></div>
          </div>
        </div>
        <div class="sec-dev-actions">
          <button type="button" class="btn btn-xs btn-primary" data-contact-respond="accept" data-from-id="${app.escapeHtml(r.fromId)}">Accept</button>
          <button type="button" class="btn btn-xs btn-danger" data-contact-respond="decline" data-from-id="${app.escapeHtml(r.fromId)}">Decline</button>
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
            ${app.renderAvatarHtml(c.id, c.name, Boolean(c.hasAvatar), 'avatar-sm')}
            <div class="contact-row-info">
              <div class="contact-row-name">${app.escapeHtml(c.name || c.id)} ${isAdmin ? '<span class="peer-status-badge admin">Admin</span>' : ''}</div>
              <div class="contact-row-sub"><span class="peer-id-code">${app.escapeHtml(c.id)}</span><span>${c.online ? '🟢 Online' : '⚪ Offline'}</span></div>
            </div>
          </div>
          <div class="sec-dev-actions">
            <button type="button" class="btn btn-xs btn-primary" data-contact-chat="${app.escapeHtml(c.id)}">Message</button>
            <button type="button" class="btn btn-xs btn-secondary" data-contact-profile="${app.escapeHtml(c.id)}">Profile</button>
            ${!isAdmin ? `<button type="button" class="btn btn-xs btn-danger" data-contact-remove="${app.escapeHtml(c.id)}">Remove</button>` : ''}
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
          ${app.renderAvatarHtml(o.targetId, o.targetName || o.targetId, false, 'avatar-sm')}
          <div class="contact-row-info">
            <div class="contact-row-name">${app.escapeHtml(o.targetName || o.targetId)}</div>
            <div class="contact-row-sub"><span class="peer-id-code">${app.escapeHtml(o.targetId)}</span><span>⏳ Waiting · ${app.formatTime(o.requestedAt)}</span></div>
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
            ${app.renderAvatarHtml(d.id, d.name, Boolean(d.hasAvatar), 'avatar-sm')}
            <div class="contact-row-info">
              <div class="contact-row-name">${app.escapeHtml(d.name || d.id)}</div>
              <div class="contact-row-sub"><span class="peer-id-code">${app.escapeHtml(d.id)}</span><span>${d.online ? '🟢 Online' : '⚪ Offline'}</span></div>
            </div>
          </div>
          <div class="sec-dev-actions">
            <button type="button" class="btn btn-xs btn-secondary" data-contact-profile="${app.escapeHtml(d.id)}">Profile</button>
            ${isPending
              ? '<span class="peer-status-badge pending">Pending</span>'
              : `<button type="button" class="btn btn-xs btn-primary" data-contact-add="${app.escapeHtml(d.id)}">Add</button>`}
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
      app.closeModal('profileModal');
      openChatWith(btn.dataset.contactChat);
    });
  });
  contactsBox.querySelectorAll('[data-contact-profile]').forEach((btn) => {
    btn.addEventListener('click', () => app.openUserProfile(btn.dataset.contactProfile));
  });
  contactsBox.querySelectorAll('[data-contact-remove]').forEach((btn) => {
    btn.addEventListener('click', () => removeContact(btn.dataset.contactRemove));
  });
  addBox.querySelectorAll('[data-contact-profile]').forEach((btn) => {
    btn.addEventListener('click', () => app.openUserProfile(btn.dataset.contactProfile));
  });
  addBox.querySelectorAll('[data-contact-add]').forEach((btn) => {
    btn.addEventListener('click', () => requestContact(btn.dataset.contactAdd));
  });
}

export async function requestContact(targetId) {
  try {
    const res = await app.apiFetch('/api/contacts/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetId }),
    });
    if (res.status === 'added' || res.status === 'active') {
      app.toast(`✓ ${targetId} added to your contacts`, 'success');
    } else {
      app.toast(`Contact request sent to ${targetId}`, 'info');
    }
    await Promise.all([loadContacts(), loadMessagesSummary()]);
    if (state.messages.activePeerId === targetId) {
      loadChatThread(targetId).catch(() => {});
    }
  } catch (err) {
    app.toast(err.message || 'Could not send contact request', 'error');
  }
}

export async function respondContact(fromId, accept) {
  try {
    await app.apiFetch('/api/contacts/respond', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fromId, accept }),
    });
    app.toast(accept ? `✓ Accepted ${fromId} as a contact` : `Declined request from ${fromId}`, accept ? 'success' : 'info');
    await Promise.all([loadContacts(), loadMessagesSummary()]);
  } catch (err) {
    app.toast(err.message || 'Could not respond to request', 'error');
  }
}

export async function removeContact(contactId) {
  if (!window.confirm(`Remove ${contactId} from your contacts? Chat history is kept safely.`)) return;
  try {
    await app.apiFetch('/api/contacts/remove', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ contactId }),
    });
    app.toast(`Removed ${contactId} from contacts`, 'info');
    await Promise.all([loadContacts(), loadMessagesSummary()]);
    if (state.messages.activePeerId === contactId) {
      loadChatThread(contactId).catch(() => {});
    }
  } catch (err) {
    app.toast(err.message || 'Could not remove contact', 'error');
  }
}

export async function loadMessagesSummary(fromSse = false) {
  try {
    const prevUnread = state.messages.totalUnread || 0;
    const data = await app.apiFetch('/api/messages/summary');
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
        app.pushNotification({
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
      app.playMessageChime();
    }
    state.prevThreadUnreads = nextUnreads;
    renderChatThreads();
    app.renderHomeQuickCards();
  } catch (_) {}
}

export function renderChatThreads() {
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
    const timeStr = t.lastTime ? app.formatTime(t.lastTime) : '';
    const unreadHtml = t.unread > 0 ? `<span class="tab-badge danger-badge">${t.unread}</span>` : '';
    return `
      <button type="button" class="chat-thread-item ${active ? 'active' : ''}" data-thread-id="${app.escapeHtml(t.id)}">
        ${app.renderAvatarHtml(t.id, t.name, Boolean(t.hasAvatar), 'avatar-sm')}
        <div class="chat-thread-body">
          <div class="chat-thread-top">
            <span class="chat-thread-name">${app.escapeHtml(t.name || t.id)}</span>
            <span class="chat-thread-time">${app.escapeHtml(timeStr)}</span>
          </div>
          <div class="chat-thread-preview-row">
            <span class="chat-thread-preview">${app.escapeHtml(preview)}</span>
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

export async function loadChatThread(peerId) {
  if (!peerId) return;
  state.messages.activePeerId = peerId;
  $('chatLayout').classList.add('has-active-thread');
  $('chatEmptyState').classList.add('hidden');
  $('chatActiveBox').classList.remove('hidden');
  renderChatThreads();

  try {
    const data = await app.apiFetch(`/api/messages?with=${encodeURIComponent(peerId)}`);
    state.messages.activePeer = data.peer || { id: peerId, name: peerId, online: false, hasAvatar: false };
    state.messages.activeMessages = Array.isArray(data.messages) ? data.messages : [];
    state.messages.isContact = data.isContact !== false;
    renderActiveConversation();
    loadMessagesSummary(false).catch(() => {});
  } catch (err) {
    app.toast(err.message || 'Could not load messages', 'error');
  }
}

export function renderActiveConversation() {
  const peer = state.messages.activePeer;
  if (!peer) return;
  const prevAv = $('chatPeerAvatar');
  if (prevAv) {
    prevAv.outerHTML = app.renderAvatarHtml(peer.id, peer.name, Boolean(peer.hasAvatar), 'avatar-sm', 'chatPeerAvatar');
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
      return `<div class="chat-bubble ${isMe ? 'me' : 'them'}"><div class="chat-bubble-text">${app.linkify(m.text)}</div><div class="chat-bubble-time">${app.escapeHtml(app.formatLogTimestamp(m.time))}</div></div>`;
    }).join('');
    box.scrollTop = box.scrollHeight;
    requestAnimationFrame(() => { box.scrollTop = box.scrollHeight; });
  }
}

export async function sendChatMessage() {
  const peerId = state.messages.activePeerId;
  const input = $('chatMessageInput');
  const text = input.value.trim();
  if (!peerId || !text) return;
  const btn = $('btnChatSend');
  btn.disabled = true;
  try {
    await app.apiFetch('/api/messages/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ toId: peerId, text }),
    });
    input.value = '';
    input.style.height = '';
    await loadChatThread(peerId);
  } catch (err) {
    app.toast(err.message || 'Could not send message', 'error');
  } finally {
    btn.disabled = false;
    input.focus();
  }
}

export function openChatWith(peerId) {
  if (!peerId) return;
  app.switchMainTab('messages');
  loadChatThread(peerId);
}


export function scheduleDmRefresh(fromSse = false) {
  if (state.dmRefreshTimer) clearTimeout(state.dmRefreshTimer);
  state.dmRefreshTimer = setTimeout(() => {
    state.dmRefreshTimer = null;
    loadMessagesSummary(fromSse);
    if (state.activeTab === 'messages' && state.messages.activePeerId) {
      loadChatThread(state.messages.activePeerId);
    }
  }, 200);
}

export function scheduleContactsRefresh() {
  if (state.contactRefreshTimer) clearTimeout(state.contactRefreshTimer);
  state.contactRefreshTimer = setTimeout(() => {
    state.contactRefreshTimer = null;
    loadContacts(true);
    loadMessagesSummary(false);
  }, 200);
}


Object.assign(app, {
  isContactId,
  loadContacts,
  renderContactsPanel,
  requestContact,
  respondContact,
  removeContact,
  loadMessagesSummary,
  renderChatThreads,
  loadChatThread,
  renderActiveConversation,
  sendChatMessage,
  openChatWith,
  scheduleDmRefresh,
  scheduleContactsRefresh,
});
