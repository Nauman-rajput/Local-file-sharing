import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../core/state.js';
import { app } from '../core/registry.js';

export function toast(message, type = 'info') {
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


export function openSidebar() {
  $('sidePanel').classList.add('open');
  $('sidebarBackdrop').classList.remove('hidden');
}

export function closeSidebar() {
  $('sidePanel').classList.remove('open');
  $('sidebarBackdrop').classList.add('hidden');
}


export function openModal(id) {
  $(id).classList.remove('hidden');
}
export function closeModal(id) {
  const modal = $(id);
  if (!modal) return;
  modal.classList.add('hidden');
  if (id === 'previewModal') {
    $('previewBody').innerHTML = ''; // stop playing video/audio
  }
}


Object.assign(app, {
  toast,
  openSidebar,
  closeSidebar,
  openModal,
  closeModal,
});
